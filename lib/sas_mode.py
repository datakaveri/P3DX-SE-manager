"""
Temporary-link jobs: a customer's own, unencrypted Azure Blob data, read with a
SAS link and written back with a second SAS link.

The mode is switched on by the decrypted job URLs alone (is_sas_mode): the
placeholder key vault the UI sends when there is no vault, together with a real
https blob URL. A browser upload has the placeholder but an enclave:// blobUrl;
a key-vault job has a real vault URL. Neither ever matches.

Rules every function here keeps:

- Requests go only to https://<account>.blob.core.windows.net, never through a
  redirect: the URL is user-supplied and must not be able to aim the enclave at
  the instance metadata endpoint or an internal address.
- The link is the only credential. No managed-identity token is requested.
- A link never appears in a message. Errors raised here name the storage
  account and path at most (bare_url), and scrub() removes a query from any
  other text before it is logged or reported.
- Nothing is held whole in memory: reads are ranged, writes are staged blocks.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import time
import urllib.parse
from typing import Callable, Optional

from lib.output_stream import BlobHttp, BlockBlobUploader, bare_url, blob_url, has_sas

ENCLAVE_NO_KEYVAULT = "enclave://none"
_BLOB_HOST_SUFFIX = ".blob.core.windows.net"

MB = 1024 * 1024
GB = 1024 * MB

READ_RANGE = 64 * MB
WRITE_BLOCK = 16 * MB
#: Azure's limit on committed blocks in one blob.
MAX_BLOCKS = 50_000

_ATTEMPTS = 5
_RETRY_STATUS = {408, 429, 500, 502, 503, 504}


class LinkError(ValueError):
    """A temporary link that cannot be used. The message never holds the link."""


# --------------------------------------------------------------------------- #
# Recognising and checking links
# --------------------------------------------------------------------------- #


def is_sas_mode(urls) -> bool:
    if not isinstance(urls, dict):
        return False
    blob = urls.get("blobUrl")
    return (urls.get("keyVaultUrl") == ENCLAVE_NO_KEYVAULT
            and isinstance(blob, str) and blob.lower().startswith("https://"))


def require_blob_url(url, what: str = "data link") -> str:
    """`url` if it is a SAS link to Azure Blob Storage, else LinkError."""
    if not isinstance(url, str) or not url.strip():
        raise LinkError(f"the {what} is missing")
    url = url.strip()
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        raise LinkError(f"the {what} is not a valid URL") from None
    if parts.scheme.lower() != "https":
        raise LinkError(f"the {what} must use https")
    if parts.username is not None or parts.password is not None or port not in (None, 443):
        raise LinkError(f"the {what} is not a plain Azure Blob Storage URL")
    account = host[:-len(_BLOB_HOST_SUFFIX)] if host.endswith(_BLOB_HOST_SUFFIX) else ""
    if not re.fullmatch(r"[a-z0-9-]+(\.z[0-9]+)?", account):
        raise LinkError(f"the {what} must be an Azure Blob Storage URL "
                        f"(https://<account>{_BLOB_HOST_SUFFIX}/...)")
    if not has_sas(url):
        raise LinkError(f"the {what} carries no access token (no 'sig'); paste the full "
                        "SAS URL, not only the address")
    if not parts.path.strip("/"):
        raise LinkError(f"the {what} names no container")
    return url


_QUERY = re.compile(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>]*")
_SIG = re.compile(r"(?i)\bsig=[^&\s'\"<>]+")


def scrub(text) -> str:
    """Text with the query removed from every URL, and any stray signature."""
    return _SIG.sub("sig=<removed>", _QUERY.sub(r"\1", str(text)))


def _refusal(what: str, status: int, code: str) -> LinkError:
    detail = f"HTTP {status}{', ' + code if code else ''}"
    if status in (401, 403):
        return LinkError(f"Azure Storage refused the {what} ({detail}). It may have expired, "
                         "or it may lack the permission this step needs.")
    if status == 404:
        return LinkError(f"the {what} points at something that does not exist ({detail})")
    return LinkError(f"Azure Storage did not accept the {what} ({detail})")


def _error_code(resp) -> str:
    code = (getattr(resp, "headers", None) or {}).get("x-ms-error-code", "")
    return code if re.fullmatch(r"[A-Za-z0-9]{1,80}", code or "") else ""


def _with_retries(send: Callable, ok: tuple, what: str, sleep=None):
    """send() until it answers with a status in `ok`. Retries what a long
    transfer can expect to hit; anything else is reported at once."""
    for attempt in range(_ATTEMPTS):
        last = attempt == _ATTEMPTS - 1
        try:
            resp = send()
        except LinkError:
            raise
        except Exception as exc:
            # The type only: a requests message quotes the full URL.
            if last:
                raise LinkError(f"could not reach the {what}: {type(exc).__name__}") from None
        else:
            if resp.status_code in ok:
                return resp
            if resp.status_code not in _RETRY_STATUS or last:
                raise _refusal(what, resp.status_code, _error_code(resp))
        (sleep or time.sleep)(min(30, 2 ** attempt))


# --------------------------------------------------------------------------- #
# Space on this machine
# --------------------------------------------------------------------------- #

#: Disk a run needs per input byte, input included. 7.5 is what a 100 GB CSV
#: measured on SKALD (input + chunks + rewritten chunks + result).
_DISK_FACTOR = {"csv": 7.5, "json": 7.5, "excel": 7.5}
_DISK_FACTOR_OTHER = 3.0
_DISK_RESERVE = 1 * GB


def require_disk(directory: str, input_bytes: int, fmt: str,
                 free: Optional[int] = None) -> None:
    """Link jobs have no fixed size limit; the machine's disk is the limit.
    Said before the download, not hours later as 'no space left on device'."""
    if free is None:
        free = shutil.disk_usage(directory).free
    need = int(input_bytes * _DISK_FACTOR.get(fmt, _DISK_FACTOR_OTHER)) + _DISK_RESERVE
    if need > free:
        raise LinkError(
            f"the data is too large for this machine: {input_bytes / GB:.1f} GB of input "
            f"needs about {need / GB:.0f} GB of disk while it is processed, and "
            f"{free / GB:.0f} GB is free"
        )


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #


def _total_size(resp) -> int:
    header = (resp.headers or {}).get("Content-Range", "")
    match = re.fullmatch(r"bytes \d+-\d+/(\d+)", header.strip())
    if not match:
        raise LinkError("Azure Storage returned an unexpected answer to the data link")
    return int(match.group(1))


def download(http: BlobHttp, url: str, path: str, *, etag: Optional[str] = None,
             on_size: Optional[Callable[[int], None]] = None,
             what: str = "data link", sleep=None) -> int:
    """Copy one blob to `path` in ranges. Every range is conditional on the
    first one's ETag, so a file replaced half-way fails instead of being
    stitched together from two versions. `on_size` sees the size before
    anything past the first range is fetched. Returns the byte count."""
    require_blob_url(url, what)
    try:
        with open(path, "wb") as out:
            os.chmod(path, 0o600)
            offset, total = 0, None
            while total is None or offset < total:
                headers = {"Range": f"bytes={offset}-{offset + READ_RANGE - 1}"}
                if etag:
                    headers["If-Match"] = etag

                def send(h=headers):
                    resp = http.request("GET", url, headers=h, timeout=(10, 300))
                    if resp.status_code == 206:
                        resp.content     # the body, inside the retry
                    return resp

                resp = _with_retries(send, (206, 412, 416), what, sleep)
                if resp.status_code == 412:
                    raise LinkError("the file changed while it was being read")
                if resp.status_code == 416:
                    raise LinkError("the file is empty")
                body = resp.content
                if total is None:
                    total = _total_size(resp)
                    etag = etag or (resp.headers or {}).get("ETag")
                    if on_size:
                        on_size(total)
                if len(body) != min(READ_RANGE, total - offset):
                    raise LinkError("Azure Storage returned an incomplete part of the file")
                out.write(body)
                offset += len(body)
        return total
    except BaseException:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        raise


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


def _block_id(index: int) -> str:
    return base64.b64encode(f"b{index:09d}".encode("ascii")).decode("ascii")


def upload(http: BlobHttp, container_url: str, name: str, path: str,
           content_type: str = "application/octet-stream",
           what: str = "output link", sleep=None) -> str:
    """Write a file to `name` under the output link, as staged blocks. Nothing
    is visible at the address until the last block is in. Returns the address
    without the link's token."""
    require_blob_url(container_url, what)
    url = blob_url(container_url, name)
    size = os.path.getsize(path)
    block = max(WRITE_BLOCK, -(-size // MAX_BLOCKS))
    uploader = BlockBlobUploader(http, url)
    ids = []
    with open(path, "rb") as fh:
        while True:
            data = fh.read(block)
            if not data:
                break
            block_id = _block_id(len(ids))
            _with_retries(lambda: uploader.send_block(block_id, data), (201,), what, sleep)
            ids.append(block_id)
    _with_retries(lambda: uploader.send_commit(ids, content_type), (201,), what, sleep)
    return bare_url(url)


def check_writable(http: BlobHttp, container_url: str, prefix: str, sleep=None) -> None:
    """Prove the output link works BEFORE the run: hours of work should not end
    at a link that never allowed writing. Leaves one small marker file."""
    require_blob_url(container_url, "output link")
    uploader = BlockBlobUploader(http, blob_url(container_url, f"{prefix}/_started.txt"))
    note = b"Anamika started this job. Results are written to this folder when it finishes.\n"
    _with_retries(lambda: uploader.send_block(_block_id(0), note), (201,), "output link", sleep)
    _with_retries(lambda: uploader.send_commit([_block_id(0)], "text/plain"), (201,),
                  "output link", sleep)
