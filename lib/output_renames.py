"""Rename columns in a tabular result, after anonymisation, before upload.

The privacy assistant warns when a column's name does not match its values (a
"status" column of Aadhaar numbers) and lets the user give it a better name in
the output. The job config carries that as a root-level map:

    "output_renames": {"status": "aadhaar_no", "pincode": "mobile_no"}

SKALD never sees it — it validates only its own section's keys — so every
technique runs on the original names and only the files the requester gets back
are renamed: SKALD's `generalized.csv`, and the format-matched `.json` / `.xlsx`
(or restored workbook) that status.json names.

A rename never fails the job: the anonymised result is already correct, and a
name is cosmetic next to it. Entries that cannot be applied (not a string, a
clash with another column, a column SKALD suppressed) are skipped and reported
in the returned summary, which the caller logs.

Not renamed: nested-JSON documents (paths, not columns), DICOM, images, FHIR
(names fixed by their standards), and status.json's own statistics.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import tempfile
from typing import Dict, Iterable, List, Optional, Tuple

# Same rule the UI applies (utils/columnRenames.ts): starts with a letter; letters,
# digits, space, _ . -; at most 64 characters. Re-checked here: the config is
# user-controlled and these names end up in a header a spreadsheet will open.
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9 _.\-]{0,63}$")

_RESULT_PATH_KEYS = ("restored_workbook_path", "format_matched_output_path", "final_output_path")
_TABULAR_EXT = (".csv", ".json", ".xlsx", ".xlsm")


def read_renames(config_dir: str) -> Dict[str, str]:
    """`output_renames` from the job config in the bundle's config directory."""
    try:
        names = sorted(os.listdir(config_dir))
    except OSError:
        return {}
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(config_dir, name), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("output_renames"), dict):
            return data["output_renames"]
    return {}


def clean_renames(raw: dict) -> Tuple[Dict[str, str], Dict[str, str]]:
    """(usable renames, skipped: old -> reason)."""
    ok: Dict[str, str] = {}
    skipped: Dict[str, str] = {}
    for old, new in (raw or {}).items():
        if not isinstance(old, str) or not isinstance(new, str):
            skipped[str(old)] = "not a string"
            continue
        new = new.strip()
        if not new or new == old:
            continue
        if not _NAME.match(new):
            skipped[old] = "invalid name"
            continue
        ok[old] = new
    return ok, skipped


def plan_header(header: List[str], renames: Dict[str, str]) -> Tuple[List[str], Dict[str, str], Dict[str, str]]:
    """New header, applied renames and skipped ones for one table.

    A rename matches its column exactly, else case-insensitively (in case the
    writer changed case). It is skipped if its column is not there (suppressed),
    or if the new name would collide, case-insensitively, with another column of
    the result after all renames.
    """
    exact = {h: i for i, h in enumerate(header)}
    folded: Dict[str, List[int]] = {}
    for i, h in enumerate(header):
        folded.setdefault(h.lower(), []).append(i)

    target: Dict[int, Tuple[str, str]] = {}
    skipped: Dict[str, str] = {}
    for old, new in renames.items():
        if old in exact:
            target[exact[old]] = (old, new)
        elif len(folded.get(old.lower(), [])) == 1:
            target[folded[old.lower()][0]] = (old, new)
        else:
            skipped[old] = "column not in the result"

    out = [target[i][1] if i in target else h for i, h in enumerate(header)]
    counts: Dict[str, int] = {}
    for h in out:
        counts[h.lower()] = counts.get(h.lower(), 0) + 1
    for i, (old, new) in list(target.items()):
        if counts[new.lower()] > 1:
            skipped[old] = f"'{new}' would clash with another column"
            out[i] = header[i]
            del target[i]
    applied = {old: new for old, new in target.values()}
    return out, applied, skipped


# --------------------------------------------------------------------------- writers

def _rename_csv(path: str, renames: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Rewrite only the header record; the rest of the file is copied byte for byte."""
    with open(path, "rb") as src:
        raw = b""
        while True:  # the header ends where the first full CSV record does
            line = src.readline()
            raw += line
            text = raw.decode("utf-8-sig", errors="strict")
            rows = list(csv.reader(io.StringIO(text)))
            if not line or (rows and text.count('"') % 2 == 0):
                break
        if not rows:
            return {}, {}
        header = rows[0]
        new_header, applied, skipped = plan_header(header, renames)
        if not applied:
            return applied, skipped
        bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
        eol = b"\r\n" if raw.endswith(b"\r\n") else b"\n"
        buf = io.StringIO()
        csv.writer(buf, lineterminator="").writerow(new_header)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".rename-")
        with os.fdopen(fd, "wb") as dst:
            dst.write(bom + buf.getvalue().encode("utf-8") + eol)
            shutil.copyfileobj(src, dst, 1024 * 1024)
    shutil.copymode(path, tmp)
    os.replace(tmp, path)
    return applied, skipped


def _rename_keys(record: dict, mapping: Dict[str, str]) -> dict:
    return {mapping.get(k, k): v for k, v in record.items()}


def _rename_json(path: str, renames: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """An array of flat records, or an object holding one; key order is kept."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    def records_of(d) -> Optional[list]:
        if isinstance(d, list):
            return d
        if isinstance(d, dict):
            for v in d.values():
                if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                    return v
        return None

    records = records_of(data)
    if not records or not all(isinstance(r, dict) for r in records):
        return {}, {old: "result is not a list of records" for old in renames}

    header: List[str] = []
    seen = set()
    for r in records:
        for k in r:
            if k not in seen:
                seen.add(k)
                header.append(k)
    new_header, applied, skipped = plan_header(header, renames)
    if not applied:
        return applied, skipped
    mapping = {old: new for old, new in zip(header, new_header) if old != new}
    for i, r in enumerate(records):
        records[i] = _rename_keys(r, mapping)

    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".rename-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    shutil.copymode(path, tmp)
    os.replace(tmp, path)
    return applied, skipped


def _rename_xlsx(path: str, renames: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Row 1 of every sheet. A restored workbook has one sheet per input sheet,
    each with its own header, so each is planned on its own."""
    import openpyxl  # only Excel results need it

    wb = openpyxl.load_workbook(path)
    applied_all: Dict[str, str] = {}
    skipped_all: Dict[str, str] = {}
    for ws in wb.worksheets:
        cells = next(ws.iter_rows(min_row=1, max_row=1), ())
        header = ["" if c.value is None else str(c.value) for c in cells]
        new_header, applied, skipped = plan_header(header, renames)
        for cell, old, new in zip(cells, header, new_header):
            if old != new:
                cell.value = new
        applied_all.update(applied)
        skipped_all.update(skipped)
    # A column found on some sheet was renamed; it is not "missing" overall.
    skipped_all = {k: v for k, v in skipped_all.items() if k not in applied_all}
    if applied_all:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".rename-", suffix=".xlsx")
        os.close(fd)
        wb.save(tmp)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    return applied_all, skipped_all


_WRITERS = {".csv": _rename_csv, ".json": _rename_json, ".xlsx": _rename_xlsx, ".xlsm": _rename_xlsx}


def result_files(output_dir: str, status_path: str) -> List[str]:
    """SKALD's tabular result files: generalized.* and whatever status.json names."""
    names = set()
    try:
        for n in os.listdir(output_dir):
            if n.startswith("generalized.") and n.lower().endswith(_TABULAR_EXT):
                names.add(n)
    except OSError:
        return []
    try:
        with open(status_path) as f:
            status = json.load(f)
    except (OSError, ValueError):
        status = None
    sections = []
    if isinstance(status, dict):
        if isinstance(status.get("outputs"), dict):
            sections.append(status["outputs"])
        sections.append(status)
    for section in sections:
        for key in _RESULT_PATH_KEYS:
            raw = section.get(key)
            if isinstance(raw, str) and raw.strip():
                n = os.path.basename(raw.strip())
                if n.lower().endswith(_TABULAR_EXT):
                    names.add(n)
    out_real = os.path.realpath(output_dir)
    files = []
    for n in sorted(names):
        p = os.path.join(output_dir, n)
        # status.json is written by the container: only files really inside output/.
        if os.path.isfile(p) and os.path.dirname(os.path.realpath(p)) == out_real:
            files.append(p)
    return files


def apply_output_renames(output_dir: str, config_dir: str, status_path: str) -> dict:
    """Rename columns in every tabular result file. Returns a summary to log:
    {"files": {name: {old: new}}, "skipped": {old: reason}}; empty if no renames."""
    renames, skipped = clean_renames(read_renames(config_dir))
    if not renames:
        return {"files": {}, "skipped": skipped} if skipped else {}
    summary: dict = {"files": {}, "skipped": dict(skipped)}
    applied_any: set = set()
    for path in result_files(output_dir, status_path):
        writer = _WRITERS.get(os.path.splitext(path)[1].lower())
        if writer is None:
            continue
        try:
            applied, file_skipped = writer(path, renames)
        except Exception as exc:  # a name is never worth failing the job over
            summary["skipped"].update({old: f"{os.path.basename(path)}: {exc}" for old in renames})
            continue
        if applied:
            summary["files"][os.path.basename(path)] = applied
            applied_any.update(applied)
        for old, why in file_skipped.items():
            summary["skipped"].setdefault(old, why)
    summary["skipped"] = {k: v for k, v in summary["skipped"].items() if k not in applied_any}
    return summary
