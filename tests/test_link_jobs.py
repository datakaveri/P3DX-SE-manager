"""Temporary-link jobs (lib/sas_mode.py): a customer's own unencrypted data in,
plain results, logs and keys out to the customer's own storage.

Azure Blob Storage is tests/fake_azure.FakeAzure. It asserts that a SAS request
never carries a token and never follows a redirect.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest import mock

import yaml
from cryptography.fernet import Fernet

from tests.test_folder_upload import DICOM, PNG, SdkFolderCase, skald_section

from lib import sas_mode
from lib.config import config

ACCOUNT = "https://acct.blob.core.windows.net"
READ = "sv=2022-11-02&sr=c&sp=rl&se=2030-01-01&sig=READSECRET%3D"
WRITE = "sv=2022-11-02&sr=c&sp=cw&se=2030-01-01&sig=WRITESECRET%3D"
JOB = "0f8fad5b-d9cb-469f-a165-70867728950e"
KEYS = ("symmetric_keys.json", "fpe_encrypt_keys.json", "tabular_hash_salts.json", "token_vault.json")


class Recognising(unittest.TestCase):
    def test_only_a_placeholder_vault_with_a_real_blob_url(self):
        blob = f"{ACCOUNT}/data/a.csv?{READ}"
        self.assertTrue(sas_mode.is_sas_mode({"keyVaultUrl": "enclave://none", "blobUrl": blob}))
        for urls in ({"keyVaultUrl": "enclave://none", "blobUrl": f"enclave://upload/{JOB}"},
                     {"keyVaultUrl": "https://kv.vault.azure.net/secrets/k", "blobUrl": blob},
                     {"blobUrl": blob}, {"keyVaultUrl": "enclave://none"}, {}, None):
            self.assertFalse(sas_mode.is_sas_mode(urls), urls)

    def test_only_https_azure_blob_links_with_a_token(self):
        for url in (f"{ACCOUNT}/data/a.csv?{READ}", f"{ACCOUNT}/data?{READ}",
                    f"https://acct.z12.blob.core.windows.net/data?{READ}"):
            self.assertEqual(sas_mode.require_blob_url(url), url)
        for url in (f"http://acct.blob.core.windows.net/d/a?{READ}", f"{ACCOUNT}/data/a.csv",
                    f"https://169.254.169.254/metadata?{READ}", f"https://localhost/d/a?{READ}",
                    f"https://acct.blob.core.windows.net@evil.example/d/a?{READ}",
                    f"https://user:pw@acct.blob.core.windows.net/d/a?{READ}",
                    f"https://acct.blob.core.windows.net.evil.example/d/a?{READ}",
                    f"https://evil.example/x.blob.core.windows.net/a?{READ}",
                    f"https://acct.blob.core.windows.net:8443/d/a?{READ}",
                    f"https://.blob.core.windows.net/d/a?{READ}",
                    f"{ACCOUNT}/?{READ}", "https://[bad", "", None):
            with self.assertRaises(sas_mode.LinkError) as ctx:
                sas_mode.require_blob_url(url)
            self.assertNotIn("SECRET", str(ctx.exception))

    def test_scrub(self):
        text = sas_mode.scrub(f"403 Client Error for url: {ACCOUNT}/d/a.csv?{READ} (sig=LOOSE)")
        self.assertIn(f"{ACCOUNT}/d/a.csv", text)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("LOOSE", text)


class LinkJob(SdkFolderCase):
    def setUp(self):
        super().setUp()
        import fetch_data
        from lib.output_stream import BlobHttp
        self.fd = fetch_data
        self.urls_dir, self.cfg_dir, self.ram = (os.path.join(self.dir, d) for d in ("urls", "cfg", "ram"))
        os.makedirs(self.urls_dir)
        os.makedirs(self.cfg_dir)
        os.makedirs(os.path.join(self.ram, "keys"))
        self.http = BlobHttp(session=self.azure)
        self.no_token = mock.Mock(side_effect=AssertionError("no managed identity in a link job"))
        self.compose = os.path.join(self.dir, "docker-compose.yml")
        with open(self.compose, "w") as f:
            f.write("services:\n  app:\n    image: x\n    tmpfs:\n      - /app/keys:mode=0700\n"
                    "    volumes:\n      - /tmp/tee_output:/app/output\n")
        real = self.sdk.prepare_link_compose
        for p in (mock.patch.object(config.paths, "tee_urls", self.urls_dir),
                  mock.patch.object(config.paths, "tee_input_config", self.cfg_dir),
                  mock.patch.object(self.fd, "get_mi_token", self.no_token),
                  mock.patch.object(self.fd, "fetch_fernet_key_from_kv", self.no_token),
                  mock.patch("lib.output_stream.BlobHttp", side_effect=lambda **kw: self.http),
                  mock.patch.object(self.sdk, "_link_ram_dir", return_value=self.ram),
                  mock.patch.object(self.sdk, "prepare_link_compose", lambda: real(self.compose)),
                  mock.patch.object(sas_mode.time, "sleep"),
                  mock.patch.object(self.sdk, "_output_crypto",
                                    {"key": os.urandom(32), "base_iv": os.urandom(12), "run_id": JOB})):
            p.start()
            self.addCleanup(p.stop)

    def job(self, app, path, cfg=None, read=READ, write=WRITE, sample=None):
        p = mock.patch.object(self.sdk, "_compose_url",
                              f"https://raw.githubusercontent.com/datakaveri/Docker-Compose/main/{app}/docker-compose.yml")
        p.start()
        self.addCleanup(p.stop)
        if cfg is not None:
            with open(os.path.join(self.cfg_dir, "generated-config.json"), "w") as f:
                json.dump(cfg, f)
        with open(config.get_path("decrypted_urls"), "w") as f:
            json.dump({"blobUrl": f"{ACCOUNT}/data{path}?{read}", "keyVaultUrl": "enclave://none",
                       "outputContainerUrl": f"{ACCOUNT}/results?{write}",
                       **({"inputFormat": sample} if sample else {})}, f)

    def run_job(self, app):
        """The deploy steps from fetch to clean-up; returns (address, log)."""
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log), \
                mock.patch.object(self.sdk, "_run_application_once", app):
            self.fd.fetch_and_decrypt_tee()
            self.sdk.run_docker_containers()
            address = self.sdk.encrypt_and_upload_output()
            with open(config.get_path("status")) as f:
                self.status = json.load(f)
            self.sdk.finish_link_job()
        self.assertNotIn("SECRET", log.getvalue())
        self.assertNotIn("sig=", log.getvalue())
        self.assertNotIn("SECRET", json.dumps(self.status))
        self.no_token.assert_not_called()
        self.assertFalse(os.path.exists(config.get_path("decrypted_urls")), "links left behind")
        self.assertEqual(os.listdir(self.data), [], "input left behind")
        self.assertFalse(os.path.exists(self.ram), "keys left behind")
        self.assertEqual(address, f"{ACCOUNT}/results/{JOB}/")
        self.assertEqual(self.status["outputs"]["customer_storage"]["folder"], address)
        return address, log.getvalue()

    def results(self):
        return {n[len(JOB) + 1:] for c, n in self.azure.blobs if c == "results"} - {
            "_started.txt", "logs/input_files.txt"}

    def read_report(self):
        listed = self.azure.read("results", f"{JOB}/logs/input_files.txt").decode().split("\n")[:-1]
        return self.status["outputs"]["customer_storage"]["input"], listed

    def out_file(self, name, body="x"):
        path = os.path.join(self.out, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body if isinstance(body, bytes) else body.encode())

    def skald(self, *results, status=None):
        """SKALD 4.x: results, log and diagnostics in output/, keys in /app/keys."""
        def run():
            self.seen = os.listdir(self.data)
            for name, body in results:
                self.out_file(name, body)
            self.out_file("pipeline.log", "log")
            self.out_file("equivalence_class_stats.json", "{}")
            self.out_file("status.json", json.dumps(status or {"status": "success", "outputs": {}}))
            for name in KEYS:
                with open(os.path.join(self.ram, "keys", name), "w") as f:
                    f.write("{}")
        return run

    SIDE = {"logs/pipeline.log", "logs/equivalence_class_stats.json"} | {f"keys/{k}" for k in KEYS}


class EveryApplication(LinkJob):
    CSV = {"data_type": "v", "v": skald_section(insensitive_columns=["id"])}

    def test_table_with_renames_logs_and_keys(self):
        self.azure.put("data", "in/my file.csv", b"id\n1\n")
        self.job("skald", "/in/my%20file.csv", dict(self.CSV, output_renames={"id": "person"}))
        self.run_job(self.skald(("generalized.csv", "id\n1\n")))
        self.assertEqual(self.seen, ["my file.csv"])
        self.assertEqual(self.results(), {"generalized.csv"} | self.SIDE)
        self.assertEqual(self.azure.read("results", f"{JOB}/generalized.csv"), b"person\n1\n")

    def test_key_files_written_beside_the_result_go_to_keys_only(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("skald", "/a.csv", self.CSV)
        self.run_job(self.skald(("generalized.csv", "id\n1\n"),
                                *[(k, "{}") for k in self.sdk._KNOWN_KEY_MATERIAL]))
        self.assertEqual({n for n in self.results() if "/" not in n}, {"generalized.csv"})
        self.assertLessEqual({f"keys/{k}" for k in self.sdk._KNOWN_KEY_MATERIAL}, self.results())

    def test_an_unexpected_file_fails_the_job_instead_of_being_written(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("skald", "/a.csv", self.CSV)
        with self.assertRaises(RuntimeError):
            self.run_job(self.skald(("one.csv", "raw"), ("two.csv", "raw")))
        self.assertEqual(self.results(), set())

    def test_partly_processed_free_text_is_never_written(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("skald", "/a.csv", self.CSV)
        with mock.patch.object(self.sdk, "free_text_artifact_names", return_value={"staged.csv", "audit.json"}):
            self.run_job(self.skald(("generalized.csv", "id\n1\n"), ("staged.csv", "raw"), ("audit.json", "raw")))
        self.assertEqual(self.results(), {"generalized.csv"} | self.SIDE)

    def documents_run(self, mode, census, flag):
        self.azure.put("data", "a.json", b"[{}]")
        self.job("skald", "/a.json", {"data_type": "v", "format": "json", "v": {flag: True}})
        status = {"status": "success", "outputs": {
            "mode": mode, "output_directory": "./output/docs", "key_census": f"./output/docs/{census}"}}
        self.run_job(self.skald(("docs/a.json", "{}"), ("docs/b.json", "{}"),
                                (f"docs/{census}", "p"), status=status))
        self.assertEqual(self.results(), {"documents/a.json", "documents/b.json", census} | self.SIDE)

    def test_nested_json_documents(self):
        self.documents_run("nested_json_deidentification", "nested_json_census.csv", "nested_json")

    def test_fhir_documents(self):
        self.documents_run("fhir_bundle_deidentification", "fhir_bundle_census.csv", "fhir_bundle")

    def test_dp_answer_and_plots(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("differential-privacy", "/a.csv", {"data_type": "v", "v": {}})
        plot = "item_level_kmeans_wcss.png"

        def dp():
            self.out_file(plot, PNG)
            self.out_file("status.json", json.dumps({"status": "success", "result": {"mean": 4.2}}))
        self.run_job(dp)
        self.assertEqual(self.results(), {"result.json", plot})
        self.assertEqual(json.loads(self.azure.read("results", f"{JOB}/result.json")), {"mean": 4.2})
        self.assertEqual(self.status["result"], {"mean": 4.2}, "the page still shows the answer")

    def test_dicom_with_its_keystore_but_not_the_original(self):
        self.azure.put("data", "scan.dcm", DICOM + b"1")
        self.job("skald-dicom", "/scan.dcm", {"format": "dicom"})
        self.run_job(self.fake_container)
        self.assertEqual(self.results(), {"input_deidentified.dcm", "keys/input/keystore/fpe.json"})
        self.assertEqual(self.azure.read("results", f"{JOB}/input_deidentified.dcm"), b"DEID1")

    def test_image(self):
        self.azure.put("data", "car.png", PNG)
        self.job("skald-image", "/car.png")
        with open(os.path.join(self.cfg_dir, "pipeline_config.json"), "w") as f:
            json.dump({"mask_mode": "blur"}, f)
        self.run_job(lambda: self.out_file("car.png", PNG))
        self.assertEqual(self.results(), {"car.png"})

    def test_first_pass_writes_nothing(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("skald", "/a.csv", self.CSV)
        self.fd.fetch_and_decrypt_tee()
        self.skald(status={"status": "success", "phase": "awaiting_pass2",
                           "outputs": {"parameter_grid": []}})()
        self.assertIsNone(self.sdk.encrypt_and_upload_output())
        self.assertEqual(self.results(), set())


class Folders(LinkJob):
    def test_a_whole_container_of_tables(self):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.azure.put("data", "b.csv", b"id\n2\n")
        self.job("skald", "/", EveryApplication.CSV, sample="csv")
        self.run_job(self.skald(("generalized.csv", "id\n1\n")))
        self.assertEqual(self.seen, ["data.csv"])
        self.assertIn("generalized.csv", self.results())
        self.assertEqual(self.read_report()[0], {"files": 2, "records": 2})

    def refused(self, pattern, path="/", cfg=None, app="skald", **kw):
        self.job(app, path, cfg or EveryApplication.CSV, **kw)
        with self.assertRaisesRegex(ValueError, pattern):
            self.fd.fetch_and_decrypt_tee()

    def test_one_folder_is_read_and_loose_files_beside_it_ignored(self):
        self.azure.put("data", "visits/a.csv", b"id\n1\n")
        self.azure.put("data", "visits/2025/b.csv", b"id\n2\n")
        self.azure.put("data", "readme.pdf", b"%PDF")
        self.azure.put("data", "other.csv", b"ward\nW1\n")
        self.job("skald", "/", EveryApplication.CSV, sample="csv")
        self.run_job(self.skald(("generalized.csv", "id\n1\n2\n")))
        self.assertEqual(self.read_report(), (
            {"files": 2, "records": 2, "ignored_files": 2}, ["2025/b.csv", "a.csv"]))

    def test_one_dicom_folder_file_by_file_from_a_container_link(self):
        self.azure.put("data", "ct/s/2.dcm", DICOM + b"2")
        self.azure.put("data", "notes.txt", b"x")
        self.job("skald-dicom", "/", {"format": "dicom"}, sample="dicom")
        self.run_job(self.fake_container)
        self.assertIn("s/2_anonymised.dcm", self.results())
        self.assertEqual(self.status["outputs"]["customer_storage"]["input"],
                         {"files": 1, "ignored_files": 1})

    def test_several_folders_are_refused_by_name(self):
        for name in ("a/1.csv", "b/2.csv", "c.csv"):
            self.azure.put("data", name, b"id\n1\n")
        self.refused(r"holds 2 folders \('a', 'b'\) and one was expected")
        self.assertEqual(self.azure.gets(), [])

    def test_empty_folder_and_empty_container(self):
        self.refused("the container has no files")
        self.refused("the container has no files", path="")
        self.azure.put("data", "visits", b"", meta={"hdi_isfolder": "true"})
        self.refused("folder 'visits' in the container has no files")
        self.azure.put("data", "loose.csv", b"id\n1\n")
        self.refused("folder 'visits' in the container has no files")

    def test_data_of_another_type_than_the_sample(self):
        self.azure.put("data", "a.json", b"[]")
        for path in ("/", "", "/a.json"):
            self.refused("the data is json but the uploaded sample was csv", path=path, sample="csv")
        self.azure.put("data", "scan.dcm", DICOM)
        self.refused("mix|types")

    def test_a_single_file_with_other_columns_than_the_sample(self):
        two = {"data_type": "t", "t": {"insensitive_columns": ["id"], "suppress": ["name"]}}
        self.azure.put("data", "a.csv", b"id,name,phone\n1,x,2\n")
        self.refused(r"does not match the uploaded sample \(columns not in the sample: 'phone'\)", "/a.csv", two)
        self.assertEqual(os.listdir(self.data), [], "nothing is left for the application to release")
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.refused("columns missing: 'name'", "/a.csv", two)
        self.refused("columns missing: 'name'", "/", two)
        self.azure.put("data", "a.json", b'[{"id": 1}, {"id": 2, "phone": "]"}]')
        self.refused("not in the sample: 'phone'", "/a.json", two)

    def test_a_large_json_list_is_read_across_buffers(self):
        path = os.path.join(self.dir, "big.json")
        with open(path, "w") as f:
            json.dump([{"id": i, "note": "x" * 700} for i in range(4000)] + [{"last": 1}], f, indent=1)
        self.assertEqual(self.fd_bundle()._json_array_keys(path), ["id", "note", "last"])
        for bad in ('{"id": 1}', '[1]', '[{"id": 1}', '[{"id": 1} {"id": 2}]', ''):
            with open(path, "w") as f:
                f.write(bad)
            with self.assertRaises(self.fd_bundle().FolderError, msg=bad):
                self.fd_bundle()._json_array_keys(path)

    @staticmethod
    def fd_bundle():
        from lib import folder_bundle
        return folder_bundle

    def test_one_file_from_a_container_link(self):
        self.azure.put("data", "sub/only.csv", b"id\n1\n")
        self.job("skald", "", EveryApplication.CSV, sample="csv")
        self.run_job(self.skald(("generalized.csv", "id\n1\n")))
        self.assertEqual(self.seen, ["only.csv"])
        self.assertEqual(self.read_report(), ({"files": 1}, ["sub/only.csv"]))
        self.azure.put("data", "notes.pdf", b"%PDF")
        self.refused(r"holds 2 files \('notes.pdf', 'sub/only.csv'\) and one file was expected", "")

    def test_one_file_expected_but_several_found(self):
        for name in ("a.csv", "b.csv", "x/c.csv", "x/d.csv"):
            self.azure.put("data", name, b"id\n1\n")
        self.job("skald", "", EveryApplication.CSV)
        with self.assertRaisesRegex(ValueError, r"holds 4 files \('a.csv', 'b.csv', 'x/c.csv', \.\.\.\).*Folder"):
            self.fd.fetch_and_decrypt_tee()
        self.assertEqual(self.azure.gets(), [])

    def test_container_link_without_a_usable_file_or_without_list(self):
        self.azure.put("data", "scan.dcm", DICOM)
        self.job("skald", "", EveryApplication.CSV)
        with self.assertRaisesRegex(ValueError, "scan.dcm' is not a file this job can read"):
            self.fd.fetch_and_decrypt_tee()
        self.job("skald", "", EveryApplication.CSV, read=READ.replace("sp=rl", "sp=r"))
        with self.assertRaisesRegex(ValueError, "does not allow listing") as ctx:
            self.fd.fetch_and_decrypt_tee()
        self.assertNotIn("SECRET", str(ctx.exception))

    def test_a_folder_reports_what_it_read_and_identical_files(self):
        self.azure.put("data", "in/a.csv", b"id\n1\n2\n")
        self.azure.put("data", "in/copy/a.csv", b"id\n1\n2\n")
        self.azure.put("data", "in/copy/b.csv", b"id\n3\n4\n")
        self.job("skald", "/in/", EveryApplication.CSV)
        self.run_job(self.skald(("generalized.csv", "id\n1\n")))
        report, names = self.read_report()
        self.assertEqual(report, {"files": 3, "records": 6, "identical_files": 1})
        self.assertEqual(sorted(names), ["a.csv", "copy/a.csv", "copy/b.csv"])

    def test_a_folder_with_encrypted_columns(self):
        self.azure.put("data", "a.csv", b"id,phone,email\n1,2,x\n")
        self.azure.put("data", "b.csv", b"id,phone,email\n2,3,y\n")
        self.job("skald", "/", {"data_type": "t", "t": {
            "insensitive_columns": ["id"],
            "encrypt": [{"phone": {"format_preserving": True}}, "email"]}})
        self.run_job(self.skald(("generalized.csv", "id\n1\n2\n")))
        self.assertIn("generalized.csv", self.results())

    def test_a_column_the_config_does_not_name_is_still_refused(self):
        self.azure.put("data", "a.csv", b"id,ward\n1,W1\n")
        self.job("skald", "/", {"data_type": "t", "t": {
            "insensitive_columns": ["id"], "encrypt": [{"phone": {"format_preserving": False}}]}})
        with self.assertRaisesRegex(ValueError, "never mentions.*ward.*first in 'a.csv'"):
            self.fd.fetch_and_decrypt_tee()

    def test_a_dicom_folder_file_by_file(self):
        self.azure.put("data", "ct/1.dcm", DICOM + b"1")
        self.azure.put("data", "ct/s/2.dcm", DICOM + b"2")
        self.azure.put("data", "ct/bad.dcm", DICOM + b"BROKEN")
        self.job("skald-dicom", "/ct/", {"format": "dicom"})
        self.run_job(self.fake_container)
        self.assertEqual(self.results(), {
            "1_anonymised.dcm", "s/2_anonymised.dcm", "_manifest.json",
            "keys/1_anonymised.dcm/input/keystore/fpe.json",
            "keys/s/2_anonymised.dcm/input/keystore/fpe.json"})
        self.assertEqual(self.status["outputs"]["folder"]["files_failed"], 1)
        self.assertEqual(self.status["outputs"]["customer_storage"]["input"], {"files": 3})

    def test_no_fixed_limits_but_the_disk_is_checked_before_any_download(self):
        self.azure.put("data", "a.csv", b"id\n1\n", size=200 * sas_mode.GB)
        self.job("skald", "/", EveryApplication.CSV)
        with self.assertRaisesRegex(ValueError, "too large for this machine: 200.0 GB"):
            self.fd.fetch_and_decrypt_tee()
        self.assertEqual(self.azure.gets(), [])


class EncryptedCloudFile(LinkJob):
    """Not a link job: our own storage and Key Vault. Compared with the sample
    only when the page sent the sample's type."""

    TWO = {"data_type": "t", "t": {"insensitive_columns": ["id"], "suppress": ["name"]}}

    def fetch(self, name, body, sample):
        self.job("skald", "/x", self.TWO)
        with open(config.get_path("decrypted_urls"), "w") as f:
            json.dump({"blobUrl": f"{ACCOUNT}/data/{name}", "keyVaultUrl": "https://kv.vault.azure.net/secrets/k",
                       "outputContainerUrl": f"{ACCOUNT}/results", **({"inputFormat": sample} if sample else {})}, f)
        key = Fernet.generate_key()

        def download(url, path):
            with open(path, "wb") as f:
                f.write(Fernet(key).encrypt(body))
        with mock.patch.object(self.fd, "download_blob", side_effect=download) as self.dl, \
                mock.patch.object(self.fd, "fetch_fernet_key_from_kv", return_value=key):
            self.fd.fetch_and_decrypt_tee()

    def test_a_matching_file(self):
        self.fetch("a.csv.enc", b"id,name\n1,x\n", "csv")
        self.assertEqual(os.listdir(self.data), ["a.csv"])

    def test_other_columns_or_type_are_refused(self):
        with self.assertRaisesRegex(ValueError, "Input rejected.*not in the sample: 'phone'"):
            self.fetch("a.csv.enc", b"id,name,phone\n1,x,2\n", "csv")
        self.assertEqual(os.listdir(self.data), [])
        with self.assertRaisesRegex(ValueError, "the data is json but the uploaded sample was csv"):
            self.fetch("a.json.enc", b"[]", "csv")
        self.dl.assert_not_called()

    def test_a_job_that_names_no_sample_is_unchanged(self):
        self.fetch("a.csv.enc", b"id,name,phone\n1,x,2\n", None)
        self.assertEqual(os.listdir(self.data), ["a.csv"])


class Failures(LinkJob):
    def fails(self, pattern, **kw):
        self.azure.put("data", "a.csv", b"id\n1\n")
        self.job("skald", "/a.csv", EveryApplication.CSV, **kw)
        with self.assertRaisesRegex(ValueError, pattern) as ctx:
            self.fd.fetch_and_decrypt_tee()
        self.assertNotIn("SECRET", str(ctx.exception))
        self.assertEqual(os.listdir(self.data), [])

    def test_expired_read_link(self):
        self.fails("refused the data link.*expired", read=READ.replace("2030", "2020"))

    def test_output_link_that_cannot_write_fails_before_the_download(self):
        self.fails("refused the output link.*permission", write=WRITE.replace("sp=cw", "sp=r"))
        self.assertEqual(self.azure.gets(), [])

    def test_a_file_that_is_not_what_it_says(self):
        self.azure.put("data", "a.json", b"gAAAAAB-encrypted")
        self.job("skald", "/a.json", {"format": "json"})
        with self.assertRaisesRegex(ValueError, "not a JSON file"):
            self.fd.fetch_and_decrypt_tee()
        self.assertEqual(os.listdir(self.data), [])

    def test_unreachable_storage_never_quotes_the_link(self):
        def boom(*a, **k):
            raise OSError(f"cannot reach {ACCOUNT}/data/a.csv?{READ}")
        with mock.patch.object(self.azure, "request", boom):
            self.fails("could not reach the output link: OSError")

    def test_the_callback_error_is_scrubbed(self):
        with mock.patch.object(self.sdk, "_callback_config", return_value=("http://mw", "s")), \
                mock.patch.object(self.sdk.requests, "post") as post:
            self.sdk.report_job_complete(JOB, error=f"404 for url {ACCOUNT}/d/a?{READ}")
        self.assertNotIn("SECRET", json.dumps(post.call_args.kwargs["json"]))

    def test_other_jobs_are_not_cleaned_up(self):
        with open(config.get_path("decrypted_urls"), "w") as f:
            json.dump({"blobUrl": f"{ACCOUNT}/d/a.enc", "keyVaultUrl": "https://kv.vault.azure.net/s"}, f)
        self.sdk.finish_link_job()
        self.assertTrue(os.path.exists(config.get_path("decrypted_urls")))


class Transfers(LinkJob):
    def test_ranges_and_blocks_survive_brief_storage_errors(self):
        body = os.urandom(1000)
        self.azure.put("data", "a.bin", body)
        path = os.path.join(self.dir, "a.bin")
        with mock.patch.object(sas_mode, "READ_RANGE", 300), mock.patch.object(sas_mode, "WRITE_BLOCK", 300):
            self.azure.fail_next = [503, 500]
            self.assertEqual(sas_mode.download(self.http, f"{ACCOUNT}/data/a.bin?{READ}", path), 1000)
            self.azure.fail_next = [503]
            url = sas_mode.upload(self.http, f"{ACCOUNT}/results?{WRITE}", "x/a b.bin", path)
        self.assertEqual(url, f"{ACCOUNT}/results/x/a%20b.bin")
        self.assertEqual(self.azure.read("results", "x/a b.bin"), body)

    def test_a_file_replaced_half_way_is_refused(self):
        self.azure.put("data", "a.bin", b"1" * 600)
        path = os.path.join(self.dir, "a.bin")
        with mock.patch.object(sas_mode, "READ_RANGE", 300), \
                self.assertRaisesRegex(sas_mode.LinkError, "changed while"):
            sas_mode.download(self.http, f"{ACCOUNT}/data/a.bin?{READ}", path,
                              on_size=lambda n: self.azure.change("data", "a.bin", b"2" * 600))
        self.assertFalse(os.path.exists(path))


class Compose(LinkJob):
    def test_skald_gets_a_readable_ram_keys_folder_and_a_memory_figure(self):
        self.job("skald", "/a.csv")
        self.sdk.prepare_link_compose()
        self.sdk.prepare_link_compose()    # a retry must not stack mounts
        with open(self.compose) as f:
            svc = yaml.safe_load(f)["services"]["app"]
        self.assertNotIn("tmpfs", svc)
        self.assertEqual(svc["volumes"], ["/tmp/tee_output:/app/output", f"{self.ram}/keys:/app/keys",
                                          f"{self.ram}/meminfo:/proc/meminfo:ro"])
        with open(os.path.join(self.ram, "meminfo")) as f:
            kb = next(int(l.split()[1]) for l in f if l.startswith("MemAvailable:"))
        self.assertLessEqual(kb * 1024, self.sdk._LINK_SKALD_MEMORY)


if __name__ == "__main__":
    unittest.main()
