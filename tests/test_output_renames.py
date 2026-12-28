"""Output column renames (config root `output_renames`), applied after SKALD.

Run:  python3 -m unittest discover -s tests
"""
from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.output_renames import apply_output_renames, clean_renames, plan_header  # noqa: E402


class _Dirs:
    def __init__(self, renames, status=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, "output")
        self.cfg = os.path.join(self.tmp.name, "config")
        os.makedirs(self.out)
        os.makedirs(self.cfg)
        with open(os.path.join(self.cfg, "job.json"), "w") as f:
            json.dump({"data_type": "x", "output_renames": renames}, f)
        self.status = os.path.join(self.out, "status.json")
        with open(self.status, "w") as f:
            json.dump(status or {"status": "success"}, f)

    def write(self, name, data, mode="w"):
        with open(os.path.join(self.out, name), mode) as f:
            f.write(data)
        return os.path.join(self.out, name)

    def run(self):
        return apply_output_renames(self.out, self.cfg, self.status)


class TestPlan(unittest.TestCase):
    def test_clean(self):
        ok, skipped = clean_renames({"a": " b ", "c": "", "d": "d", "e": "1x", "f": 3})
        self.assertEqual(ok, {"a": "b"})
        self.assertEqual(set(skipped), {"e", "f"})

    def test_missing_clash_and_case(self):
        out, applied, skipped = plan_header(["Status", "pincode", "age"],
                                            {"status": "aadhaar_no", "age": "PINCODE", "gone": "x"})
        self.assertEqual(out, ["aadhaar_no", "pincode", "age"])
        self.assertEqual(applied, {"status": "aadhaar_no"})
        self.assertEqual(set(skipped), {"age", "gone"})

    def test_swap(self):
        out, applied, _ = plan_header(["a", "b"], {"a": "b", "b": "a"})
        self.assertEqual(out, ["b", "a"])


class TestFiles(unittest.TestCase):
    def test_csv_header_only_body_untouched(self):
        d = _Dirs({"status": "aadhaar_no", "pincode": "mobile_no"})
        body = 'x,"multi\nline",3\r\n' * 1000
        p = d.write("generalized.csv", 'status,"remarks, long",pincode\r\n' + body, mode="w")
        with open(p, "rb") as f:
            original_body = f.read().split(b"\r\n", 1)[1]
        summary = d.run()
        with open(p, "rb") as f:
            raw = f.read()
        head, rest = raw.split(b"\r\n", 1)
        self.assertEqual(next(csv.reader(io.StringIO(head.decode()))), ["aadhaar_no", "remarks, long", "mobile_no"])
        self.assertEqual(rest, original_body)
        self.assertEqual(summary["files"]["generalized.csv"], {"status": "aadhaar_no", "pincode": "mobile_no"})

    def test_csv_bom_and_suppressed_column(self):
        d = _Dirs({"status": "aadhaar_no", "Name": "person"})
        p = d.write("generalized.csv", "\ufeffstatus,age\n1,2\n", mode="w")
        summary = d.run()
        with open(p, "rb") as f:
            self.assertEqual(f.read(), "\ufeffaadhaar_no,age\n1,2\n".encode())
        self.assertIn("Name", summary["skipped"])

    def test_json_records_keep_order(self):
        d = _Dirs({"status": "aadhaar_no"})
        p = d.write("generalized.json", json.dumps([{"id": 1, "status": "x", "z": 2}, {"id": 2, "status": "y"}]))
        d.run()
        with open(p) as f:
            data = json.load(f)
        self.assertEqual(list(data[0]), ["id", "aadhaar_no", "z"])
        self.assertEqual(data[1]["aadhaar_no"], "y")

    def test_xlsx_every_sheet_and_status_named_workbook(self):
        import openpyxl
        d = _Dirs({"status": "aadhaar_no"},
                  status={"status": "success", "outputs": {"restored_workbook_path": "./output/restored.xlsx"}})
        wb = openpyxl.Workbook()
        wb.active.append(["status", "age"]); wb.active.append(["a", 1])
        ws2 = wb.create_sheet("two"); ws2.append(["id", "status"]); ws2.append([1, "b"])
        p = os.path.join(d.out, "restored.xlsx")
        wb.save(p)
        summary = d.run()
        wb = openpyxl.load_workbook(p)
        self.assertEqual([c.value for c in wb.worksheets[0][1]], ["aadhaar_no", "age"])
        self.assertEqual([c.value for c in wb.worksheets[1][1]], ["id", "aadhaar_no"])
        self.assertEqual(wb.worksheets[1]["B2"].value, "b")
        self.assertIn("restored.xlsx", summary["files"])

    def test_other_files_and_no_renames_untouched(self):
        d = _Dirs({})
        p = d.write("generalized.csv", "status\n1\n")
        self.assertEqual(d.run(), {})
        d2 = _Dirs({"status": "aadhaar_no"})
        audit = d2.write("anonymization_audit.json", json.dumps([{"status": 1}]))
        d2.write("generalized.csv", "status\n1\n")
        d2.run()
        with open(audit) as f:
            self.assertEqual(json.load(f), [{"status": 1}])

    def test_status_path_outside_output_is_ignored(self):
        d = _Dirs({"status": "aadhaar_no"}, status={"final_output_path": "../config/job.json"})
        d.run()
        with open(os.path.join(d.cfg, "job.json")) as f:
            self.assertIn("output_renames", json.load(f))


if __name__ == "__main__":
    unittest.main()
