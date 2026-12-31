import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import archive
import refresh

class CollectorTests(unittest.TestCase):
    def test_pagination(self):
        rows=[{"totalResults":2,"startIndex":0,"vulnerabilities":[{"cve":{"id":"a"}}]},
              {"totalResults":2,"startIndex":1,"vulnerabilities":[{"cve":{"id":"b"}}]}]
        with patch.object(refresh,"nvd",side_effect=rows):
            self.assertEqual(len(refresh.fetch_window(dt.datetime.now(dt.timezone.utc),dt.datetime.now(dt.timezone.utc),"pub")),2)
    def test_incomplete_pagination(self):
        with patch.object(refresh,"nvd",return_value={"totalResults":2,"startIndex":0,"vulnerabilities":[]}):
            with self.assertRaises(ValueError):
                refresh.fetch_window(dt.datetime.now(dt.timezone.utc),dt.datetime.now(dt.timezone.utc),"pub")
    def test_missing_metric(self):
        self.assertEqual(refresh.metrics({}),[])
    def test_rejected_and_unknown(self):
        rows=[{"id":"CVE-2026-1111","vulnStatus":"Rejected"},{"id":"CVE-2026-2222"}]
        kev={"vulnerabilities":[{"cveID":"CVE-2026-1111"},{"cveID":"CVE-2026-2222"}]}
        result=refresh.combine(rows,kev,dt.datetime.now(dt.timezone.utc))
        self.assertEqual([(r["id"],r["score"],r["severity"]) for r in result],[("CVE-2026-2222",None,"Unknown")])
    def test_seed_public_only(self):
        seed=json.loads((refresh.ROOT/"content/seed.json").read_text())
        self.assertTrue(all(refresh.CVE_ID.fullmatch(r["id"]) for r in seed["cves"]))
        self.assertNotIn("device_results",seed)

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name)
        self.zone=ZoneInfo("Europe/London")
    def capture(self,time,retention=30):
        return archive.save_capture(self.folder,{"built":time},retention,self.zone)
    def test_retention_gaps(self):
        self.capture("2026-12-01T10:00:00+00:00")
        self.capture("2026-12-10T10:00:00+00:00")
        day=self.capture("2026-12-31T10:00:00+00:00")
        self.assertEqual([x[0] for x in archive.list_captures(self.folder,day,30,self.zone)],["2026-12-31","2026-12-10"])
    def test_latest(self):
        self.capture("2026-12-30T10:00:00+00:00")
        self.capture("2026-12-30T11:00:00+00:00")
        with self.assertRaises(ValueError): self.capture("2026-12-30T09:00:00+00:00")
    def test_bst_day(self):
        self.assertEqual(str(self.capture("2026-07-01T23:30:00+00:00")),"2026-07-02")
    def test_unrelated_file(self):
        file=self.folder/"keep.txt";file.write_text("test")
        self.capture("2026-12-30T10:00:00+00:00",1)
        self.assertTrue(file.exists())
    def test_config(self):
        self.assertEqual(archive.settings(refresh.ROOT)[0],30)
if __name__=="__main__": unittest.main()
