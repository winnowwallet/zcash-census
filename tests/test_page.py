"""The page (scripts/census-page): what it shows, that a stranger's text is escaped, the state before any census,
and what it will and will not overwrite."""
import json, pathlib, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "scripts" / "census-page"
PUBLISH = ROOT / "scripts" / "census-publish"
KEY = "ab" * 32
TIP = 3_644_000


def accepted(host, agent="/Zebra:7.2.0/"):
    return {"host": host, "port": 8233, "result": "accepted", "ms": 300, "version": 170190, "services": 1,
            "userAgent": agent, "height": TIP, "usable": True}


def refused(host):
    return {"host": host, "port": 8233, "result": "refused", "ms": 40, "detail": "closed at once"}


class Page(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.census = self.base / "census"
        self.site = self.base / "site"
        self.key = self.base / "signing-public-key.txt"

    def tearDown(self):
        self.temp.cleanup()

    def publish(self, date, open_records):
        records = [refused(f"198.51.{i}.7") for i in range(1, 31)] + open_records
        path = self.base / f"round-{date}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in records))
        done = subprocess.run([sys.executable, str(PUBLISH), "--date", date, "--round", str(path), "--dir", str(self.census)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        (self.census / "peers.json.sig").write_text("{}\n")

    def build(self):
        return subprocess.run([sys.executable, str(PAGE), "--dir", str(self.census), "--site", str(self.site),
                               "--public-key-file", str(self.key)], capture_output=True, text=True)

    def test_before_any_census(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        page = (self.site / "index.html").read_text()
        self.assertIn("No census has been published yet.", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("signing-public-key.txt", page)
        self.assertEqual(sorted(p.name for p in self.site.iterdir()), ["census", "index.html"])

    def test_a_published_census(self):
        self.publish("2026-12-01", [accepted("8.8.4.4")])
        self.publish("2026-12-03", [accepted("8.8.4.4"), accepted("2606:4700:4700::1111", agent="/Zakura:1.9.0/")])
        self.key.write_text(KEY.upper() + "\n")
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        page = (self.site / "index.html").read_text()
        for expected in ("3 December 2026", "8.8.4.4:8233", "[2606:4700:4700::1111]:8233", "/Zakura:1.9.0/", "3,644,000",
                         "Zakura 1 · Zebra 1", "census/2026-12-01.json", "census/peers.json.sig", KEY,
                         "2026-12-03: 2 of 32 accepted", "<svg"):
            self.assertIn(expected, page)
        self.assertNotIn("<script", page)
        self.assertEqual(page.count("<rect"), 4)        # two days, two bars each; 2 December is a gap
        copied = sorted(p.name for p in (self.site / "census").iterdir())
        self.assertEqual(copied, ["2026-12-01.json", "2026-12-03.json", "history.json", "index.json", "peers.json", "peers.json.sig"])
        self.assertEqual((self.site / "census" / "peers.json").read_bytes(), (self.census / "peers.json").read_bytes())
        self.assertEqual((self.site / "signing-public-key.txt").read_text(), KEY + "\n")

    def test_what_a_peer_says_of_itself_is_escaped(self):
        self.publish("2026-12-01", [accepted("8.8.4.4", agent='/<script>alert(1)</script>"&:1/')])
        self.assertEqual(self.build().returncode, 0)
        page = (self.site / "index.html").read_text()
        self.assertNotIn("<script", page)
        self.assertIn("/&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;:1/", page)

    def test_what_it_overwrites(self):
        self.publish("2026-12-01", [accepted("8.8.4.4")])
        self.assertEqual(self.build().returncode, 0)
        (self.site / "stale.txt").write_text("from an earlier build")
        self.assertEqual(self.build().returncode, 0)
        self.assertFalse((self.site / "stale.txt").exists())
        # a directory that is not this page's is left alone
        other = self.base / "other"
        other.mkdir()
        (other / "notes.txt").write_text("mine")
        result = subprocess.run([sys.executable, str(PAGE), "--dir", str(self.census), "--site", str(other)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual((other / "notes.txt").read_text(), "mine")

    def test_refusals(self):
        self.publish("2026-12-01", [accepted("8.8.4.4")])
        (self.census / "peers.json.sig").unlink()
        self.assertEqual(self.build().returncode, 1)
        (self.census / "peers.json.sig").write_text("{}\n")
        self.key.write_text("not a key\n")
        self.assertEqual(self.build().returncode, 1)
        self.key.unlink()
        peers = json.loads((self.census / "peers.json").read_text())
        (self.census / "peers.json").write_text(json.dumps(dict(peers, date="2026-11-30")))
        self.assertEqual(self.build().returncode, 1)
        self.assertFalse(self.site.exists())


if __name__ == "__main__":
    unittest.main()
