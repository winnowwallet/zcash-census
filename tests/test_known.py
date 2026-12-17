"""Which remembered endpoints are dialled again (scripts/census-known), and how they join a round."""
import json, pathlib, subprocess, sys, tempfile, unittest

KNOWN = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "census-known"


class Known(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def file(self, name, text):
        (self.base / name).write_text(text)
        return str(self.base / name)

    def lines(self, records):
        return "".join(json.dumps(r) + "\n" for r in records)

    def run_known(self, *args):
        result = subprocess.run([sys.executable, str(KNOWN), *args], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.split()

    def choose(self, endpoints, given=()):
        history = self.file("history.json", json.dumps({"schemaVersion": 1, "endpoints": endpoints}))
        round_file = self.file("round.jsonl", self.lines({"host": h, "port": 8233, "result": "refused"} for h in given))
        return self.run_known("--date", "2026-12-20", "--history", history, "--round", round_file)

    def test_reached_lately_is_dialled_and_given_by_the_seeders_is_not(self):
        self.assertEqual(self.choose({"8.8.4.4:8233": {"2026-12-19": [0, 3, 1]}, "1.1.1.1:8233": {"2026-12-19": [3, 3, 3]}},
                                     given=["1.1.1.1"]), ["8.8.4.4:8233"])

    def test_an_endpoint_not_reached_for_fourteen_days_is_dropped_however_often_it_is_tried(self):
        tried = {f"2026-12-{d:02}": [0, 3, 0] for d in range(6, 20)}
        self.assertEqual(self.choose({"8.8.4.4:8233": {**tried, "2026-12-05": [1, 3, 3]}}), [])
        self.assertEqual(self.choose({"8.8.4.4:8233": {**tried, "2026-12-06": [0, 3, 1]}}), ["8.8.4.4:8233"])

    def test_a_day_from_before_reached_was_kept_counts_as_reached(self):
        self.assertEqual(self.choose({"8.8.4.4:8233": {"2026-12-16": [0, 2]}}), ["8.8.4.4:8233"])

    def test_only_public_addresses_the_dialler_can_take(self):
        day = {"2026-12-19": [1, 1, 1]}
        self.assertEqual(self.choose({"10.0.0.1:8233": day, "--seconds:8233": day, "1.1.1.1:8234": day,
                                      "[2606:4700:4700::1111]:8233": day, "[2606:4700:4700::1111]:8234": day}),
                         ["1.1.1.1:8234", "2606:4700:4700::1111"])

    def test_no_history_is_no_endpoints(self):
        round_file = self.file("round.jsonl", "")
        self.assertEqual(self.run_known("--date", "2026-12-20", "--history", str(self.base / "none"), "--round", round_file), [])

    def test_merging_marks_what_was_known_and_never_repeats_an_endpoint(self):
        a, b = ({"host": h, "port": 8233, "result": "refused"} for h in ("1.1.1.1", "8.8.4.4"))
        round_file = self.file("round.jsonl", self.lines([a]))
        self.run_known("--merge", self.file("known.jsonl", self.lines([a, b])), "--round", round_file)
        merged = [json.loads(l) for l in pathlib.Path(round_file).read_text().splitlines()]
        self.assertEqual(merged, [a, {**b, "known": True}])


if __name__ == "__main__":
    unittest.main()
