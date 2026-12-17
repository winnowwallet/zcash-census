"""The publisher (scripts/census-publish), on rounds made here: what it lists, how it scores, and each way it
refuses. No network and no built tool."""
import datetime, json, pathlib, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PUBLISH = ROOT / "scripts" / "census-publish"
TIP = 3_644_000


def accepted(host, height=TIP, agent="/Zebra:7.2.0/", usable=True, port=8233):
    return {"host": host, "port": port, "result": "accepted", "ms": 300, "version": 170190, "services": 1,
            "userAgent": agent, "height": height, "usable": usable}


def refused(host, port=8233):
    return {"host": host, "port": port, "result": "refused", "ms": 40, "detail": "closed at once"}


def full_round(open_hosts, extra=()):
    """Thirty endpoints that refuse, the `open_hosts` that accept, and whatever else is given."""
    records = [refused(f"198.51.{i}.7") for i in range(1, 31)] + [accepted(h) for h in open_hosts] + list(extra)
    return records


class Publish(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.dir = self.base / "census"
        self.count = 0

    def tearDown(self):
        self.temp.cleanup()

    def round_file(self, records):
        self.count += 1
        path = self.base / f"round-{self.count}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in records))
        return str(path)

    def publish(self, date, rounds):
        args = [sys.executable, str(PUBLISH), "--date", date, "--dir", str(self.dir)]
        for records in rounds:
            args += ["--round", self.round_file(records)]
        return subprocess.run(args, capture_output=True, text=True)

    def read(self, name):
        return json.loads((self.dir / name).read_text())

    def test_lists_what_accepted_and_scores_it(self):
        a, b, c = "8.8.4.4", "1.1.1.1", "9.9.9.9"
        result = self.publish("2026-12-01", [full_round([a, b]), full_round([a]), full_round([a, c])])
        self.assertEqual(result.returncode, 0, result.stderr)
        peers = self.read("peers.json")
        self.assertEqual((peers["schemaVersion"], peers["chain"], peers["network"], peers["date"], peers["tip"], peers["rounds"]),
                         (1, "zcash", "mainnet", "2026-12-01", TIP, 3))
        listed = {p["host"]: p for p in peers["peers"]}
        self.assertEqual(set(listed), {a, b, c})
        self.assertEqual((listed[a]["accepted"], listed[a]["tried"], listed[a]["score"]), (3, 3, 1.0))
        # b and c were each given by the seeders in one round only, and accepted in it
        self.assertEqual((listed[b]["accepted"], listed[b]["tried"]), (1, 1))
        self.assertEqual([p["host"] for p in peers["peers"]][0], a)
        day = self.read("2026-12-01.json")
        self.assertEqual((day["endpoints"], day["acceptedOnce"], day["listed"], day["observedTip"]), (33, 3, 3, TIP))
        self.assertEqual(day["rounds"][0]["accepted"], 2)
        self.assertEqual(day["families"], {"Zebra": 3})
        self.assertEqual(len(self.read("index.json")["days"]), 1)

    def test_an_endpoint_refused_in_some_rounds_scores_below_one(self):
        a, b = "8.8.4.4", "1.1.1.1"
        rounds = [full_round([a, b]), full_round([a], extra=[refused(b)]), full_round([a], extra=[refused(b)])]
        self.assertEqual(self.publish("2026-12-01", rounds).returncode, 0)
        listed = {p["host"]: p for p in self.read("peers.json")["peers"]}
        self.assertEqual((listed[b]["accepted"], listed[b]["tried"], listed[b]["score"]), (1, 3, 0.333))
        self.assertEqual(self.read("history.json")["endpoints"]["1.1.1.1:8233"], {"2026-12-01": [1, 3, 3]})

    def test_the_score_is_over_fourteen_days_and_history_keeps_thirty(self):
        a = "8.8.4.4"
        day0 = datetime.date(2026, 11, 1)
        for offset in range(0, 31, 5):
            date = (day0 + datetime.timedelta(days=offset)).isoformat()
            # refused on the first three days published, accepted after
            rounds = [full_round(["1.1.1.1"], extra=[refused(a)])] if offset < 15 else [full_round([a, "1.1.1.1"])]
            self.assertEqual(self.publish(date, rounds).returncode, 0, date)
        history = self.read("history.json")["endpoints"]["8.8.4.4:8233"]
        self.assertEqual(sorted(history), ["2026-11-06", "2026-11-11", "2026-11-16", "2026-11-21", "2026-11-26", "2026-12-01"])
        listed = {p["host"]: p for p in self.read("peers.json")["peers"]}
        # the last fourteen days are 18 November to 1 December: three days tried, all accepted
        self.assertEqual((listed[a]["score"], listed[a]["days"]), (1.0, 3))

    def test_what_is_not_listed(self):
        rounds = [full_round(["8.8.4.4"], extra=[
            accepted("1.1.1.1", height=TIP - 5000),                 # far behind
            accepted("9.9.9.9", usable=False),                      # the wallet would refuse it
            accepted("10.0.0.5"),                                   # not a public address
            accepted("224.0.0.1"),                                  # IPv4 multicast
            accepted("ff0e::1"),                                    # IPv6 multicast
            accepted("::ffff:8.8.4.4"),                             # IPv4-mapped IPv6
            accepted("seed.example.org"),                           # a name
            accepted("2606:4700:4700::1111"),                       # public IPv6: listed
        ])]
        self.assertEqual(self.publish("2026-12-01", rounds).returncode, 0)
        self.assertEqual({p["host"] for p in self.read("peers.json")["peers"]}, {"8.8.4.4", "2606:4700:4700::1111"})
        self.assertIn("[2606:4700:4700::1111]:8233", self.read("history.json")["endpoints"])

    def test_two_node_syncing_median_resilience(self):
        rounds = [full_round(["8.8.4.4"], extra=[accepted("1.1.1.1", height=TIP - 1000)])]
        result = self.publish("2026-12-01", rounds)
        self.assertEqual(result.returncode, 0, result.stderr)
        peers = self.read("peers.json")
        self.assertEqual(peers["tip"], TIP)
        self.assertEqual([p["host"] for p in peers["peers"]], ["8.8.4.4"])

    def test_usable_flip_across_rounds_keeps_last_usable_metadata(self):
        rounds = [
            full_round([], extra=[accepted("8.8.4.4", height=TIP, agent="/Zebra:7.2.0/", usable=True)]),
            full_round([], extra=[accepted("8.8.4.4", height=TIP - 5000, agent="/Unusable:0.1.0/", usable=False)]),
        ]
        result = self.publish("2026-12-01", rounds)
        self.assertEqual(result.returncode, 0, result.stderr)
        peers = self.read("peers.json")
        self.assertEqual(peers["tip"], TIP)
        self.assertEqual(len(peers["peers"]), 1)
        peer = peers["peers"][0]
        self.assertEqual(peer["host"], "8.8.4.4")
        self.assertEqual(peer["userAgent"], "/Zebra:7.2.0/")
        self.assertEqual(peer["startHeight"], TIP)
        self.assertEqual((peer["accepted"], peer["tried"], peer["score"]), (2, 2, 1.0))

    def test_refusals(self):
        good = full_round(["8.8.4.4"])
        cases = {
            "a round that reached almost nothing": [[refused("198.51.1.7")] * 1 + [accepted("8.8.4.4")]],
            "no endpoint accepted": [full_round([])],
            "an unknown result": [good + [{"host": "5.5.5.5", "port": 8233, "result": "maybe"}]],
            "an endpoint twice": [good + [refused("198.51.1.7")]],
            "accepted without a height": [good + [{k: v for k, v in accepted("5.5.5.5").items() if k != "height"}]],
            "only peers the wallet would refuse": [full_round([], extra=[accepted("8.8.4.4", usable=False)])],
        }
        for name, rounds in cases.items():
            with self.subTest(name):
                result = self.publish("2026-12-01", rounds)
                self.assertEqual(result.returncode, 1, name)
                self.assertIn("refused", result.stderr)
                self.assertFalse(self.dir.exists() and any(self.dir.iterdir()), name)

    def test_an_older_day_cannot_replace_the_list_and_a_future_one_is_refused(self):
        self.assertEqual(self.publish("2026-12-02", [full_round(["8.8.4.4"])]).returncode, 0)
        before = (self.dir / "peers.json").read_bytes()
        self.assertEqual(self.publish("2026-12-01", [full_round(["1.1.1.1"])]).returncode, 1)
        self.assertEqual((self.dir / "peers.json").read_bytes(), before)
        tomorrow = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=2)).isoformat()
        self.assertEqual(self.publish(tomorrow, [full_round(["8.8.4.4"])]).returncode, 1)

    def test_the_index_alone_can_be_rebuilt(self):
        self.assertEqual(self.publish("2026-12-01", [full_round(["8.8.4.4"])]).returncode, 0)
        (self.dir / "index.json").unlink()
        result = subprocess.run([sys.executable, str(PUBLISH), "--dir", str(self.dir)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([d["date"] for d in self.read("index.json")["days"]], ["2026-12-01"])


if __name__ == "__main__":
    unittest.main()
