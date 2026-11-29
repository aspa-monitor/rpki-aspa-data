import json
import tempfile
import unittest
from pathlib import Path

from pipeline.rpki import history as h


class TestNormalise(unittest.TestCase):
    def test_old_per_afi_format_is_merged(self):
        doc = {"provider_authorizations": {
            "ipv4": [{"customer_asid": 10, "expires": 1, "providers": [3, 1]}],
            "ipv6": [{"customer_asid": 10, "expires": 1, "providers": [2]},
                     {"customer_asid": 11, "expires": 1, "providers": [{"asid": 5, "afi": "ipv6"}]}]}}
        self.assertEqual(h.normalise_aspas(doc), {10: [1, 2, 3], 11: [5]})

    def test_new_format(self):
        doc = {"aspas": [{"customer_asid": 20, "expires": 1, "providers": [9, 8]}]}
        self.assertEqual(h.normalise_aspas(doc), {20: [8, 9]})

    def test_no_aspas(self):
        self.assertEqual(h.normalise_aspas({"roas": []}), {})

    def test_index(self):
        idx = h.parse_index("2023/06/01/SHA256 1 2\n2023/06/01/rpki-20230601T003532Z.tgz 1 2\n"
                            "2023/06/01/rpki-20230601T000531Z.tgz 1 2\n")
        self.assertEqual(idx, {"20230601": ["2023/06/01/rpki-20230601T000531Z.tgz",
                                            "2023/06/01/rpki-20230601T003532Z.tgz"]})
        self.assertEqual(h.snapshot_time(idx["20230601"][0]).isoformat(), "2023-06-01T00:05:31+00:00")


class TestBridge(unittest.TestCase):
    def _hist(self, times, states):
        hist = h.empty_history()
        for t, st in zip(times, states):
            h.observe(hist, t, st)
        return hist

    def test_profile_reissue_same_providers_bridged(self):
        T = ["2023-07-10T05:30:00+05:30", "2023-07-17T05:30:00+05:30", "2023-11-06T05:30:00+05:30"]
        hist = self._hist(T, [{1: [10], 2: [20]}, {}, {1: [10], 2: [21]}])
        self.assertEqual(h.bridge(hist, T), 2)
        c1, c2 = hist["customers"]["1"], hist["customers"]["2"]
        self.assertEqual(c1["changes"], [{"at": T[0], "after": None, "providers": [10]}])
        self.assertEqual((c1["last_change"], c1["present"]), (T[0], True))
        self.assertEqual(c1["bridged"], [{"kind": "profile_reissue", "missing_from": T[1], "back_at": T[2]}])
        # came back with other providers: still one ASPA, the re-issue is a provider change
        self.assertEqual(c2["changes"], [{"at": T[0], "after": None, "providers": [20]},
                                         {"at": T[2], "after": T[0], "providers": [21]}])
        self.assertEqual((c2["last_change"], c2["present"], c2["bridged"][0]["kind"]), (T[2], True, "profile_reissue"))

    def test_one_sample_gap_bridged_two_samples_kept(self):
        T = ["2023-02-20T05:30:00+05:30", "2023-02-27T05:30:00+05:30", "2023-03-06T05:30:00+05:30",
             "2025-03-03T05:30:00+05:30", "2025-03-10T05:30:00+05:30", "2025-03-17T05:30:00+05:30"]
        hist = self._hist(T, [{1: [10]}, {}, {1: [10]}, {1: [10]}, {}, {}])
        h.observe(hist, "2025-03-24T05:30:00+05:30", {1: [10]})
        self.assertEqual(h.bridge(hist, T + ["2025-03-24T05:30:00+05:30"]), 1)
        c = hist["customers"]["1"]
        self.assertEqual(c["bridged"][0]["kind"], "one_sample_gap")
        self.assertEqual([x.get("removed", False) for x in c["changes"]], [False, True, False])  # 2-week gap stays

    def test_late_return_not_bridged(self):
        T = ["2023-07-10T05:30:00+05:30", "2023-07-17T05:30:00+05:30", "2025-01-06T05:30:00+05:30"]
        hist = self._hist(T, [{1: [10]}, {}, {1: [10]}])
        self.assertEqual(h.bridge(hist, T), 0)


class TestPickSnapshot(unittest.TestCase):
    def test_gap_falls_back_to_next_day_in_window(self):
        from datetime import date
        idx = {"20230904": [], "20230906": ["2023/09/06/rpki-20230906T000500Z.tgz"]}
        self.assertEqual(h.pick_snapshot(idx, date(2023, 9, 4), 7), "2023/09/06/rpki-20230906T000500Z.tgz")
        self.assertIsNone(h.pick_snapshot(idx, date(2023, 9, 4), 2))
        self.assertIsNone(h.pick_snapshot(idx, date(2023, 9, 10), 7))


class TestTimeline(unittest.TestCase):
    T1, T2, T3, T4 = ("2026-01-05T05:35:00+05:30", "2026-01-12T05:35:00+05:30",
                      "2026-01-19T05:35:00+05:30", "2026-01-26T05:35:00+05:30")

    def test_first_change_remove_return(self):
        hist = h.empty_history()
        h.observe(hist, self.T1, {1: [10]})
        h.observe(hist, self.T2, {1: [10], 2: [20]})
        h.observe(hist, self.T3, {1: [10, 11]})       # 1 changed, 2 removed
        h.observe(hist, self.T4, {1: [10, 11], 2: [20]}, tas={1: ["ripe"], 2: ["apnic"]})
        h.finish(hist)
        c1, c2 = hist["customers"]["1"], hist["customers"]["2"]
        self.assertEqual(c1["changes"], [{"at": self.T1, "after": None, "providers": [10]},
                                         {"at": self.T3, "after": self.T2, "providers": [10, 11]}])
        self.assertEqual((c1["first_seen"], c1["last_change"], c1["last_seen"], c1["present"]),
                         (self.T1, self.T3, self.T4, True))
        self.assertEqual([c.get("removed", False) for c in c2["changes"]], [False, True, False])
        self.assertEqual(c2["changes"][1], {"at": self.T3, "after": self.T2, "removed": True})
        self.assertEqual((c1["tas"], c2["tas"]), (["ripe"], ["apnic"]))
        self.assertEqual(hist["counts"], {"customers_ever": 2, "present": 2, "never_changed": 0})
        self.assertEqual(hist["observations"], 4)

    def test_old_or_repeated_observation_ignored(self):
        hist = h.empty_history()
        h.observe(hist, self.T2, {1: [10]})
        h.observe(hist, self.T1, {1: [99]})
        h.observe(hist, self.T2, {1: [99]})
        self.assertEqual(len(hist["customers"]["1"]["changes"]), 1)

    def test_build_and_hourly_update(self):
        tmp = Path(tempfile.mkdtemp())
        samples = tmp / "samples"
        samples.mkdir()
        for day, t, aspas in (("20260105", self.T1, {"1": [10]}), ("20260112", self.T2, {"1": [10], "2": [20]})):
            (samples / f"{day}.json").write_text(json.dumps({"snapshot_time": t, "aspas": aspas}))
        cur = tmp / "aspas.json"
        cur.write_text(json.dumps({"as_of": "2026-11-28T15:39:44+05:30", "aspas": [
            {"customer_asn": 1, "providers": [10], "tas": ["ripe"], "expires": 1},
            {"customer_asn": 2, "providers": [20, 21], "tas": ["apnic"], "expires": 1}]}))
        hist = h.build_from_samples(samples, cur)
        self.assertEqual([s["kind"] for s in hist["sources"]], ["backfill", "hourly"])
        self.assertEqual(hist["sources"][0]["samples"], 2)
        self.assertEqual(hist["counts"], {"customers_ever": 2, "present": 2, "never_changed": 1})
        self.assertEqual(hist["customers"]["2"]["changes"][-1],
                         {"at": "2026-11-28T15:39:44+05:30", "after": self.T2, "providers": [20, 21]})
        # next hour: nothing changed, only last_seen and the hourly source move on
        cur.write_text(json.dumps({"as_of": "2026-11-28T16:39:44+05:30", "aspas": [
            {"customer_asn": 1, "providers": [10], "tas": ["ripe"], "expires": 1},
            {"customer_asn": 2, "providers": [20, 21], "tas": ["apnic"], "expires": 1}]}))
        h.finish(h.update(hist, cur))
        self.assertEqual(hist["customers"]["1"]["last_seen"], "2026-11-28T16:39:44+05:30")
        self.assertEqual(len(hist["customers"]["2"]["changes"]), 2)
        self.assertEqual(hist["sources"][1]["from"], "2026-11-28T15:39:44+05:30")
        self.assertEqual(hist["sources"][1]["to"], "2026-11-28T16:39:44+05:30")


if __name__ == "__main__":
    unittest.main()
