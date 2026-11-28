import gzip
import json
import tempfile
import unittest
from pathlib import Path

from pipeline.rpki import build
from pipeline.rpki import rpkiclient as rc
from pipeline.rpki.timefmt import ist_iso

METRICS = """# HELP rpki_client_ta_objects Number of objects per TAL including failed or invalid ones
# TYPE rpki_client_ta_objects gauge
rpki_client_ta_objects{name="ripe",type="roa",state="valid"} 3
rpki_client_ta_objects{name="ripe",type="aspa",state="valid"} 1
rpki_client_ta_objects{name="ripe",type="cert",state="non-functional"} 2
rpki_client_ta_objects{name="apnic",type="vap providers",state="total"} 4
rpki_client_repository_state{carepo="rsync://a.example/repo/",notify="https://a.example/notify.xml",rpki_client_repository_state="synced"} 1
rpki_client_repository_state{carepo="rsync://a.example/repo/",notify="https://a.example/notify.xml",rpki_client_repository_state="failed"} 0
rpki_client_repository_protos{carepo="rsync://a.example/repo/",notify="https://a.example/notify.xml",rpki_client_repository_protos="rrdp"} 1
rpki_client_repository_state{carepo="rsync://b.example/repo/",rpki_client_repository_state="failed"} 1
# EOF
"""


def _doc(roas, aspas, buildtime="2026-11-28T05:30:00Z"):
    return {"metadata": {"buildtime": buildtime, "elapsedtime": 60, "invalidtals": 0, "uniquevrps": len(roas)},
            "roas": roas, "aspas": aspas, "bgpsec_keys": [], "nonfunc_cas": []}


def _roas(extra=()):
    base = [{"asn": 64500 + i, "prefix": f"10.{i}.0.0/16", "maxLength": 24, "ta": ta, "expires": 1800000000}
            for i, ta in enumerate(rc.TAS)]
    return base + list(extra)


class TestParse(unittest.TestCase):
    def test_metrics(self):
        m = rc.parse_metrics(METRICS)
        ta = rc.ta_object_stats(m)
        self.assertEqual(ta["ripe"], {"roa_valid": 3, "aspa_valid": 1, "cert_non_functional": 2})
        self.assertEqual(ta["apnic"], {"vap_providers_total": 4})
        repos = rc.repository_stats(m)
        self.assertEqual((repos["total"], repos["synced"], repos["failed"]), (2, 1, 1))
        self.assertEqual(repos["synced_by_protocol"], {"rrdp": 1})
        self.assertEqual(repos["failed_list"], [{"carepo": "rsync://b.example/repo/"}])

    def test_vrp_sort_v4_before_v6(self):
        doc = _doc([{"asn": 1, "prefix": "2001:db8::/32", "maxLength": 48, "ta": "ripe", "expires": 1},
                    {"asn": 2, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "arin", "expires": 1},
                    {"asn": 3, "prefix": "9.0.0.0/8", "maxLength": 8, "ta": "arin", "expires": 1}], [])
        self.assertEqual([v.asn for v in rc.vrps_from(doc)], [3, 2, 1])

    def test_aspas_sorted(self):
        doc = _doc([], [{"customer_asid": 65002, "expires": 5, "providers": [3, 1]},
                        {"customer_asid": 65001, "expires": 5, "providers": [2]}])
        self.assertEqual(rc.aspas_from(doc), [{"customer_asn": 65001, "providers": [2], "expires": 5},
                                              {"customer_asn": 65002, "providers": [1, 3], "expires": 5}])


class TestRirTags(unittest.TestCase):
    MERGED = _doc([], [{"customer_asid": 65001, "expires": 5, "providers": [1, 2]},
                       {"customer_asid": 65002, "expires": 5, "providers": [3]}])

    def test_single_and_multi_ta(self):
        per_ta = {"ripe": {"aspas": [{"customer_asid": 65001, "expires": 5, "providers": [1]},
                                     {"customer_asid": 65002, "expires": 5, "providers": [3]}]},
                  "apnic": {"aspas": [{"customer_asid": 65001, "expires": 5, "providers": [2]}]}}
        a = rc.aspas_from(self.MERGED, per_ta)
        self.assertEqual(a[0], {"customer_asn": 65001, "providers": [1, 2], "tas": ["apnic", "ripe"],
                                "providers_by_ta": {"apnic": [2], "ripe": [1]}, "expires": 5})
        self.assertEqual(a[1], {"customer_asn": 65002, "providers": [3], "tas": ["ripe"], "expires": 5})

    def test_no_per_ta_means_no_field(self):
        self.assertNotIn("tas", rc.aspas_from(self.MERGED)[0])

    def test_untagged_fails_sanity(self):
        aspas = rc.aspas_from(self.MERGED, {"ripe": {"aspas": [{"customer_asid": 65002, "expires": 5, "providers": [3]}]}})
        self.assertIn("1 ASPAs have no RIR tag (a per-TAL run failed?)",
                      build.sanity_problems(_doc(_roas(), []), rc.vrps_from(_doc(_roas(), [])), aspas, None, None))

    def test_load_per_ta(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "ripe").mkdir()
        (tmp / "ripe" / "json").write_text(json.dumps({"aspas": []}))
        (tmp / "arin").mkdir()  # a run that wrote nothing is left out
        self.assertEqual(rc.load_per_ta(tmp), {"ripe": {"aspas": []}})


class TestDiff(unittest.TestCase):
    def test_vrp_expiry_change_is_not_a_change(self):
        a = rc.Vrp(1, "10.0.0.0/8", 8, "ripe", 100)
        b = rc.Vrp(1, "10.0.0.0/8", 8, "ripe", 200)
        c = rc.Vrp(2, "10.0.0.0/8", 8, "ripe", 200)
        self.assertEqual(build.diff_vrps([a], [b, c]), ([c], []))
        self.assertEqual(build.diff_vrps([a, c], [b]), ([], [c]))

    def test_aspa_diff_carries_tas(self):
        old = [{"customer_asn": 2, "providers": [20], "tas": ["arin"]}]
        new = [{"customer_asn": 2, "providers": [20, 21], "tas": ["arin"]},
               {"customer_asn": 3, "providers": [30], "tas": ["ripe"]}]
        d = build.diff_aspas(old, new)
        self.assertEqual(d["added"], [{"customer_asn": 3, "providers": [30], "tas": ["ripe"]}])
        self.assertEqual(d["changed"], [{"customer_asn": 2, "providers": [20, 21], "tas": ["arin"],
                                         "added_providers": [21], "removed_providers": []}])
        self.assertEqual(build.diff_aspas(new, old)["removed"], [{"customer_asn": 3, "providers": [30], "tas": ["ripe"]}])

    def test_aspa_diff(self):
        old = [{"customer_asn": 1, "providers": [10, 11]}, {"customer_asn": 2, "providers": [20]}]
        new = [{"customer_asn": 1, "providers": [10, 12]}, {"customer_asn": 3, "providers": [30]}]
        d = build.diff_aspas(old, new)
        self.assertEqual(d["added"], [{"customer_asn": 3, "providers": [30]}])
        self.assertEqual(d["removed"], [{"customer_asn": 2, "providers": [20]}])
        self.assertEqual(d["changed"], [{"customer_asn": 1, "providers": [10, 12],
                                         "added_providers": [12], "removed_providers": [11]}])


class TestBuild(unittest.TestCase):
    def _run(self, doc, prev_doc=None):
        tmp = Path(tempfile.mkdtemp())
        out, prev, dist, latest = tmp / "out", tmp / "prev", tmp / "dist", tmp / "latest"
        out.mkdir(); prev.mkdir()
        (out / "json").write_text(json.dumps(doc))
        (out / "metrics").write_text(METRICS)
        if prev_doc:  # the previous run's published files
            build.build(_write(tmp / "p_out", prev_doc), tmp / "none", prev, tmp / "p_latest")
        return (*build.build(out, prev, dist, latest, version="9.9", timing={"sync": 5}), dist, latest)

    def test_first_run_is_baseline_and_ist(self):
        manifest, meta, problems, dist, latest = self._run(_doc(_roas(), [{"customer_asid": 1, "expires": 1, "providers": [2]}]))
        self.assertEqual(problems, [])
        self.assertEqual(manifest["as_of"], "2026-11-28T11:00:00+05:30")
        self.assertIsNone(manifest["previous_as_of"])
        self.assertTrue(json.loads((dist / "changes.json").read_text())["baseline"])
        self.assertEqual(set(manifest["files"]), {"vrps", "aspas", "changes", "rpki_client_json"})
        self.assertTrue((latest / "manifest.json").exists())
        with gzip.open(dist / "vrps.tsv.gz", "rt") as f:
            self.assertEqual(f.readline(), "asn\tprefix\tmax_length\tta\texpires\n")
        self.assertEqual(build.read_vrps(dist / "vrps.tsv.gz"), rc.vrps_from(_doc(_roas(), [])))
        self.assertEqual(meta["per_ta"]["ripe"]["objects"]["roa_valid"], 3)
        self.assertEqual(meta["repositories"]["failed"], 1)

    def test_changes_against_previous(self):
        prev = _doc(_roas(), [{"customer_asid": 1, "expires": 1, "providers": [2]}], "2026-11-28T04:30:00Z")
        extra = [{"asn": 64999, "prefix": "2001:db8::/32", "maxLength": 48, "ta": "ripe", "expires": 1}]
        cur = _doc(_roas(extra), [{"customer_asid": 1, "expires": 1, "providers": [2, 3]},
                                  {"customer_asid": 4, "expires": 1, "providers": [5]}])
        manifest, meta, problems, dist, _ = self._run(cur, prev)
        self.assertEqual(problems, [])
        self.assertEqual(manifest["previous_as_of"], ist_iso("2026-11-28T04:30:00+00:00"))
        self.assertEqual(manifest["changes"], {"aspas_added": 1, "aspas_removed": 0, "aspas_changed": 1,
                                               "vrps_added": 1, "vrps_removed": 0})
        self.assertEqual(meta["per_ta"]["ripe"]["vrps_added"], 1)
        self.assertEqual(meta["per_ta"]["ripe"]["vrps_ipv6"], 1)
        ch = json.loads((dist / "changes.json").read_text())
        self.assertFalse(ch["baseline"])
        self.assertEqual(ch["vrps"]["added"], [{"asn": 64999, "prefix": "2001:db8::/32", "max_length": 48, "ta": "ripe"}])

    def test_history_extended_when_previous_exists(self):
        from pipeline.rpki import history as h
        tmp = Path(tempfile.mkdtemp())
        hist = h.empty_history()
        h.observe(hist, "2026-11-23T05:35:00+05:30", {1: [2]})
        h.write(h.finish(hist), tmp / "aspa-history.json.gz")
        out = _write(tmp / "out", _doc(_roas(), [{"customer_asid": 1, "expires": 1, "providers": [2, 3]}]))
        manifest, meta, problems = build.build(out, tmp / "none", tmp / "dist", tmp / "latest",
                                               history=tmp / "aspa-history.json.gz")
        self.assertEqual(problems, [])
        self.assertIn("aspa_history", manifest["files"])
        self.assertEqual(json.loads((tmp / "dist" / "meta.json").read_text())["history"]["present"], 1)
        got = h.read(tmp / "dist" / "aspa-history.json.gz")
        self.assertEqual(got["customers"]["1"]["changes"][-1]["providers"], [2, 3])
        # no previous history → no file, no manifest entry
        manifest, _, _ = build.build(out, tmp / "none", tmp / "dist2", tmp / "latest2", history=tmp / "missing.json.gz")
        self.assertNotIn("aspa_history", manifest["files"])

    def test_sanity_rejects_missing_rir_and_big_drop(self):
        many = [{"asn": i, "prefix": f"11.{i // 256}.{i % 256}.0/24", "maxLength": 24, "ta": "ripe", "expires": 1}
                for i in range(100)]
        prev = _doc(_roas(many), [])
        cur = _doc([r for r in _roas() if r["ta"] != "lacnic"], [])
        _, meta, problems, _, latest = self._run(cur, prev)
        self.assertIn("no VRPs from lacnic", problems)
        self.assertTrue(any(p.startswith("VRPs fell from") for p in problems))
        self.assertFalse(meta["sanity"]["ok"])
        self.assertFalse((latest / "manifest.json").exists())  # a bad run never replaces latest/


def _write(out: Path, doc: dict) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    (out / "json").write_text(json.dumps(doc))
    (out / "metrics").write_text(METRICS)
    return out


if __name__ == "__main__":
    unittest.main()
