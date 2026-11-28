"""Turn one rpki-client run into the published files, compare with the previous run, and check sanity.

  python -m pipeline.rpki.build --rpki-out out --per-ta out-ta --previous prev --dist dist --latest latest \
      [--raw rpki-objects.tar.gz] [--rpki-client-version 9.9] [--timing sync=123]

--rpki-out   rpki-client's output directory (needs `json` and `metrics`)
--per-ta     directory with <ta>/json from offline one-TAL runs, used to tag each ASPA with its RIR(s)
--previous   directory with the previous run's vrps.tsv.gz, aspas.json and meta.json (any may be missing)
--dist       release assets are written here
--latest     small files committed to the repo (manifest.json, meta.json)
--raw        optional tarball of the validated signed objects, added to the manifest
--history    the previous aspa-history.json.gz; when it exists, this run is added to it (pipeline.rpki.history)

Exit code 2 means the sanity check failed: nothing was written to --latest and the workflow must not publish.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from pipeline.rpki import rpkiclient as rc
from pipeline.rpki.timefmt import ist_iso, ist_text, now_ist

SCHEMA_VERSION = 1
VRP_HEADER = ("asn", "prefix", "max_length", "ta", "expires")
# A run is rejected when a total falls below this share of the previous run (a broken sync looks like a
# mass withdrawal, and aspa-validation would then report false invalids).
MIN_SHARE_OF_PREVIOUS = 0.90


# ---------------------------------------------------------------------------- files

def write_vrps(path: Path, vrps: list[rc.Vrp]) -> None:
    with gzip.open(path, "wt", compresslevel=9, newline="\n") as f:
        f.write("\t".join(VRP_HEADER) + "\n")
        for v in vrps:
            f.write(f"{v.asn}\t{v.prefix}\t{v.max_length}\t{v.ta}\t{v.expires}\n")


def read_vrps(path: Path) -> list[rc.Vrp]:
    with gzip.open(path, "rt") as f:
        header = f.readline().rstrip("\n").split("\t")
        if tuple(header) != VRP_HEADER:
            raise ValueError(f"{path}: unexpected header {header}")
        return [rc.Vrp(int(a), p, int(m), t, int(e))
                for a, p, m, t, e in (line.rstrip("\n").split("\t") for line in f)]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _file_entry(path: Path) -> dict:
    return {"asset": path.name, "bytes": path.stat().st_size, "sha256": _sha256(path)}


# ---------------------------------------------------------------------------- changes

def _vrp_key(v: rc.Vrp) -> tuple:
    return (v.asn, v.prefix, v.max_length, v.ta)


def _vrp_dict(v: rc.Vrp) -> dict:
    return {"asn": v.asn, "prefix": v.prefix, "max_length": v.max_length, "ta": v.ta}


def diff_vrps(old: list[rc.Vrp], new: list[rc.Vrp]) -> tuple[list[rc.Vrp], list[rc.Vrp]]:
    """(added, removed). A VRP is (asn, prefix, max_length, ta); a new expiry time alone is not a change."""
    old_k = {_vrp_key(v): v for v in old}
    new_k = {_vrp_key(v): v for v in new}
    added = [v for k, v in new_k.items() if k not in old_k]
    removed = [v for k, v in old_k.items() if k not in new_k]
    added.sort(key=rc.vrp_sort_key)
    removed.sort(key=rc.vrp_sort_key)
    return added, removed


def diff_aspas(old: list[dict], new: list[dict]) -> dict:
    """Added / removed customers and changed provider sets. Entries carry "tas" when the input has it
    (removed ones take it from the old run). A change of "tas" alone is not listed."""
    o = {a["customer_asn"]: a for a in old}
    n = {a["customer_asn"]: a for a in new}

    def short(a: dict) -> dict:
        e = {"customer_asn": a["customer_asn"], "providers": a["providers"]}
        if "tas" in a:
            e["tas"] = a["tas"]
        return e

    added = [short(n[c]) for c in sorted(n.keys() - o.keys())]
    removed = [short(o[c]) for c in sorted(o.keys() - n.keys())]
    changed = []
    for c in sorted(n.keys() & o.keys()):
        new_p, old_p = set(n[c]["providers"]), set(o[c]["providers"])
        if new_p != old_p:
            changed.append({**short(n[c]), "added_providers": sorted(new_p - old_p),
                            "removed_providers": sorted(old_p - new_p)})
    return {"added": added, "removed": removed, "changed": changed}


# ---------------------------------------------------------------------------- sanity

def sanity_problems(doc: dict, vrps: list[rc.Vrp], aspas: list[dict],
                    prev_vrps: list[rc.Vrp] | None, prev_aspas: list[dict] | None) -> list[str]:
    problems = []
    md = doc.get("metadata", {})
    if md.get("invalidtals", 0):
        problems.append(f"{md['invalidtals']} TAL(s) could not be loaded")
    per_ta = Counter(v.ta for v in vrps)
    for ta in rc.TAS:
        if per_ta.get(ta, 0) == 0:
            problems.append(f"no VRPs from {ta}")
    if prev_vrps and len(vrps) < MIN_SHARE_OF_PREVIOUS * len(prev_vrps):
        problems.append(f"VRPs fell from {len(prev_vrps):,} to {len(vrps):,}")
    if prev_aspas and len(aspas) < MIN_SHARE_OF_PREVIOUS * len(prev_aspas):
        problems.append(f"ASPAs fell from {len(prev_aspas):,} to {len(aspas):,}")
    untagged = sum(1 for a in aspas if "tas" in a and not a["tas"])
    if untagged:
        problems.append(f"{untagged:,} ASPAs have no RIR tag (a per-TAL run failed?)")
    return problems


# ---------------------------------------------------------------------------- build

def build(rpki_out: Path, previous: Path, dist: Path, latest: Path, raw: Path | None = None,
          version: str = "", timing: dict | None = None,
          per_ta_dir: Path | None = None, history: Path | None = None) -> tuple[dict, dict, list[str]]:
    doc = rc.load_json(rpki_out / "json")
    md = doc.get("metadata", {})
    metrics = rc.parse_metrics((rpki_out / "metrics").read_text()) if (rpki_out / "metrics").exists() else []
    vrps = rc.vrps_from(doc)
    per_ta_docs = rc.load_per_ta(per_ta_dir) if per_ta_dir else None
    aspas = rc.aspas_from(doc, per_ta_docs)
    as_of = ist_iso(datetime.fromisoformat(md["buildtime"].replace("Z", "+00:00")))

    prev_vrps = read_vrps(previous / "vrps.tsv.gz") if (previous / "vrps.tsv.gz").exists() else None
    prev_aspa_doc = json.loads((previous / "aspas.json").read_text()) if (previous / "aspas.json").exists() else None
    prev_aspas = prev_aspa_doc["aspas"] if prev_aspa_doc else None
    prev_as_of = prev_aspa_doc.get("as_of") if prev_aspa_doc else None

    problems = sanity_problems(doc, vrps, aspas, prev_vrps, prev_aspas)

    dist.mkdir(parents=True, exist_ok=True)

    # --- data files
    write_vrps(dist / "vrps.tsv.gz", vrps)
    (dist / "aspas.json").write_text(json.dumps(
        {"schema_version": SCHEMA_VERSION, "as_of": as_of, "count": len(aspas), "aspas": aspas},
        separators=(",", ":")) + "\n")
    with open(rpki_out / "json", "rb") as src, gzip.open(dist / "rpki-client.json.gz", "wb", compresslevel=9) as dst:
        shutil.copyfileobj(src, dst)

    # --- changes since the previous published run
    vrp_added, vrp_removed = diff_vrps(prev_vrps, vrps) if prev_vrps is not None else ([], [])
    aspa_changes = diff_aspas(prev_aspas, aspas) if prev_aspas is not None else {"added": [], "removed": [], "changed": []}
    changes = {
        "schema_version": SCHEMA_VERSION,
        "as_of": as_of,
        "previous_as_of": prev_as_of,
        "baseline": prev_vrps is None or prev_aspas is None,
        "aspas": aspa_changes,
        "vrps": {"added": [_vrp_dict(v) for v in vrp_added], "removed": [_vrp_dict(v) for v in vrp_removed]},
    }
    (dist / "changes.json").write_text(json.dumps(changes, separators=(",", ":")) + "\n")
    change_counts = {
        "aspas_added": len(aspa_changes["added"]), "aspas_removed": len(aspa_changes["removed"]),
        "aspas_changed": len(aspa_changes["changed"]),
        "vrps_added": len(vrp_added), "vrps_removed": len(vrp_removed),
    }

    # --- per-RIR statistics
    ta_objects = rc.ta_object_stats(metrics)
    vrp_by_ta = Counter(v.ta for v in vrps)
    aspa_by_ta = Counter(ta for a in aspas for ta in a.get("tas", []))
    aspa_add_by_ta = Counter(ta for a in aspa_changes["added"] for ta in a.get("tas", []))
    aspa_rem_by_ta = Counter(ta for a in aspa_changes["removed"] for ta in a.get("tas", []))
    aspa_chg_by_ta = Counter(ta for a in aspa_changes["changed"] for ta in a.get("tas", []))
    vrp_v6_by_ta = Counter(v.ta for v in vrps if ":" in v.prefix)
    add_by_ta, rem_by_ta = Counter(v.ta for v in vrp_added), Counter(v.ta for v in vrp_removed)
    per_ta = {}
    for ta in rc.TAS:
        obj = ta_objects.get(ta, {})
        per_ta[ta] = {
            "aspas": aspa_by_ta.get(ta, 0) if per_ta_docs is not None else None,
            "aspas_added": aspa_add_by_ta.get(ta, 0),
            "aspas_removed": aspa_rem_by_ta.get(ta, 0),
            "aspas_changed": aspa_chg_by_ta.get(ta, 0),
            "vrps": vrp_by_ta.get(ta, 0),
            "vrps_ipv4": vrp_by_ta.get(ta, 0) - vrp_v6_by_ta.get(ta, 0),
            "vrps_ipv6": vrp_v6_by_ta.get(ta, 0),
            "vrps_added": add_by_ta.get(ta, 0),
            "vrps_removed": rem_by_ta.get(ta, 0),
            "objects": dict(sorted(obj.items())),
        }

    repos = rc.repository_stats(metrics)
    meta = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_ist(),
        "as_of": as_of,
        "previous_as_of": prev_as_of,
        "validator": {"name": "rpki-client", "version": version or None,
                      "elapsed_seconds": md.get("elapsedtime"), "trust_anchors": list(rc.TAS)},
        "counts": {
            "vrps": len(vrps),
            "vrps_unique": md.get("uniquevrps"),
            "aspas": len(aspas),
            "aspa_provider_entries": sum(len(a["providers"]) for a in aspas),
            "bgpsec_keys": len(doc.get("bgpsec_keys", [])),
            "nonfunctional_cas": len(doc.get("nonfunc_cas", [])),
            "certificates": md.get("certificates"),
            "manifests": md.get("manifests"),
            "failed_manifests": md.get("failedmanifests"),
            "roas": md.get("roas"), "failed_roas": md.get("failedroas"), "invalid_roas": md.get("invalidroas"),
            "aspa_objects": md.get("aspas"), "failed_aspas": md.get("failedaspas"),
            "invalid_aspas": md.get("invalidaspas"),
        },
        "changes": change_counts,
        "per_ta": per_ta,
        "repositories": {k: v for k, v in repos.items() if k != "failed_list"},
        "failed_repositories": repos["failed_list"],
        "sanity": {"ok": not problems, "problems": problems},
        "timing_seconds": timing or {},
    }
    files = {}
    for key, fn in (("vrps", "vrps.tsv.gz"), ("aspas", "aspas.json"), ("changes", "changes.json"),
                    ("rpki_client_json", "rpki-client.json.gz")):
        files[key] = _file_entry(dist / fn)
    if history and history.exists():  # extend the ASPA history with this run (published once back-filled)
        from pipeline.rpki import history as hist_mod
        hist = hist_mod.finish(hist_mod.update(hist_mod.read(history), dist / "aspas.json"))
        hist_mod.write(hist, dist / "aspa-history.json.gz")
        files["aspa_history"] = _file_entry(dist / "aspa-history.json.gz")
        meta["history"] = hist["counts"]
    if raw and raw.exists():
        if raw.parent.resolve() != dist.resolve():
            shutil.copyfile(raw, dist / raw.name)
        files["raw_objects"] = _file_entry(dist / raw.name)
    (dist / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": meta["generated_at"],
        "as_of": as_of,
        "previous_as_of": prev_as_of,
        "validator": meta["validator"],
        "counts": {"vrps": len(vrps), "aspas": len(aspas)},
        "changes": change_counts,
        "meta": "meta.json",
        "files": files,
    }
    (dist / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    if not problems:  # only a good run replaces the committed copy
        latest.mkdir(parents=True, exist_ok=True)
        for fn in ("manifest.json", "meta.json"):
            shutil.copyfile(dist / fn, latest / fn)
    return manifest, meta, problems


# ---------------------------------------------------------------------------- summary

def summary_markdown(meta: dict) -> str:
    c, ch, r = meta["counts"], meta["changes"], meta["repositories"]
    prev = f" (since {ist_text(meta['previous_as_of'])})" if meta.get("previous_as_of") else " (first run: baseline)"
    lines = [
        f"## RPKI snapshot — as of {ist_text(meta['as_of'])}", "",
        "| | |", "|---|---|",
        f"| Validator | rpki-client {meta['validator']['version'] or '?'}, {meta['validator']['elapsed_seconds']} s |",
        f"| VRPs | {c['vrps']:,} |",
        f"| ASPAs | {c['aspas']:,} customers, {c['aspa_provider_entries']:,} provider entries |",
        f"| Changes{prev} | ASPA +{ch['aspas_added']} −{ch['aspas_removed']} ~{ch['aspas_changed']}; "
        f"VRP +{ch['vrps_added']:,} −{ch['vrps_removed']:,} |",
        f"| Repositories | {r['synced']:,} synced ({', '.join(f'{k}: {v:,}' for k, v in r['synced_by_protocol'].items())}), "
        f"{r['failed']:,} failed |",
        f"| Non-functional CAs | {c['nonfunctional_cas']:,} |",
        f"| Sanity | {'✅ ok' if meta['sanity']['ok'] else '❌ ' + '; '.join(meta['sanity']['problems'])} |",
        f"| Timing (s) | {', '.join(f'{k}: {v}' for k, v in meta['timing_seconds'].items()) or '-'} |",
        "", "| RIR | VRPs (v4 / v6) | VRP +/− | ASPAs (+/−/~) | ROAs | Certificates |", "|---|---|---|---|---|---|",
    ]
    for ta, s in meta["per_ta"].items():
        o = s["objects"]
        lines.append(f"| {ta} | {s['vrps']:,} ({s['vrps_ipv4']:,} / {s['vrps_ipv6']:,}) | "
                     f"+{s['vrps_added']:,} −{s['vrps_removed']:,} | "
                     f"{s['aspas'] if s['aspas'] is not None else o.get('aspa_valid', 0):,} "
                     f"(+{s['aspas_added']} −{s['aspas_removed']} ~{s['aspas_changed']}) | "
                     f"{o.get('roa_valid', 0):,} | {o.get('cert_valid', 0):,} |")
    return "\n".join(lines) + "\n"


def _parse_timing(items: list[str]) -> dict:
    out = {}
    for it in items:
        k, _, v = it.partition("=")
        out[k] = int(float(v))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpki-out", type=Path, required=True)
    ap.add_argument("--previous", type=Path, default=Path("prev"))
    ap.add_argument("--dist", type=Path, default=Path("dist"))
    ap.add_argument("--latest", type=Path, default=Path("latest"))
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--per-ta", type=Path, help="directory of offline one-TAL runs (<ta>/json)")
    ap.add_argument("--history", type=Path, help="previous aspa-history.json.gz (skipped when missing)")
    ap.add_argument("--rpki-client-version", default="")
    ap.add_argument("--timing", nargs="*", default=[], help="name=seconds pairs")
    args = ap.parse_args()

    _, meta, problems = build(args.rpki_out, args.previous, args.dist, args.latest, args.raw,
                              args.rpki_client_version, _parse_timing(args.timing), args.per_ta, args.history)
    md = summary_markdown(meta)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(md + "\n")
    print(md)
    print(f"as_of={meta['as_of']}")
    if problems:
        print("SANITY CHECK FAILED: " + "; ".join(problems), file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
