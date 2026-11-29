"""ASPA history: when each customer AS's ASPA first appeared and every change to its provider set.

Back-fill (once): weekly samples of the rpkiviews.org archive (https://www.rpkiviews.org/, the `josephine`
vantage point). Each snapshot is a tarball of that node's validated cache plus its own rpki-client output; it is
streamed (never stored), its SHA-256 is checked against the archive's SHA256 file, and only
`output/rpki-client.json` is kept, reduced to {customer: providers}. Old snapshots use rpki-client's older ASPA
profile, which today's rpki-client rejects, so the node's own output is used instead of re-validating.

  python -m pipeline.rpki.history sample --from 2023-01-02 --to 2026-11-23 --every 7 --samples samples
  python -m pipeline.rpki.history sample --dates 2026-11-27 --samples samples
  python -m pipeline.rpki.history build --samples samples [--current dist/aspas.json] --out dist/aspa-history.json.gz

Hourly (afterwards): the published history is extended with the run's own aspas.json:

  python -m pipeline.rpki.history update --previous prev/aspa-history.json.gz --current dist/aspas.json \
      --out dist/aspa-history.json.gz
(the hourly workflow does this inside pipeline.rpki.build with --history).gz

aspa-history.json.gz, per customer: first_seen, last_seen, present, last_change, tas (from the current run; null for
customers that no longer have an ASPA) and `changes`: [{"at", "after", "providers"} or {"at", "after",
"removed": true}]. A change happened after `after` (the previous observation, null for the first one) and no later
than `at`; for back-filled history that window is a week, for hourly history an hour (longer if runs were missed).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from pipeline.rpki.timefmt import ist_iso, now_ist

SCHEMA_VERSION = 1
MIRROR = "https://josephine.sobornost.net/rpkidata"
VANTAGE = "josephine"
USER_AGENT = "aspa-monitor rpki-aspa-data history back-fill (+https://github.com/aspa-monitor/rpki-aspa-data)"
SNAP_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2})/rpki-(\d{8}T\d{6}Z)\.tgz$")


# ---------------------------------------------------------------------------- normalising rpki-client output

def _provider_asn(p) -> int:
    if isinstance(p, dict):
        for k in ("provider", "asid", "provider_asid"):
            if k in p:
                return int(p[k])
        raise ValueError(f"unknown provider entry {p!r}")
    return int(p)


def normalise_aspas(doc: dict) -> dict[int, list[int]]:
    """{customer ASN: sorted providers} from any rpki-client JSON version.

    Newer: "aspas": [{"customer_asid", "providers": [int]}]. Older (2023): "provider_authorizations":
    {"ipv4": [...], "ipv6": [...]} with the same entries per address family; those are merged per customer.
    """
    raw = doc.get("aspas")
    if raw is None:
        raw = doc.get("provider_authorizations")
    if raw is None:
        return {}
    lists = list(raw.values()) if isinstance(raw, dict) else [raw]
    out: dict[int, set[int]] = {}
    for lst in lists:
        for a in lst:
            cust = int(a.get("customer_asid", a.get("customer")))
            out.setdefault(cust, set()).update(_provider_asn(p) for p in a.get("providers", []))
    return {c: sorted(p) for c, p in sorted(out.items())}


# ---------------------------------------------------------------------------- back-fill sampling

def _get(url: str, timeout: int = 120):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=timeout)


def parse_index(text: str) -> dict[str, list[str]]:
    """index.txt (path, epoch, bytes per line) → {YYYYMMDD: [snapshot paths, sorted]}."""
    by_day: dict[str, list[str]] = {}
    for line in text.splitlines():
        path = line.split(" ", 1)[0]
        m = SNAP_RE.match(path)
        if m:
            by_day.setdefault(m.group(1) + m.group(2) + m.group(3), []).append(path)
    for v in by_day.values():
        v.sort()
    return by_day


def snapshot_time(path: str) -> datetime:
    return datetime.strptime(SNAP_RE.match(path).group(4), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)


def stream_output_json(url: str, want_sha256: str | None) -> dict:
    """Stream a snapshot tarball, return its output/rpki-client.json; checks the SHA-256 of the whole file."""
    h = hashlib.sha256()
    found = None

    class Hashing(io.RawIOBase):
        def __init__(self, resp):
            self.resp = resp

        def readable(self):
            return True

        def readinto(self, b):
            data = self.resp.read(len(b))
            h.update(data)
            b[:len(data)] = data
            return len(data)

    with _get(url, timeout=300) as resp:
        stream = io.BufferedReader(Hashing(resp), buffer_size=1 << 20)
        with tarfile.open(fileobj=stream, mode="r|gz") as tar:
            for member in tar:
                if found is None and member.isfile() and member.name.endswith("/output/rpki-client.json"):
                    found = json.load(tar.extractfile(member))
        while stream.read(1 << 20):  # rest of the file, for the checksum
            pass
    if want_sha256 and h.hexdigest() != want_sha256:
        raise ValueError(f"{url}: SHA-256 mismatch")
    if found is None:
        raise ValueError(f"{url}: no output/rpki-client.json")
    return found


def day_sha256(day_dir: str) -> dict[str, str]:
    """The archive's per-day SHA256 file → {file name: hex digest}. Lines look like 'SHA256 (name) = hex'."""
    with _get(f"{MIRROR}/{day_dir}/SHA256") as r:
        text = r.read().decode()
    out = {}
    for line in text.splitlines():
        m = re.match(r"SHA256 \((.+)\) = ([0-9a-f]{64})", line) or re.match(r"([0-9a-f]{64})\s+\*?(\S+)", line)
        if m:
            name, digest = (m.group(1), m.group(2)) if line.startswith("SHA256") else (m.group(2), m.group(1))
            out[name] = digest
    return out


def pick_snapshot(index: dict[str, list[str]], d: date, window: int) -> str | None:
    """The first snapshot of day d, or of the next day that has one, within `window` days (the archive has gaps)."""
    for k in range(max(window, 1)):
        paths = index.get(f"{d + timedelta(days=k):%Y%m%d}")
        if paths:
            return paths[0]
    return None


def sample(days: list[date], samples: Path, deadline: float | None = None, pause: float = 2.0,
           window: int = 7) -> tuple[list[str], int]:
    """Fetch one snapshot per date into samples/YYYYMMDD.json (named by the requested date); skips existing ones.

    When a date has no snapshot, the next day within `window` that has one is used; a date with none in the whole
    window is skipped for good. Returns (dates written, dates still to fetch). Stops (without error) when
    `deadline` (time.time()) is passed, so a long back-fill can continue in the next run.
    """
    samples.mkdir(parents=True, exist_ok=True)
    todo = [d for d in days if not (samples / f"{d:%Y%m%d}.json").exists()]
    if not todo:
        return [], 0
    with _get(f"{MIRROR}/index.txt") as r:
        index = parse_index(r.read().decode())
    written, unavailable = [], 0
    for n, d in enumerate(todo):
        if deadline and time.time() > deadline:
            left = len(todo) - n
            print(f"time budget used; {left} dates left for the next run", flush=True)
            return written, left
        key = f"{d:%Y%m%d}"
        path = pick_snapshot(index, d, window)
        if not path:
            unavailable += 1
            print(f"{d}: no snapshot in the archive within {window} days, skipped", flush=True)
            continue
        path = path
        t0 = time.time()
        sha = day_sha256(path.rsplit("/", 1)[0]).get(path.rsplit("/", 1)[1])
        doc = stream_output_json(f"{MIRROR}/{path}", sha)
        aspas = normalise_aspas(doc)
        rec = {
            "schema_version": SCHEMA_VERSION,
            "source": f"rpkiviews.org {VANTAGE}",
            "snapshot": path,
            "snapshot_time": ist_iso(snapshot_time(path)),
            "sha256_checked": bool(sha),
            "rpki_client_buildtime": ist_iso(datetime.fromisoformat(doc["metadata"]["buildtime"].replace("Z", "+00:00"))),
            "aspa_count": len(aspas),
            "aspas": {str(c): p for c, p in aspas.items()},
        }
        (samples / f"{key}.json").write_text(json.dumps(rec, separators=(",", ":")) + "\n")
        written.append(key)
        print(f"{d}: {path} {len(aspas)} ASPAs ({time.time() - t0:.0f} s)", flush=True)
        time.sleep(pause)  # one download at a time, with a short pause: it is a volunteer-run archive
    return written, 0


# ---------------------------------------------------------------------------- history

def empty_history() -> dict:
    return {"schema_version": SCHEMA_VERSION, "generated_at": None, "as_of": None, "observations": 0,
            "sources": [], "customers": {}}


def observe(hist: dict, at: str, aspas: dict[int, list[int]], tas: dict[int, list[str]] | None = None) -> None:
    """Add one observation (ISO time with offset, {customer: providers}) to the history, in place."""
    prev_at = hist["as_of"]
    if prev_at and datetime.fromisoformat(at) <= datetime.fromisoformat(prev_at):
        return  # already have it (or older)
    cust = hist["customers"]
    for c, providers in aspas.items():
        key = str(c)
        e = cust.get(key)
        if e is None:
            cust[key] = {"customer_asn": int(c), "first_seen": at, "last_seen": at, "present": True,
                         "last_change": at, "changes": [{"at": at, "after": prev_at, "providers": providers}]}
            continue
        last = e["changes"][-1]
        if last.get("removed") or last["providers"] != providers:
            e["changes"].append({"at": at, "after": prev_at, "providers": providers})
            e["last_change"] = at
        e["last_seen"], e["present"] = at, True
    for key, e in cust.items():
        if e["present"] and int(key) not in aspas:
            e["changes"].append({"at": at, "after": prev_at, "removed": True})
            e["present"], e["last_change"] = False, at
    if tas is not None:
        for key, e in cust.items():
            e["tas"] = tas.get(int(key)) if e["present"] else e.get("tas")
    hist["as_of"] = at
    hist["observations"] += 1


def _add_source(hist: dict, src: dict) -> None:
    for s in hist["sources"]:
        if s["kind"] == src["kind"]:
            s.update({k: v for k, v in src.items() if k != "from"})
            return
    hist["sources"].append(src)


# rpki-client moved to the ASPA profile without per-AFI provider sets in July 2023 and stopped accepting
# old-format objects: the archive drops from 92 ASPAs (2023-07-10) to 1 (2023-07-17), and operators re-issued them
# over the following months. A customer that disappears in this window and comes back with the same providers by
# PROFILE_RETURN_BY is treated as one continuous ASPA.
PROFILE_WINDOW = ("2023-07-11", "2023-12-31")
PROFILE_RETURN_BY = "2024-06-30"


def _days(a: str, b: str) -> float:
    return (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() / 86400


def bridge(hist: dict, sample_times: list[str]) -> int:
    """Remove artificial remove/return pairs from back-filled history, in place. Returns how many were bridged.

    A pair ({"removed"} at t1, then {"providers": ...} at t2) is bridged when
    - t1 is in PROFILE_WINDOW and t2 <= PROFILE_RETURN_BY ("profile_reissue"); if the providers differ on return,
      the return stays as a provider change (its "after" is the last state before the removal), or
    - the providers are the same and t2 is the sample right after t1, at most 8 days later: missing from one
      weekly sample ("one_sample_gap").
    The entry keeps a note: {"kind", "missing_from": t1, "back_at": t2}.
    """
    nxt = {a: b for a, b in zip(sample_times, sample_times[1:])}
    bridged = 0
    for e in hist["customers"].values():
        ch, out, notes, i = e["changes"], [], [], 0
        while i < len(ch):
            c = ch[i]
            if c.get("removed") and out and i + 1 < len(ch) and not ch[i + 1].get("removed"):
                t1, t2 = c["at"], ch[i + 1]["at"]
                same = ch[i + 1]["providers"] == out[-1].get("providers")
                if PROFILE_WINDOW[0] <= t1[:10] <= PROFILE_WINDOW[1] and t2[:10] <= PROFILE_RETURN_BY:
                    # re-issued in the new profile: one continuous ASPA; other providers on return are a change
                    notes.append({"kind": "profile_reissue", "missing_from": t1, "back_at": t2})
                    bridged += 1
                    if same:
                        i += 2
                    else:
                        out.append({**ch[i + 1], "after": out[-1]["at"]})
                        i += 2
                    continue
                if same and nxt.get(t1) == t2 and _days(t1, t2) <= 8:
                    notes.append({"kind": "one_sample_gap", "missing_from": t1, "back_at": t2})
                    bridged += 1
                    i += 2
                    continue
            out.append(c)
            i += 1
        if notes:
            e["changes"] = out
            e["bridged"] = e.get("bridged", []) + notes
            last = out[-1]
            e["present"] = not last.get("removed")
            e["last_change"] = last["at"]
    return bridged


def load_samples(samples: Path) -> list[dict]:
    recs = [json.loads(p.read_text()) for p in sorted(samples.glob("*.json"))]
    recs.sort(key=lambda r: datetime.fromisoformat(r["snapshot_time"]))
    return recs


def current_from_aspas_json(path: Path) -> tuple[str, dict[int, list[int]], dict[int, list[str]]]:
    d = json.loads(Path(path).read_text())
    aspas = {int(a["customer_asn"]): a["providers"] for a in d["aspas"]}
    tas = {int(a["customer_asn"]): a.get("tas") for a in d["aspas"]}
    return d["as_of"], aspas, tas


def finish(hist: dict) -> dict:
    hist["generated_at"] = now_ist()
    present = sum(1 for e in hist["customers"].values() if e["present"])
    hist["counts"] = {"customers_ever": len(hist["customers"]), "present": present,
                      "never_changed": sum(1 for e in hist["customers"].values()
                                           if e["present"] and len(e["changes"]) == 1)}
    hist["customers"] = dict(sorted(hist["customers"].items(), key=lambda kv: int(kv[0])))
    return hist


def build_from_samples(samples: Path, current: Path | None = None) -> dict:
    hist = empty_history()
    recs = load_samples(samples)
    for r in recs:
        observe(hist, r["snapshot_time"], {int(c): p for c, p in r["aspas"].items()})
    if recs:
        n = bridge(hist, [r["snapshot_time"] for r in recs])
        hist["sources"].append({"kind": "backfill", "archive": f"rpkiviews.org ({VANTAGE} vantage point)",
                                "url": "https://www.rpkiviews.org/", "from": recs[0]["snapshot_time"],
                                "to": recs[-1]["snapshot_time"], "samples": len(recs), "interval": "weekly",
                                "bridged": n,
                                "note": "July 2023: rpki-client moved to the ASPA profile without per-AFI provider sets and "
                                        "stopped accepting old-format ASPAs (92 -> 1 in the archive). Customers that came "
                                        f"back with the same providers by {PROFILE_RETURN_BY}, and customers missing from "
                                        "a single weekly sample, are kept as one continuous ASPA (see 'bridged')."})
    if current:
        update(hist, current)
    return finish(hist)


def update(hist: dict, current: Path) -> dict:
    at, aspas, tas = current_from_aspas_json(current)
    observe(hist, at, aspas, tas)
    _add_source(hist, {"kind": "hourly", "archive": "rpki-aspa-data's own hourly rpki-client runs",
                       "from": at, "to": at, "interval": "hourly"})
    return hist


def read(path: Path) -> dict:
    """aspa-history.json(.gz) → dict; checks schema_version."""
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt") as f:
        hist = json.load(f)
    if hist.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: unexpected schema_version {hist.get('schema_version')}")
    return hist


def write(hist: dict, out: Path) -> None:
    """Writes gzip JSON (out should end in .json.gz)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(out, "wt", compresslevel=9) as f:
        f.write(json.dumps(hist, separators=(",", ":")) + "\n")


def _dates(a: str, b: str, every: int) -> list[date]:
    d, end, out = date.fromisoformat(a), date.fromisoformat(b), []
    while d <= end:
        out.append(d)
        d += timedelta(days=every)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--samples", type=Path, required=True)
    s.add_argument("--from", dest="start")
    s.add_argument("--to", dest="end", default=date.today().isoformat())
    s.add_argument("--every", type=int, default=7)
    s.add_argument("--dates", nargs="*", default=[])
    s.add_argument("--budget-minutes", type=float, default=0)
    b = sub.add_parser("build")
    b.add_argument("--samples", type=Path, required=True)
    b.add_argument("--current", type=Path)
    b.add_argument("--out", type=Path, required=True)
    u = sub.add_parser("update")
    u.add_argument("--previous", type=Path, required=True)
    u.add_argument("--current", type=Path, required=True)
    u.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    if args.cmd == "sample":
        days = [date.fromisoformat(x) for x in args.dates] or _dates(args.start, args.end, args.every)
        deadline = time.time() + args.budget_minutes * 60 if args.budget_minutes else None
        _, left = sample(days, args.samples, deadline, window=args.every if not args.dates else 1)
        print(f"remaining={left}")
    elif args.cmd == "build":
        hist = build_from_samples(args.samples, args.current)
        write(hist, args.out)
        print(json.dumps(hist["counts"]))
    else:
        if not args.previous.exists():
            print("no previous aspa-history.json (back-fill not published yet): skipped", file=sys.stderr)
            return
        hist = read(args.previous)
        write(finish(update(hist, args.current)), args.out)
        print(json.dumps(hist["counts"]))


if __name__ == "__main__":
    main()
