"""Read rpki-client's output files: `json` (validated payloads) and `metrics` (OpenMetrics).

Only the Python standard library is used.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

# Trust anchors, in the order they are shown everywhere. The names are rpki-client's TAL names.
TAS = ("afrinic", "apnic", "arin", "lacnic", "ripe")


class Vrp(NamedTuple):
    asn: int
    prefix: str
    max_length: int
    ta: str
    expires: int  # Unix seconds


def vrp_sort_key(v: Vrp):
    net = ipaddress.ip_network(v.prefix)
    return (net.version, int(net.network_address), net.prefixlen, v.max_length, v.asn, v.ta)


def load_json(path: Path) -> dict:
    return json.loads(Path(path).read_text())


def vrps_from(doc: dict) -> list[Vrp]:
    out = [Vrp(int(r["asn"]), r["prefix"], int(r["maxLength"]), r["ta"], int(r["expires"]))
           for r in doc.get("roas", [])]
    out.sort(key=vrp_sort_key)
    return out


def aspas_from(doc: dict) -> list[dict]:
    """Validated ASPA payloads: one per customer AS (rpki-client merges them across TAs)."""
    out = []
    for a in doc.get("aspas", []):
        out.append({"customer_asn": int(a["customer_asid"]),
                    "providers": sorted(int(p) for p in a["providers"]),
                    "expires": int(a["expires"])})
    out.sort(key=lambda a: a["customer_asn"])
    return out


_METRIC = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)')
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_ ]*)="((?:[^"\\]|\\.)*)"')


def parse_metrics(text: str) -> list[tuple[str, dict, float]]:
    """OpenMetrics text → [(metric name, labels, value)]. Comment lines are skipped."""
    rows = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = _METRIC.match(line)
        if not m:
            continue
        labels = {k: v.replace('\\"', '"').replace("\\\\", "\\") for k, v in _LABEL.findall(m.group(2) or "")}
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        rows.append((m.group(1), labels, value))
    return rows


def ta_object_stats(metrics: list[tuple[str, dict, float]]) -> dict[str, dict[str, int]]:
    """Per-TA object counts, e.g. {"ripe": {"roa_valid": 51234, "aspa_valid": 900, ...}}.

    rpki-client writes lines like rpki_client_ta_objects{name="ripe",type="roa",state="valid"} 51234.
    """
    out: dict[str, dict[str, int]] = defaultdict(dict)
    for name, labels, value in metrics:
        if name != "rpki_client_ta_objects" or "name" not in labels:
            continue
        typ = labels.get("type", "").replace(" ", "_")
        state = labels.get("state", "").replace(" ", "_").replace("-", "_")
        key = f"{typ}_{state}" if state else typ
        out[labels["name"]][key] = int(value)
    return dict(out)


def repository_stats(metrics: list[tuple[str, dict, float]]) -> dict:
    """Publication points: how many synced (by protocol) or failed, and the failed ones."""
    state: dict[tuple, str] = {}
    proto: dict[tuple, str] = {}
    for name, labels, value in metrics:
        if value != 1:
            continue
        key = (labels.get("carepo", ""), labels.get("notify", ""))
        if name == "rpki_client_repository_state":
            state[key] = labels.get("rpki_client_repository_state", "")
        elif name == "rpki_client_repository_protos":
            proto[key] = labels.get("rpki_client_repository_protos", "")
    by_proto: dict[str, int] = defaultdict(int)
    failed = []
    for key, st in state.items():
        if st == "synced":
            by_proto[proto.get(key, "unknown")] += 1
        else:
            failed.append({"carepo": key[0], **({"notify": key[1]} if key[1] else {})})
    failed.sort(key=lambda f: (f.get("notify", ""), f["carepo"]))
    return {"total": len(state), "synced": sum(by_proto.values()), "synced_by_protocol": dict(sorted(by_proto.items())),
            "failed": len(failed), "failed_list": failed}
