"""Flow tracking: aggregate packets into 5-tuple flows."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Tuple


@dataclass
class Flow:
    key: Tuple[str, int, str, int, str]
    packets: int = 0
    bytes_: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    flags_seen: set = field(default_factory=set)

    def as_dict(self) -> dict:
        return {
            "src": self.key[0], "sport": self.key[1],
            "dst": self.key[2], "dport": self.key[3],
            "proto": self.key[4],
            "packets": self.packets, "bytes": self.bytes_,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "flags_seen": sorted(self.flags_seen),
        }


class FlowTable:
    def __init__(self) -> None:
        self._flows: Dict[Tuple, Flow] = {}

    def add(self, pkt: dict) -> Flow:
        key = (
            pkt.get("src") or "?", pkt.get("sport") or 0,
            pkt.get("dst") or "?", pkt.get("dport") or 0,
            pkt.get("proto") or "UNKNOWN",
        )
        flow = self._flows.get(key)
        if flow is None:
            flow = Flow(key=key, first_seen=pkt["ts"], last_seen=pkt["ts"])
            self._flows[key] = flow
        flow.packets += 1
        flow.bytes_ += pkt.get("length", 0)
        flow.last_seen = pkt["ts"]
        for fl in pkt.get("flags", []):
            flow.flags_seen.add(fl)
        return flow

    def top_talkers(self, n: int = 10) -> list[dict]:
        flows = sorted(self._flows.values(), key=lambda f: f.bytes_, reverse=True)
        return [f.as_dict() for f in flows[:n]]

    def all_flows(self) -> list[dict]:
        return [f.as_dict() for f in self._flows.values()]

    def __len__(self) -> int:
        return len(self._flows)
