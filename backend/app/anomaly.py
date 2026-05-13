"""Lightweight anomaly heuristics — not ML, but useful first-pass signal."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple


SUSPICIOUS_PORTS = {23, 445, 1433, 3306, 3389, 5900, 6379, 9200, 27017}


class AnomalyDetector:
    """Stateful heuristics; call .feed(pkt_dict) for each packet."""

    def __init__(self, scan_window_sec: float = 5.0, scan_threshold: int = 15) -> None:
        # src -> deque of (ts, dport) within window
        self._scan_state: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        # src -> deque of (ts, qname len) for DNS tunnel heuristic
        self._dns_state: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.window = scan_window_sec
        self.threshold = scan_threshold
        self.alerts: List[dict] = []

    def feed(self, pkt: dict) -> List[dict]:
        new_alerts: list[dict] = []
        proto = pkt.get("proto")
        src = pkt.get("src")
        ts = pkt.get("ts", 0.0)

        # SYN scan: many unique destination ports from one source in a short window with SYN only
        if proto == "TCP" and src and "SYN" in pkt.get("flags", []) and "ACK" not in pkt.get("flags", []):
            dq = self._scan_state[src]
            dq.append((ts, pkt.get("dport") or 0))
            cutoff = ts - self.window
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            unique = {p for _, p in dq}
            if len(unique) >= self.threshold:
                new_alerts.append({
                    "type": "port_scan",
                    "severity": "high",
                    "src": src,
                    "unique_ports": len(unique),
                    "window_sec": self.window,
                    "ts": ts,
                })
                dq.clear()  # avoid duplicate alerts every packet

        # DNS tunnel heuristic: many long qnames from same src
        if proto == "DNS":
            qname = (pkt.get("layers") or {}).get("dns", {}).get("qname") or ""
            if len(qname) > 50 and src:
                dq2 = self._dns_state[src]
                dq2.append((ts, len(qname)))
                cutoff = ts - self.window
                while dq2 and dq2[0][0] < cutoff:
                    dq2.popleft()
                if len(dq2) >= 10:
                    new_alerts.append({
                        "type": "dns_tunnel_suspect",
                        "severity": "medium",
                        "src": src,
                        "long_queries": len(dq2),
                        "ts": ts,
                    })
                    dq2.clear()

        # Suspicious destination port
        dport = pkt.get("dport")
        if dport in SUSPICIOUS_PORTS:
            new_alerts.append({
                "type": "suspicious_port",
                "severity": "low",
                "dst": pkt.get("dst"),
                "dport": dport,
                "ts": ts,
            })

        self.alerts.extend(new_alerts)
        return new_alerts
