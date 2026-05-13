"""Protocol decoder.

Takes a raw Scapy packet and returns a JSON-serialisable dict suitable for
streaming to the dashboard. Decoding has no side effects: the same packet is
always rendered the same way.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

try:
    from scapy.all import (
        Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw,
    )
except Exception:  # pragma: no cover - scapy optional at import time
    Ether = IP = IPv6 = TCP = UDP = ICMP = ARP = DNS = Raw = None  # type: ignore


TCP_FLAGS = {
    0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH",
    0x10: "ACK", 0x20: "URG", 0x40: "ECE", 0x80: "CWR",
}


def _safe_int(v) -> Optional[int]:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def decode_packet(pkt: Any, *, seq: int = 0) -> Dict[str, Any]:
    """Decode a Scapy packet into a JSON-serialisable dict."""
    out: Dict[str, Any] = {
        "seq": seq,
        "ts": getattr(pkt, "time", time.time()) if pkt else time.time(),
        "length": len(bytes(pkt)) if pkt else 0,
        "summary": "",
        "layers": {},
        "src": None, "dst": None,
        "proto": "UNKNOWN",
        "sport": None, "dport": None,
        "flags": [],
    }
    if pkt is None:
        return out

    try:
        out["summary"] = pkt.summary()
    except Exception:
        out["summary"] = "<unparseable>"

    # Ethernet
    if Ether and Ether in pkt:
        try:
            eth = pkt[Ether]
            out["layers"]["ethernet"] = {"src": eth.src, "dst": eth.dst, "type": hex(int(eth.type))}
        except Exception:
            pass

    # IPv4 / IPv6
    if IP and IP in pkt:
        try:
            ip = pkt[IP]
            out["src"] = ip.src
            out["dst"] = ip.dst
            out["layers"]["ip"] = {
                "src": ip.src, "dst": ip.dst,
                "ttl": _safe_int(ip.ttl), "proto": _safe_int(ip.proto),
                "len": _safe_int(ip.len),
            }
        except Exception:
            pass
    elif IPv6 and IPv6 in pkt:
        try:
            ip = pkt[IPv6]
            out["src"] = ip.src
            out["dst"] = ip.dst
            out["layers"]["ipv6"] = {"src": ip.src, "dst": ip.dst,
                                     "hlim": _safe_int(ip.hlim), "nh": _safe_int(ip.nh)}
        except Exception:
            pass

    # Transport
    if TCP and TCP in pkt:
        try:
            tcp = pkt[TCP]
            flags = _flags_from_int(int(tcp.flags))
            out["sport"] = _safe_int(tcp.sport)
            out["dport"] = _safe_int(tcp.dport)
            out["proto"] = "TCP"
            out["flags"] = flags
            out["layers"]["tcp"] = {
                "sport": _safe_int(tcp.sport), "dport": _safe_int(tcp.dport),
                "seq": _safe_int(tcp.seq), "ack": _safe_int(tcp.ack),
                "flags": flags, "window": _safe_int(tcp.window),
            }
        except Exception:
            pass
    elif UDP and UDP in pkt:
        try:
            udp = pkt[UDP]
            sport = _safe_int(udp.sport)
            dport = _safe_int(udp.dport)
            udp_len = _safe_int(udp.fields.get("len"))
            out["sport"] = sport
            out["dport"] = dport
            out["proto"] = "UDP"
            out["layers"]["udp"] = {"sport": sport, "dport": dport, "len": udp_len}
        except Exception:
            pass
    elif ICMP and ICMP in pkt:
        try:
            out["proto"] = "ICMP"
            out["layers"]["icmp"] = {"type": _safe_int(pkt[ICMP].type), "code": _safe_int(pkt[ICMP].code)}
        except Exception:
            pass
    elif ARP and ARP in pkt:
        try:
            out["proto"] = "ARP"
            out["layers"]["arp"] = {"psrc": pkt[ARP].psrc, "pdst": pkt[ARP].pdst, "op": _safe_int(pkt[ARP].op)}
        except Exception:
            pass

    # DNS application layer
    if DNS and DNS in pkt:
        try:
            dns = pkt[DNS]
            qname = None
            if dns.qd is not None:
                try:
                    qname = dns.qd.qname.decode(errors="replace").rstrip(".")
                except Exception:
                    pass
            out["layers"]["dns"] = {"qr": _safe_int(dns.qr), "qname": qname, "ancount": _safe_int(dns.ancount)}
            out["proto"] = "DNS"
        except Exception:
            pass

    # HTTP heuristic on TCP/80
    if Raw and Raw in pkt and out["proto"] in ("TCP", "HTTP") and (out["dport"] == 80 or out["sport"] == 80):
        try:
            payload = bytes(pkt[Raw].load)
            first_line = payload.split(b"\r\n", 1)[0].decode(errors="replace")
            if first_line.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")):
                out["layers"]["http"] = {"first_line": first_line[:200]}
                out["proto"] = "HTTP"
        except Exception:
            pass

    return out


def _flags_from_int(f: int) -> list[str]:
    return [name for mask, name in TCP_FLAGS.items() if f & mask]


def filter_match(pkt_dict: Dict[str, Any], expr: Optional[str]) -> bool:
    """Tiny filter language: 'ip.src == 10.0.0.1 and tcp.port == 443'."""
    if not expr:
        return True
    try:
        clauses = [c.strip() for c in expr.split(" and ")]
        for clause in clauses:
            if "==" not in clause:
                return False
            field, value = [s.strip() for s in clause.split("==", 1)]
            value = value.strip("'\"")
            if field == "ip.src" and pkt_dict.get("src") != value:
                return False
            if field == "ip.dst" and pkt_dict.get("dst") != value:
                return False
            if field == "tcp.port":
                p = int(value)
                if pkt_dict.get("proto") != "TCP" or p not in (pkt_dict.get("sport"), pkt_dict.get("dport"