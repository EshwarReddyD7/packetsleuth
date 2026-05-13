"""Tests for the protocol decoder."""
import pytest

scapy = pytest.importorskip("scapy.all")

from app.decoder import decode_packet, filter_match  # noqa: E402


def test_decode_tcp_syn():
    pkt = scapy.IP(src="10.0.0.1", dst="10.0.0.2") / scapy.TCP(sport=12345, dport=80, flags="S")
    pkt = scapy.IP(bytes(pkt))
    out = decode_packet(pkt, seq=1)
    assert out["proto"] == "TCP"
    assert out["src"] == "10.0.0.1"
    assert out["dst"] == "10.0.0.2"
    assert out["dport"] == 80
    assert "SYN" in out["flags"]


def test_decode_udp():
    pkt = scapy.IP(src="10.0.0.5", dst="8.8.8.8") / scapy.UDP(sport=33333, dport=53)
    pkt = scapy.IP(bytes(pkt))
    out = decode_packet(pkt, seq=2)
    assert out["proto"] == "UDP"
    assert out["dport"] == 53


def test_decode_empty_packet_does_not_crash():
    out = decode_packet(None, seq=0)
    assert out["proto"] == "UNKNOWN"


def test_filter_match_ip_src():
    pkt = {"src": "10.0.0.1", "proto": "TCP", "sport": 12345, "dport": 80}
    assert filter_match(pkt, "ip.src == 10.0.0.1")
    assert not filter_match(pkt, "ip.src == 10.0.0.2")


def test_filter_empty_matches_all():
    assert filter_match({"src": "x"}, "")
    assert filter_match({"src": "x"}, None)
