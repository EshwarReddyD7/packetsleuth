"""Tests for anomaly detection heuristics."""
from app.anomaly import AnomalyDetector


def _syn(src, dport, ts):
    return {"proto": "TCP", "src": src, "dst": "10.0.0.99", "sport": 12345,
            "dport": dport, "flags": ["SYN"], "ts": ts, "layers": {}}


def test_detects_port_scan():
    ad = AnomalyDetector(scan_window_sec=5, scan_threshold=10)
    alerts = []
    for port in range(1, 16):
        alerts += ad.feed(_syn("10.0.0.1", port, ts=1000.0 + port * 0.1))
    types = [a["type"] for a in alerts]
    assert "port_scan" in types


def test_does_not_flag_below_threshold():
    ad = AnomalyDetector(scan_window_sec=5, scan_threshold=15)
    alerts = []
    for port in range(1, 5):
        alerts += ad.feed(_syn("10.0.0.2", port, ts=2000.0 + port * 0.1))
    assert all(a["type"] != "port_scan" for a in alerts)


def test_suspicious_port_alert():
    ad = AnomalyDetector()
    pkt = {"proto": "TCP", "src": "10.0.0.5", "dst": "10.0.0.6",
           "sport": 4444, "dport": 3389, "flags": ["SYN"], "ts": 1.0, "layers": {}}
    alerts = ad.feed(pkt)
    assert any(a["type"] == "suspicious_port" for a in alerts)


def test_dns_tunnel_heuristic():
    ad = AnomalyDetector()
    alerts = []
    long_name = "a" * 60 + ".exfil.test"
    for i in range(12):
        pkt = {"proto": "DNS", "src": "10.0.0.7", "dst": "8.8.8.8",
               "sport": 33333, "dport": 53, "flags": [], "ts": 5.0 + i * 0.1,
               "layers": {"dns": {"qname": long_name, "qr": 0, "ancount": 0}}}
        alerts += ad.feed(pkt)
    assert any(a["type"] == "dns_tunnel_suspect" for a in alerts)
