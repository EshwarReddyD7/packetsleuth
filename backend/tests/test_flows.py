from app.flows import FlowTable


def test_flow_aggregates_by_5tuple():
    ft = FlowTable()
    base = {"src": "10.0.0.1", "dst": "10.0.0.2", "sport": 1234,
            "dport": 80, "proto": "TCP", "length": 100, "ts": 1.0, "flags": ["SYN"]}
    ft.add(base)
    ft.add({**base, "length": 200, "ts": 2.0, "flags": ["ACK"]})
    flows = ft.all_flows()
    assert len(flows) == 1
    assert flows[0]["packets"] == 2
    assert flows[0]["bytes"] == 300
    assert "SYN" in flows[0]["flags_seen"]
    assert "ACK" in flows[0]["flags_seen"]


def test_top_talkers_sorted_by_bytes():
    ft = FlowTable()
    ft.add({"src": "a", "dst": "b", "sport": 1, "dport": 80, "proto": "TCP", "length": 50, "ts": 1, "flags": []})
    ft.add({"src": "c", "dst": "d", "sport": 1, "dport": 80, "proto": "TCP", "length": 5000, "ts": 1, "flags": []})
    top = ft.top_talkers(2)
    assert top[0]["src"] == "c"
