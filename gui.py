"""PacketSleuth GUI — upload a pcap, see decoded packets, flows, alerts.

Run:  streamlit run gui.py
"""
import streamlit as st
import sys, os, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from backend.app.decoder import decode_packet
from backend.app.flows import FlowTable
from backend.app.anomaly import AnomalyDetector

st.set_page_config(page_title="PacketSleuth", page_icon="📡", layout="wide")
st.title("PacketSleuth")
st.caption("Drop a .pcap file. We dissect every packet, build flows, flag anomalies.")

uploaded = st.file_uploader("Upload a .pcap or .pcapng file", type=["pcap", "pcapng"])
if uploaded:
    from scapy.all import PcapReader
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(uploaded.read()); path = tmp.name

    flows = FlowTable()
    ad = AnomalyDetector()
    packets = []
    with PcapReader(path) as rdr:
        for i, pkt in enumerate(rdr, 1):
            d = decode_packet(pkt, seq=i)
            packets.append(d)
            flows.add(d)
            ad.feed(d)
            if i >= 5000: break

    cols = st.columns(4)
    cols[0].metric("Packets", len(packets))
    cols[1].metric("Flows", len(flows))
    cols[2].metric("Alerts", len(ad.alerts))
    cols[3].metric("Bytes", sum(p["length"] for p in packets))

    if ad.alerts:
        st.error(f"🚨 {len(ad.alerts)} anomaly alert(s)")
        st.dataframe(ad.alerts[-20:], hide_index=True, use_container_width=True)

    st.subheader("Top flows")
    st.dataframe(flows.top_talkers(20), hide_index=True, use_container_width=True)

    st.subheader("Recent packets")
    st.dataframe([{"#":p["seq"],"proto":p["proto"],"src":p["src"],"sport":p["sport"],
                   "dst":p["dst"],"dport":p["dport"],"len":p["length"],"summary":p["summary"]}
                  for p in packets[-50:]], hide_index=True, use_container_width=True)
