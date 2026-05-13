# PacketSleuth

A Wireshark-style web packet analyzer with a real-time React dashboard. Capture live traffic or upload `.pcap` files, dissect protocols from Ethernet to HTTP/TLS, watch flows assemble in real time, and get automated hints when something looks like a port scan or DNS tunnel.

![Status](https://img.shields.io/badge/status-active-success) ![License](https://img.shields.io/badge/license-MIT-blue) ![Python](https://img.shields.io/badge/python-3.11-blue) ![Docker](https://img.shields.io/badge/docker-ready-brightgreen)

## Features

- **Live capture** via Scapy with selectable interface and BPF filters
- **Offline pcap upload** with replay-mode playback
- **Multi-layer dissection**: Ethernet, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, HTTP, TLS (SNI)
- **Flow reconstruction** with top-talkers, byte counts, geo hints
- **Anomaly detection** heuristics: SYN scans, slow-port-scans, DNS exfil patterns, suspicious destination ports
- **Searchable filter syntax**: `ip.src == 10.0.0.1 and tcp.port == 443`
- **WebSocket streaming** to a React dashboard for sub-second updates
- **REST API** for programmatic access

## Architecture

```mermaid
flowchart LR
    A[Network Interface / PCAP] -->|Scapy sniff| B[Capture Engine]
    B --> C[Protocol Decoder]
    C --> D[Flow Tracker]
    C --> E[Anomaly Detector]
    D --> F[(In-memory store)]
    E --> F
    F --> G[FastAPI REST + WebSocket]
    G --> H[React Dashboard]
```

## Quick start

```bash
# One-command launch
docker compose up --build

# Open the dashboard
open http://localhost:3000
```

### Local dev

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Frontend
cd ../frontend
npm install
npm run dev
```

### Configuration

| Env var | Default | Purpose |
|---|---|---|
| `PS_CAPTURE_IFACE` | `lo` | Default capture interface |
| `PS_BPF_FILTER` | `` | Default BPF filter |
| `PS_MAX_PACKETS` | `10000` | Ring buffer size |
| `PS_API_PORT` | `8000` | REST/WS port |

## Usage

```bash
# Upload a pcap via REST
curl -F "file=@sample.pcap" http://localhost:8000/api/upload

# Start a live capture
curl -X POST http://localhost:8000/api/capture/start \
     -H "Content-Type: application/json" \
     -d '{"iface":"eth0","bpf":"tcp port 80"}'

# Stream packets via WebSocket
wscat -c ws://localhost:8000/ws/packets
```

## Demo

![demo](docs/demo.gif)

> Replace `docs/demo.gif` with your own 60-second screen capture once recorded.

## Tests

```bash
cd backend
pytest -v
```

See [TEST_REPORT.md](TEST_REPORT.md) for the full scenario matrix.

## License

MIT — see [LICENSE](LICENSE).
