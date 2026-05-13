"""PacketSleuth FastAPI app — REST + WebSocket."""
from __future__ import annotations

import asyncio
import os
import tempfile
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .anomaly import AnomalyDetector
from .capture import CaptureEngine
from .decoder import filter_match
from .flows import FlowTable

MAX_PACKETS = int(os.getenv("PS_MAX_PACKETS", "10000"))
DEFAULT_IFACE = os.getenv("PS_CAPTURE_IFACE", "lo")
DEFAULT_BPF = os.getenv("PS_BPF_FILTER", "")


class CaptureStartReq(BaseModel):
    iface: Optional[str] = None
    bpf: Optional[str] = ""


class AppState:
    def __init__(self) -> None:
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=50_000)
        self.engine: CaptureEngine = CaptureEngine(self.queue, max_packets=MAX_PACKETS)
        self.flows = FlowTable()
        self.anomaly = AnomalyDetector()
        self.recent: list[dict] = []  # ring buffer for /api/packets
        self.recent_cap = 2000

    def record(self, pkt: dict) -> None:
        self.flows.add(pkt)
        self.anomaly.feed(pkt)
        self.recent.append(pkt)
        if len(self.recent) > self.recent_cap:
            self.recent = self.recent[-self.recent_cap:]


state = AppState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Background fan-out task: pull from queue, fold into state.
    task = asyncio.create_task(_consumer())
    yield
    task.cancel()


async def _consumer() -> None:
    while True:
        pkt = await state.queue.get()
        state.record(pkt)


app = FastAPI(title="PacketSleuth", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "capturing": state.engine.is_running()}


@app.get("/api/packets")
def list_packets(limit: int = 200, q: str = "") -> dict:
    matches = [p for p in state.recent if filter_match(p, q)]
    return {"count": len(matches), "packets": matches[-limit:]}


@app.get("/api/flows")
def list_flows(top: int = 20) -> dict:
    return {"flows": state.flows.top_talkers(top), "total": len(state.flows)}


@app.get("/api/alerts")
def list_alerts() -> dict:
    return {"alerts": state.anomaly.alerts[-200:]}


@app.post("/api/capture/start")
def start_capture(req: CaptureStartReq) -> dict:
    iface = req.iface or DEFAULT_IFACE
    state.engine.start_live(iface=iface, bpf=req.bpf or DEFAULT_BPF, loop=asyncio.get_event_loop())
    return {"started": True, "iface": iface, "bpf": req.bpf or DEFAULT_BPF}


@app.post("/api/capture/stop")
def stop_capture() -> dict:
    state.engine.stop()
    return {"stopped": True}


@app.post("/api/upload")
async def upload_pcap(file: UploadFile = File(...)) -> dict:
    if not file.filename or not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(400, "Expected .pcap or .pcapng file")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    count = state.engine.load_pcap(tmp_path)
    return {"loaded": count, "filename": file.filename}


@app.websocket("/ws/packets")
async def ws_packets(ws: WebSocket) -> None:
    await ws.accept()
    cursor = len(state.recent)
    try:
        while True:
            await asyncio.sleep(0.25)
            if cursor < len(state.recent):
                batch = state.recent[cursor:]
                cursor = len(state.recent)
                await ws.send_json({"type": "packets", "data": batch})
    except WebSocketDisconnect:
        return
