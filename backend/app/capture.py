"""Capture engine — wraps Scapy sniff() and pcap reading.

Live capture runs in a background thread and pushes decoded dicts into an
asyncio.Queue so the FastAPI websocket can stream them out.
"""
from __future__ import annotations

import asyncio
import threading
from typing import Optional

from .decoder import decode_packet


class CaptureEngine:
    def __init__(self, queue: asyncio.Queue, max_packets: int = 10_000) -> None:
        self._q = queue
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._seq = 0
        self.max_packets = max_packets

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start_live(self, iface: str, bpf: str = "", loop: asyncio.AbstractEventLoop | None = None) -> None:
        if self.is_running():
            return
        self._loop = loop or asyncio.get_event_loop()
        self._stop.clear()

        def _run() -> None:
            from scapy.all import sniff  # imported lazily so test env without scapy still works
            sniff(
                iface=iface,
                filter=bpf or None,
                prn=self._on_packet,
                store=False,
                stop_filter=lambda _p: self._stop.is_set(),
            )

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def load_pcap(self, path: str) -> int:
        from scapy.all import PcapReader
        count = 0
        with PcapReader(path) as rdr:
            for pkt in rdr:
                self._on_packet(pkt)
                count += 1
                if count >= self.max_packets:
                    break
        return count

    def _on_packet(self, pkt) -> None:
        self._seq += 1
        decoded = decode_packet(pkt, seq=self._seq)
        if self._loop is not None and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self._q.put(decoded), self._loop)
        else:
            # Synchronous fallback (e.g., pcap load before loop starts)
            try:
                self._q.put_nowait(decoded)
            except asyncio.QueueFull:
                pass
