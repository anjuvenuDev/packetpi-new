from __future__ import annotations

import queue
import threading
from pathlib import Path
from typing import Callable, Optional

from scapy.all import PcapWriter, sniff


packet_queue = queue.Queue()


class PacketSniffer:
    def __init__(self, interface: str, pcap_path: Path, packet_handler: Optional[Callable] = None):
        self.interface = interface
        self.pcap_path = Path(pcap_path)
        self.packet_handler = packet_handler
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._writer: Optional[PcapWriter] = None
        self._lock = threading.Lock()
        self._last_error: Optional[str] = None
        self._captured = 0

    def start(self) -> dict:
        if self._thread is not None and self._thread.is_alive():
            return self.status()

        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="packetpi-sniffer", daemon=True)
        self._thread.start()
        return self.status()

    def stop(self) -> dict:
        self._stop.set()
        return self.status()

    def status(self) -> dict:
        return {
            "running": self._thread is not None and self._thread.is_alive(),
            "interface": self.interface,
            "pcap_path": str(self.pcap_path),
            "captured": self._captured,
            "last_error": self._last_error,
        }

    def _run(self) -> None:
        try:
            sniff(
                iface=self.interface,
                prn=self._capture,
                store=False,
                stop_filter=lambda _packet: self._stop.is_set(),
            )
        except Exception as exc:
            self._last_error = str(exc)
        finally:
            if self._writer is not None:
                self._writer.close()
                self._writer = None

    def _capture(self, packet) -> None:
        with self._lock:
            self._captured += 1
            if self._writer is None:
                from scapy.config import conf

                linktype = conf.l2types.layer2num.get(packet.__class__, 1)
                self._writer = PcapWriter(str(self.pcap_path), append=True, sync=True, linktype=linktype)
            if self._writer is not None:
                self._writer.write(packet)
        packet_queue.put(packet)
        if self.packet_handler is not None:
            try:
                self.packet_handler(packet)
            except Exception as exc:
                self._last_error = str(exc)


def start_sniffer(interface):
    sniffer = PacketSniffer(interface=interface, pcap_path=Path(__file__).resolve().parents[1] / "logs" / "capture.pcap")
    return sniffer.start()
