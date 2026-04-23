from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from scapy.layers.inet import TCP, UDP

from receiver.sniffer import PacketSniffer
from shared.packet_contract import normalize_contract, utc_timestamp
from shared.validator import validate


BASE_DIR = Path(__file__).resolve().parents[1]
CONFIG_PATH = BASE_DIR / "config.json"
LOG_PATH = BASE_DIR / "logs" / "events.json"
PCAP_PATH = BASE_DIR / "logs" / "capture.pcap"
CONTRACTS_PATH = BASE_DIR / "receiver" / "receiver_contracts.json"
LEGACY_CONTRACT_PATH = BASE_DIR / "receiver" / "receiver_contract.json"

app = FastAPI(title="PACKETPI Receiver")


class ContractRequest(BaseModel):
    contract: dict[str, Any]


contracts_lock = threading.Lock()
contracts: dict[str, dict[str, Any]] = {}
sniffer: Optional[PacketSniffer] = None
packet_stats_lock = threading.Lock()
packet_stats: dict[str, Any] = {
    "handled": 0,
    "logged": 0,
    "dropped_ignored_port": 0,
    "dropped_unbound": 0,
    "last_drop_reason": None,
    "last_drop_summary": None,
}


def _load_config() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text())
    return {"interface": "lo", "log_unbound_packets": False}


def _ensure_paths() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.write_text("[]")
    CONTRACTS_PATH.parent.mkdir(parents=True, exist_ok=True)


def _read_json_array(path: Path) -> list[Any]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return data
    return []


def _append_log(entry: dict[str, Any]) -> None:
    _ensure_paths()
    logs = _read_json_array(LOG_PATH)
    logs.append(entry)
    LOG_PATH.write_text(json.dumps(logs, indent=2))


def _persist_contracts() -> None:
    with contracts_lock:
        payload = list(contracts.values())
    CONTRACTS_PATH.write_text(json.dumps(payload, indent=2))


def _load_contracts() -> None:
    loaded = _read_json_array(CONTRACTS_PATH)
    if not loaded and LEGACY_CONTRACT_PATH.exists():
        try:
            legacy = json.loads(LEGACY_CONTRACT_PATH.read_text())
            if isinstance(legacy, dict):
                loaded = [legacy]
        except json.JSONDecodeError:
            loaded = []

    with contracts_lock:
        contracts.clear()
        for contract in loaded:
            try:
                normalized = normalize_contract(contract, "", refresh_integrity=False)
            except Exception:
                continue
            contracts[str(normalized["contract_id"])] = normalized


def _get_contract(contract_id: str) -> Optional[dict[str, Any]]:
    with contracts_lock:
        contract = contracts.get(contract_id)
        return dict(contract) if contract is not None else None


def _packet_contains_binding(packet) -> bool:
    try:
        if not packet.haslayer("Raw"):
            return False
        payload = bytes(packet["Raw"].load).decode("utf-8", errors="ignore")
        return "||CID:" in payload and "||HASH:" in payload
    except Exception:
        return False


def _packet_uses_ignored_port(packet, ignored_ports: set[int]) -> bool:
    for layer in (TCP, UDP):
        if not packet.haslayer(layer):
            continue
        transport = packet[layer]
        sport = int(getattr(transport, "sport", 0))
        dport = int(getattr(transport, "dport", 0))
        return sport in ignored_ports or dport in ignored_ports
    return False


def _record_packet_stat(kind: str, packet=None, reason: Optional[str] = None) -> None:
    with packet_stats_lock:
        packet_stats["handled"] += 1
        if kind == "logged":
            packet_stats["logged"] += 1
            return
        packet_stats[kind] += 1
        packet_stats["last_drop_reason"] = reason
        packet_stats["last_drop_summary"] = packet.summary() if packet is not None else None


def _packet_stats() -> dict[str, Any]:
    with packet_stats_lock:
        return dict(packet_stats)


def _reset_packet_stats() -> None:
    with packet_stats_lock:
        packet_stats.update(
            {
                "handled": 0,
                "logged": 0,
                "dropped_ignored_port": 0,
                "dropped_unbound": 0,
                "last_drop_reason": None,
                "last_drop_summary": None,
            }
        )


def _handle_packet(packet) -> None:
    config = _load_config()
    ignored_ports = {
        int(config.get("sender_backend_port", 8000)),
        int(config.get("receiver_backend_port", 8001)),
        *[int(port) for port in config.get("ignored_validation_ports", [])],
    }
    if _packet_uses_ignored_port(packet, ignored_ports):
        _record_packet_stat("dropped_ignored_port", packet, "ignored backend/UI port")
        return
    if not config.get("log_unbound_packets", False) and not _packet_contains_binding(packet):
        _record_packet_stat("dropped_unbound", packet, "missing PACKETPI binding markers")
        return

    result = validate(packet, contract_lookup=_get_contract)
    entry = {
        "timestamp": utc_timestamp(),
        "direction": "receiver",
        "contract_id": result.get("contract_id"),
        "packet_summary": packet.summary(),
        "status": result["status"],
        "errors": result["errors"],
    }
    _append_log(entry)
    _record_packet_stat("logged")


def _start_sniffer_from_config() -> dict[str, Any]:
    global sniffer
    config = _load_config()
    interface = config.get("interface") or "lo"
    if sniffer is None:
        sniffer = PacketSniffer(interface=interface, pcap_path=PCAP_PATH, packet_handler=_handle_packet)
    return sniffer.start()


@app.on_event("startup")
def startup() -> None:
    _ensure_paths()
    _load_contracts()
    if _load_config().get("auto_start_sniffer", True):
        try:
            _start_sniffer_from_config()
        except Exception as exc:
            _append_log(
                {
                    "timestamp": utc_timestamp(),
                    "direction": "receiver",
                    "contract_id": None,
                    "packet_summary": "sniffer startup",
                    "status": "FAIL",
                    "errors": [str(exc)],
                }
            )


@app.get("/health")
async def health():
    status = sniffer.status() if sniffer is not None else {"running": False}
    return {"status": "ok", "component": "receiver", "sniffer": status, "packet_stats": _packet_stats()}


@app.post("/start_sniffer")
async def start_sniffer():
    try:
        return _start_sniffer_from_config()
    except Exception as exc:
        raise HTTPException(status_code=500, detail={"status": "FAIL", "errors": [str(exc)]})


@app.post("/set_contract")
async def set_contract(request: ContractRequest):
    try:
        contract = normalize_contract(request.contract, "", refresh_integrity=False)
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"status": "FAIL", "errors": [str(exc)]})

    with contracts_lock:
        contracts[str(contract["contract_id"])] = contract
    _persist_contracts()
    return {"status": "PASS", "contract_id": contract["contract_id"], "contract": contract}


@app.post("/contract")
async def receive_contract(contract: dict[str, Any]):
    return await set_contract(ContractRequest(contract=contract))


@app.get("/contracts")
async def list_contracts():
    with contracts_lock:
        return list(contracts.values())


@app.get("/logs")
async def logs():
    _ensure_paths()
    return _read_json_array(LOG_PATH)


@app.post("/clear_logs")
async def clear_logs():
    _ensure_paths()
    LOG_PATH.write_text("[]")
    _reset_packet_stats()
    return {"status": "PASS", "message": "Logs cleared"}


@app.post("/clear_all")
async def clear_all():
    _ensure_paths()
    LOG_PATH.write_text("[]")
    _reset_packet_stats()
    if PCAP_PATH.exists():
        PCAP_PATH.write_bytes(b"")
    return {"status": "PASS", "message": "Logs and PCAP cleared"}


@app.get("/download_logs")
async def download_logs():
    _ensure_paths()
    return FileResponse(LOG_PATH, filename="events.json", media_type="application/json")


@app.get("/download_pcap")
async def download_pcap():
    _ensure_paths()
    if not PCAP_PATH.exists():
        raise HTTPException(status_code=404, detail="PCAP file is not available yet")
    return FileResponse(PCAP_PATH, filename="capture.pcap", media_type="application/vnd.tcpdump.pcap")
