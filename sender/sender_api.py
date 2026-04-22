from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import requests

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from scapy.all import send

from sender.packet_builder import build_packet
from shared.llm_interface import compile_contract
from shared.packet_contract import ContractError, normalize_contract, utc_timestamp
from shared.scapy_ast import parse_scapy_code
from shared.validator import validate

BASE_DIR = Path(__file__).resolve().parents[1]
CONFIG_PATH = BASE_DIR / "config.json"
LOG_PATH = BASE_DIR / "logs" / "events.json"

app = FastAPI(title="PACKETPI Sender")


class PacketRequest(BaseModel):
    receiver_ip: str
    payload: str
    contract: dict = Field(default_factory=dict)
    user_request: Optional[str] = None
    send_on_validation_fail: bool = False


class ContractCompileRequest(BaseModel):
    user_request: str
    payload: str = ""


def _load_config() -> dict:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text())
    return {"receiver_backend_port": 8001}


def _ensure_logs_path() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.write_text("[]")


def _append_log(entry: dict) -> None:
    _ensure_logs_path()
    logs = []
    try:
        logs = json.loads(LOG_PATH.read_text())
    except json.JSONDecodeError:
        logs = []

    logs.append(entry)
    LOG_PATH.write_text(json.dumps(logs, indent=2))


def _sync_contract(receiver_ip: str, receiver_port: int, contract: dict) -> None:
    receiver_contract_url = f"http://{receiver_ip}:{receiver_port}/set_contract"
    response = requests.post(
        receiver_contract_url,
        json={"contract": contract},
        timeout=10,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Receiver contract sync failed: {response.status_code}")


@app.get("/health")
async def health():
    return {"status": "ok", "component": "sender"}


@app.post("/compile_contract")
async def compile_contract_endpoint(request: ContractCompileRequest):
    try:
        contract = compile_contract(request.user_request, request.payload)
        parse_scapy_code(contract["scapy_code"], payload=request.payload, receiver_ip="127.0.0.1")
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"status": "FAIL", "errors": [str(exc)]})
    return {"contract": contract, "scapy_code": contract["scapy_code"]}


@app.post("/generate_and_send")
async def generate_and_send(request: PacketRequest):
    try:
        if not request.contract and request.user_request:
            request.contract = compile_contract(request.user_request, request.payload)
        elif request.contract:
            request.contract = normalize_contract(request.contract, request.payload, refresh_integrity=False)
        else:
            raise ContractError("A contract or user_request is required")
        parse_scapy_code(request.contract["scapy_code"], payload=request.payload, receiver_ip=request.receiver_ip)
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"status": "FAIL", "errors": [str(exc)]})

    try:
        packet = build_packet(request.contract, request.payload, request.receiver_ip)
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"status": "FAIL", "errors": [str(exc)]})

    validation = validate(packet, request.contract)

    log_entry = {
        "timestamp": utc_timestamp(),
        "direction": "sender",
        "contract_id": request.contract.get("contract_id"),
        "packet_summary": packet.summary(),
        "status": validation["status"],
        "errors": validation["errors"],
    }

    if validation["status"] == "FAIL":
        if not request.send_on_validation_fail:
            _append_log(log_entry)
            raise HTTPException(status_code=400, detail={"status": "FAIL", "errors": validation["errors"]})
        log_entry["message"] = "Packet sent despite sender validation failure"

    config = _load_config()
    receiver_port = config.get("receiver_backend_port", 8001)

    try:
        _sync_contract(request.receiver_ip, receiver_port, request.contract)
    except Exception as exc:
        log_entry["status"] = "FAIL"
        log_entry["errors"] = [f"Unable to sync contract to receiver: {exc}"]
        _append_log(log_entry)
        raise HTTPException(
            status_code=502,
            detail={"status": "FAIL", "errors": [f"Unable to sync contract to receiver: {exc}"]},
        )

    try:
        send(packet, verbose=False)
        log_entry["message"] = log_entry.get("message", "Packet sent")
        _append_log(log_entry)
        return {
            "status": validation["status"],
            "sent": True,
            "contract_id": request.contract.get("contract_id"),
            "packet_summary": packet.summary(),
            "message": log_entry["message"],
            "validation": validation,
            "contract": request.contract,
        }
    except Exception as exc:
        log_entry["status"] = "FAIL"
        log_entry["errors"] = [str(exc)]
        _append_log(log_entry)
        raise HTTPException(status_code=500, detail={"status": "FAIL", "errors": [str(exc)]})
