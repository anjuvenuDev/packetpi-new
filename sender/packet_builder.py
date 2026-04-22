from __future__ import annotations

from shared.binary_payload import build_wire_payload
from shared.packet_contract import normalize_contract
from shared.scapy_ast import build_packet_from_scapy_code


def build_packet(contract: dict, payload: str, dst_ip: str):
    normalized = normalize_contract(contract, payload, refresh_integrity=False)
    wire_payload = build_wire_payload(payload, normalized)
    return build_packet_from_scapy_code(
        normalized["scapy_code"],
        payload=wire_payload,
        receiver_ip=dst_ip,
    )
