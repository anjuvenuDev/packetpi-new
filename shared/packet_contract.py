from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime
from typing import Any, Optional


BINDING_SEPARATOR = "||"
CID_PREFIX = "CID:"
HASH_PREFIX = "HASH:"
DEFAULT_SCAPY_CODE = 'IP(dst=receiver_ip)/TCP(dport=8080)/Raw(load=payload)'
SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP"}


class ContractError(ValueError):
    pass


def utc_timestamp() -> str:
    return datetime.utcnow().isoformat(timespec="milliseconds") + "Z"


def sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def ensure_payload_is_bindable(payload: str) -> None:
    reserved = (BINDING_SEPARATOR + CID_PREFIX, BINDING_SEPARATOR + HASH_PREFIX)
    if any(token in payload for token in reserved):
        raise ContractError("Payload contains reserved PACKETPI binding markers")


def build_bound_payload(payload: str, contract: dict[str, Any]) -> str:
    ensure_payload_is_bindable(payload)
    contract_id = str(contract.get("contract_id") or "")
    integrity = contract.get("integrity") or {}
    digest = str(integrity.get("value") or "")
    if not contract_id:
        raise ContractError("Contract is missing contract_id")
    if not digest:
        raise ContractError("Contract is missing integrity.value")
    return f"{payload}{BINDING_SEPARATOR}{CID_PREFIX}{contract_id}{BINDING_SEPARATOR}{HASH_PREFIX}{digest}"


def extract_binding(bound_payload: str) -> dict[str, str]:
    hash_marker = BINDING_SEPARATOR + HASH_PREFIX
    cid_marker = BINDING_SEPARATOR + CID_PREFIX
    if cid_marker not in bound_payload or hash_marker not in bound_payload:
        raise ContractError("Contract binding markers are missing")

    payload_part, remainder = bound_payload.rsplit(cid_marker, 1)
    if hash_marker not in remainder:
        raise ContractError("Integrity marker is missing")

    contract_id, hash_part = remainder.split(hash_marker, 1)
    contract_id = contract_id.strip()
    packet_hash = hash_part.strip()
    if not contract_id:
        raise ContractError("Contract ID is empty")
    if not re.fullmatch(r"[0-9a-fA-F-]{32,36}", contract_id):
        raise ContractError("Contract ID format is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", packet_hash):
        raise ContractError("SHA-256 hash format is invalid")
    return {
        "payload": payload_part,
        "contract_id": contract_id,
        "hash": packet_hash,
    }


def protocol_from_scapy_code(scapy_code: str) -> Optional[str]:
    for protocol in ("TCP", "UDP", "ICMP"):
        if f"{protocol}(" in scapy_code:
            return protocol
    return None


def dport_from_scapy_code(scapy_code: str) -> Optional[int]:
    match = re.search(r"(?:TCP|UDP)\([^)]*dport\s*=\s*(\d+)", scapy_code)
    if not match:
        return None
    return int(match.group(1))


def legacy_rules_to_expressions(rules: list[Any]) -> list[str]:
    expressions: list[str] = []
    for rule in rules:
        if isinstance(rule, str):
            expressions.append(rule)
            continue
        if not isinstance(rule, dict):
            raise ContractError(f"Unsupported rule format: {rule!r}")

        rule_type = str(rule.get("type") or "").lower()
        if rule_type == "uppercase":
            expressions.append("payload.isupper()")
        elif rule_type == "no_digits":
            expressions.append("not any(c.isdigit() for c in payload)")
        elif rule_type == "length":
            value = int(rule.get("value"))
            expressions.append(f"len(payload) == {value}")
        elif rule_type == "checksum":
            continue
        elif rule_type == "custom_header_length":
            continue
        else:
            raise ContractError(f"Unsupported legacy rule type: {rule_type}")
    return expressions


def default_scapy_code(protocol: str, dport: int) -> str:
    if protocol == "UDP":
        return f"IP(dst=receiver_ip)/UDP(dport={dport})/Raw(load=payload)"
    if protocol == "ICMP":
        return "IP(dst=receiver_ip)/ICMP()/Raw(load=payload)"
    return f"IP(dst=receiver_ip)/TCP(dport={dport})/Raw(load=payload)"


def normalize_contract(contract: dict[str, Any], payload: str, refresh_integrity: bool = False) -> dict[str, Any]:
    from shared.binary_payload import normalize_custom_header, normalize_packet_checksum

    normalized = dict(contract or {})

    protocol = str(normalized.get("protocol") or "").upper()
    scapy_code = str(normalized.get("scapy_code") or "").strip()
    inferred_protocol = protocol_from_scapy_code(scapy_code) if scapy_code else None
    protocol = inferred_protocol or protocol or "TCP"
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ContractError(f"Unsupported protocol: {protocol}")

    fields = dict(normalized.get("fields") or {})
    dport = int(
        fields.get("dport")
        or normalized.get("destination_port")
        or normalized.get("port")
        or dport_from_scapy_code(scapy_code)
        or 8080
    )
    if protocol in {"TCP", "UDP"}:
        fields.setdefault("dport", dport)
    normalized["fields"] = fields

    if not scapy_code:
        scapy_code = default_scapy_code(protocol, dport)

    custom_header = normalize_custom_header(normalized.get("custom_header") or [])
    packet_checksum = normalize_packet_checksum(normalized.get("packet_checksum"), custom_header)

    normalized["protocol"] = protocol
    normalized["scapy_code"] = scapy_code
    normalized["rules"] = legacy_rules_to_expressions(list(normalized.get("rules") or []))
    normalized["custom_header"] = custom_header
    if packet_checksum is not None:
        normalized["packet_checksum"] = packet_checksum
    else:
        normalized.pop("packet_checksum", None)
    normalized.setdefault("contract_id", str(uuid.uuid4()))

    integrity = dict(normalized.get("integrity") or {})
    method = str(integrity.get("method") or "sha256").lower()
    if method != "sha256":
        raise ContractError(f"Unsupported integrity method: {method}")
    if refresh_integrity or not integrity.get("value"):
        integrity["value"] = sha256_hex(payload)
    normalized["integrity"] = {"method": "sha256", "value": str(integrity["value"])}

    metadata = dict(normalized.get("metadata") or {})
    metadata.setdefault("updated_at", utc_timestamp())
    normalized["metadata"] = metadata
    return normalized
