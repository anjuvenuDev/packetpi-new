from __future__ import annotations

from typing import Any, Callable, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Raw

from shared.binary_payload import extract_wire_binding, parse_application_payload
from shared.packet_contract import ContractError, normalize_contract, sha256_hex
from shared.safe_eval import safe_eval


def _raw_payload(packet) -> bytes:
    if not packet.haslayer(Raw):
        raise ContractError("Raw payload layer is missing")
    return bytes(packet[Raw].load)


def _protocol_layer(protocol: str):
    return {"TCP": TCP, "UDP": UDP, "ICMP": ICMP}.get(protocol)


def _validate_protocol(packet, contract: dict[str, Any], errors: list[str]) -> None:
    if not packet.haslayer(IP):
        errors.append("IP layer is missing")
        return

    protocol = str(contract.get("protocol") or "").upper()
    layer = _protocol_layer(protocol)
    if layer is None:
        errors.append(f"Unsupported protocol: {protocol}")
        return
    if not packet.haslayer(layer):
        errors.append(f"{protocol} layer is missing")
        return

    fields = contract.get("fields") or {}
    comparable_fields = {
        "TCP": {"sport", "dport", "seq", "ack", "flags", "window"},
        "UDP": {"sport", "dport"},
        "ICMP": {"type", "code", "id", "seq"},
    }[protocol]
    for field, expected in fields.items():
        if field not in comparable_fields:
            continue
        actual = getattr(packet[layer], field, None)
        if field == "flags":
            actual_value = str(actual)
            expected_value = str(expected)
        else:
            actual_value = int(actual) if isinstance(expected, int) else str(actual)
            expected_value = expected if isinstance(expected, int) else str(expected)
        if actual_value != expected_value:
            errors.append(f"{protocol} field {field} mismatch: expected {expected}, got {actual}")


def validate(
    packet,
    contract: Optional[dict[str, Any]] = None,
    contract_lookup: Optional[Callable[[str], Optional[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    errors: list[str] = []
    actual_payload = ""
    contract_id = None
    packet_hash = None
    header_values: dict[str, Any] = {}
    raw_payload = b""
    payload_region = b""

    if packet is None:
        return {
            "status": "FAIL",
            "errors": ["Invalid packet structure"],
            "contract_id": None,
            "payload": "",
        }

    try:
        raw_payload = _raw_payload(packet)
        binding = extract_wire_binding(raw_payload)
        payload_region = binding["payload_region"]
        contract_id = binding["contract_id"]
        packet_hash = binding["hash"]
    except Exception as exc:
        errors.append(str(exc))

    selected_contract = contract
    if selected_contract is None and contract_id and contract_lookup is not None:
        selected_contract = contract_lookup(contract_id)
    if selected_contract is None:
        errors.append("Contract is not available")
    else:
        try:
            selected_contract = normalize_contract(selected_contract, actual_payload, refresh_integrity=False)
        except Exception as exc:
            errors.append(f"Contract is invalid: {exc}")
            selected_contract = None

    if selected_contract is not None:
        if contract_id and packet_hash:
            try:
                parsed_payload = parse_application_payload(
                    payload_region,
                    selected_contract,
                    contract_id=contract_id,
                    packet_hash=packet_hash,
                )
                actual_payload = parsed_payload["payload"]
                header_values = parsed_payload["header_values"]
                errors.extend(parsed_payload["header_errors"])
            except Exception as exc:
                errors.append(str(exc))

        _validate_protocol(packet, selected_contract, errors)

        expected_contract_id = str(selected_contract.get("contract_id") or "")
        if contract_id and expected_contract_id and contract_id != expected_contract_id:
            errors.append("Packet contract ID does not match selected contract")

        integrity = selected_contract.get("integrity") or {}
        expected_hash = str(integrity.get("value") or "")
        recomputed_hash = sha256_hex(actual_payload)
        if packet_hash and packet_hash != recomputed_hash:
            errors.append("Packet binding hash does not match payload")
        if expected_hash and expected_hash != recomputed_hash:
            errors.append("Contract integrity hash does not match payload")
        if packet_hash and expected_hash and packet_hash != expected_hash:
            errors.append("Packet binding hash does not match contract integrity")

        for rule in selected_contract.get("rules") or []:
            try:
                if not safe_eval(str(rule), {"payload": actual_payload}):
                    errors.append(f"Rule failed: {rule}")
            except Exception as exc:
                errors.append(f"Invalid rule {rule!r}: {exc}")

    return {
        "status": "PASS" if not errors else "FAIL",
        "errors": errors,
        "contract_id": contract_id,
        "packet_hash": packet_hash,
        "payload": actual_payload,
        "raw_payload_hex": raw_payload.hex(),
        "bound_payload": raw_payload.decode("utf-8", errors="replace"),
        "custom_header": header_values,
    }
