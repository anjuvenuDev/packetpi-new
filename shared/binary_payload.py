from __future__ import annotations

import hashlib
import re
import struct
import zlib
from typing import Any, Optional

from shared.packet_contract import BINDING_SEPARATOR, CID_PREFIX, ContractError, HASH_PREFIX, sha256_hex


UINT_TYPES = {
    "uint8": ("B", 1, 8),
    "uint16": ("H", 2, 16),
    "uint32": ("I", 4, 32),
    "uint64": ("Q", 8, 64),
}

CHECKSUM_METHODS = {"crc32", "sum8", "sum16", "sum32", "ascii_sum", "sha256"}
CHECKSUM_SCOPES = {
    "payload",
    "payload_binding",
    "header_without_checksum_plus_payload",
    "header_without_checksum_plus_binding",
}


def payload_to_bytes(payload: str) -> bytes:
    return payload.encode("utf-8")


def payload_from_bytes(payload: bytes) -> str:
    return payload.decode("utf-8", errors="strict")


def _uint_format(field_type: str, endian: str) -> str:
    if field_type not in UINT_TYPES:
        raise ContractError(f"Unsupported integer header field type: {field_type}")
    prefix = ">" if endian == "big" else "<"
    return prefix + UINT_TYPES[field_type][0]


def _uint_bounds(field_type: str) -> tuple[int, int]:
    bits = UINT_TYPES[field_type][2]
    return 0, (1 << bits) - 1


def normalize_custom_header(fields: list[Any]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw_field in enumerate(fields or []):
        if not isinstance(raw_field, dict):
            raise ContractError("custom_header entries must be objects")
        field = dict(raw_field)
        name = str(field.get("name") or "").strip()
        if not name or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
            raise ContractError(f"Invalid custom header field name at index {index}")
        if name in seen:
            raise ContractError(f"Duplicate custom header field name: {name}")
        seen.add(name)

        field_type = str(field.get("type") or "").lower()
        if field_type == "bytes":
            value = str(field.get("value") or "")
            encoding = str(field.get("encoding") or "hex").lower()
            if encoding != "hex":
                raise ContractError("Only hex encoding is supported for bytes header fields")
            try:
                raw = bytes.fromhex(value)
            except ValueError as exc:
                raise ContractError(f"Invalid hex value for header field {name}") from exc
            length = int(field.get("length") or len(raw))
            if length <= 0 or length > 256:
                raise ContractError(f"Invalid length for bytes header field {name}")
            if len(raw) != length:
                raise ContractError(f"Header field {name} length does not match hex value")
            normalized.append(
                {
                    "name": name,
                    "type": "bytes",
                    "encoding": "hex",
                    "length": length,
                    "value": raw.hex(),
                }
            )
            continue

        if field_type not in UINT_TYPES:
            raise ContractError(f"Unsupported custom header field type: {field_type}")
        endian = str(field.get("endian") or "big").lower()
        if endian not in {"big", "little"}:
            raise ContractError(f"Invalid endian value for header field {name}")

        source = field.get("source")
        normalized_field: dict[str, Any] = {"name": name, "type": field_type, "endian": endian}
        if source is not None:
            source = str(source)
            if source not in {"payload_length", "checksum"}:
                raise ContractError(f"Unsupported source for header field {name}: {source}")
            normalized_field["source"] = source
        else:
            value = int(field.get("value", 0))
            low, high = _uint_bounds(field_type)
            if value < low or value > high:
                raise ContractError(f"Value for header field {name} is outside {field_type} range")
            normalized_field["value"] = value
        normalized.append(normalized_field)
    return normalized


def normalize_packet_checksum(config: Any, custom_header: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not config:
        return None
    if not isinstance(config, dict):
        raise ContractError("packet_checksum must be an object")

    checksum = dict(config)
    method = str(checksum.get("method") or "crc32").lower()
    if method not in CHECKSUM_METHODS:
        raise ContractError(f"Unsupported packet checksum method: {method}")
    scope = str(checksum.get("scope") or "header_without_checksum_plus_payload").lower()
    if scope not in CHECKSUM_SCOPES:
        raise ContractError(f"Unsupported packet checksum scope: {scope}")
    field = str(checksum.get("field") or "checksum")
    matching_fields = [header_field for header_field in custom_header if header_field["name"] == field]
    if len(matching_fields) != 1:
        raise ContractError(f"packet_checksum field {field!r} must exist in custom_header")
    header_field = matching_fields[0]
    if header_field["type"] not in UINT_TYPES:
        raise ContractError("packet_checksum field must be an unsigned integer header field")
    if header_field.get("source") != "checksum":
        raise ContractError("packet_checksum field must declare source='checksum'")

    width = int(checksum.get("width") or UINT_TYPES[header_field["type"]][2])
    if width <= 0 or width > UINT_TYPES[header_field["type"]][2]:
        raise ContractError("packet_checksum width is invalid for its header field")

    return {
        "method": method,
        "scope": scope,
        "field": field,
        "width": width,
        "value": checksum.get("value"),
    }


def compute_packet_checksum(method: str, data: bytes, width: int) -> int | str:
    if method == "crc32":
        value = zlib.crc32(data) & 0xFFFFFFFF
    elif method in {"sum8", "sum16", "sum32", "ascii_sum"}:
        value = sum(data)
    elif method == "sha256":
        digest = hashlib.sha256(data).digest()
        byte_width = max(1, (width + 7) // 8)
        value = int.from_bytes(digest[:byte_width], "big")
    else:
        raise ContractError(f"Unsupported packet checksum method: {method}")

    mask = (1 << width) - 1
    return int(value) & mask


def _field_size(field: dict[str, Any]) -> int:
    if field["type"] == "bytes":
        return int(field["length"])
    return UINT_TYPES[field["type"]][1]


def custom_header_length(custom_header: list[dict[str, Any]]) -> int:
    return sum(_field_size(field) for field in custom_header)


def _pack_header(
    custom_header: list[dict[str, Any]],
    payload_bytes: bytes,
    checksum_value: int = 0,
) -> bytes:
    chunks: list[bytes] = []
    for field in custom_header:
        field_type = field["type"]
        if field_type == "bytes":
            chunks.append(bytes.fromhex(field["value"]))
            continue

        source = field.get("source")
        if source == "payload_length":
            value = len(payload_bytes)
        elif source == "checksum":
            value = checksum_value
        else:
            value = int(field.get("value", 0))
        chunks.append(struct.pack(_uint_format(field_type, field["endian"]), value))
    return b"".join(chunks)


def _checksum_scope_bytes(scope: str, header_without_checksum: bytes, payload_bytes: bytes, bound_body: bytes) -> bytes:
    if scope == "payload":
        return payload_bytes
    if scope == "payload_binding":
        return bound_body
    if scope == "header_without_checksum_plus_payload":
        return header_without_checksum + payload_bytes
    if scope == "header_without_checksum_plus_binding":
        return header_without_checksum + bound_body
    raise ContractError(f"Unsupported packet checksum scope: {scope}")


def build_wire_payload(payload: str, contract: dict[str, Any]) -> bytes:
    payload_bytes = payload_to_bytes(payload)
    reserved = [
        (BINDING_SEPARATOR + CID_PREFIX).encode("ascii"),
        (BINDING_SEPARATOR + HASH_PREFIX).encode("ascii"),
    ]
    if any(token in payload_bytes for token in reserved):
        raise ContractError("Payload contains reserved PACKETPI binding markers")
    contract_id = str(contract.get("contract_id") or "")
    integrity = contract.get("integrity") or {}
    digest = str(integrity.get("value") or "")
    if not contract_id:
        raise ContractError("Contract is missing contract_id")
    if not digest:
        raise ContractError("Contract is missing integrity.value")
    if digest != sha256_hex(payload):
        raise ContractError("Contract integrity does not match payload")

    bound_body = (
        payload_bytes
        + BINDING_SEPARATOR.encode("ascii")
        + CID_PREFIX.encode("ascii")
        + contract_id.encode("ascii")
        + BINDING_SEPARATOR.encode("ascii")
        + HASH_PREFIX.encode("ascii")
        + digest.encode("ascii")
    )

    custom_header = normalize_custom_header(contract.get("custom_header") or [])
    packet_checksum = normalize_packet_checksum(contract.get("packet_checksum"), custom_header)
    header_without_checksum = _pack_header(custom_header, payload_bytes, checksum_value=0)
    checksum_value = 0
    if packet_checksum is not None:
        checksum_data = _checksum_scope_bytes(
            packet_checksum["scope"],
            header_without_checksum,
            payload_bytes,
            bound_body,
        )
        checksum_value = int(
            compute_packet_checksum(packet_checksum["method"], checksum_data, int(packet_checksum["width"]))
        )
    return _pack_header(custom_header, payload_bytes, checksum_value=checksum_value) + bound_body


def extract_wire_binding(raw_payload: bytes) -> dict[str, Any]:
    cid_marker = (BINDING_SEPARATOR + CID_PREFIX).encode("ascii")
    hash_marker = (BINDING_SEPARATOR + HASH_PREFIX).encode("ascii")
    if cid_marker not in raw_payload or hash_marker not in raw_payload:
        raise ContractError("Contract binding markers are missing")

    payload_region, remainder = raw_payload.rsplit(cid_marker, 1)
    if hash_marker not in remainder:
        raise ContractError("Integrity marker is missing")

    contract_id_bytes, packet_hash_bytes = remainder.split(hash_marker, 1)
    try:
        contract_id = contract_id_bytes.decode("ascii").strip()
        packet_hash = packet_hash_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ContractError("Contract binding contains non-ASCII data") from exc

    if not re.fullmatch(r"[0-9a-fA-F-]{32,36}", contract_id):
        raise ContractError("Contract ID format is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", packet_hash):
        raise ContractError("SHA-256 hash format is invalid")
    return {"payload_region": payload_region, "contract_id": contract_id, "hash": packet_hash}


def parse_application_payload(
    payload_region: bytes,
    contract: dict[str, Any],
    contract_id: str,
    packet_hash: str,
) -> dict[str, Any]:
    custom_header = normalize_custom_header(contract.get("custom_header") or [])
    packet_checksum = normalize_packet_checksum(contract.get("packet_checksum"), custom_header)
    header_length = custom_header_length(custom_header)
    if len(payload_region) < header_length:
        raise ContractError("Raw payload is shorter than custom header")

    header_bytes = payload_region[:header_length]
    actual_payload_bytes = payload_region[header_length:]
    offset = 0
    header_values: dict[str, Any] = {}
    errors: list[str] = []

    for field in custom_header:
        size = _field_size(field)
        field_bytes = header_bytes[offset : offset + size]
        offset += size
        if field["type"] == "bytes":
            actual = field_bytes.hex()
            expected = field["value"]
            if actual != expected:
                errors.append(f"Custom header field {field['name']} mismatch: expected {expected}, got {actual}")
            header_values[field["name"]] = actual
            continue

        actual_int = struct.unpack(_uint_format(field["type"], field["endian"]), field_bytes)[0]
        header_values[field["name"]] = actual_int
        if field.get("source") == "payload_length":
            expected_int = len(actual_payload_bytes)
            if actual_int != expected_int:
                errors.append(
                    f"Custom header field {field['name']} payload length mismatch: expected {expected_int}, got {actual_int}"
                )
        elif field.get("source") == "checksum":
            continue
        elif actual_int != int(field.get("value", 0)):
            errors.append(
                f"Custom header field {field['name']} mismatch: expected {field.get('value', 0)}, got {actual_int}"
            )

    if packet_checksum is not None:
        checksum_field = packet_checksum["field"]
        header_without_checksum = _pack_header(custom_header, actual_payload_bytes, checksum_value=0)
        bound_body = (
            actual_payload_bytes
            + BINDING_SEPARATOR.encode("ascii")
            + CID_PREFIX.encode("ascii")
            + contract_id.encode("ascii")
            + BINDING_SEPARATOR.encode("ascii")
            + HASH_PREFIX.encode("ascii")
            + packet_hash.encode("ascii")
        )
        checksum_data = _checksum_scope_bytes(
            packet_checksum["scope"],
            header_without_checksum,
            actual_payload_bytes,
            bound_body,
        )
        expected_checksum = int(
            compute_packet_checksum(packet_checksum["method"], checksum_data, int(packet_checksum["width"]))
        )
        actual_checksum = int(header_values.get(checksum_field, -1))
        if actual_checksum != expected_checksum:
            errors.append(
                f"Packet checksum mismatch in field {checksum_field}: expected {expected_checksum}, got {actual_checksum}"
            )

    return {
        "payload_bytes": actual_payload_bytes,
        "payload": payload_from_bytes(actual_payload_bytes),
        "header_values": header_values,
        "header_errors": errors,
        "header_length": header_length,
    }
