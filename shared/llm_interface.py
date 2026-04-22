from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

import requests

from shared.packet_contract import normalize_contract, sha256_hex


OPENAI_API_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_MODEL = "gpt-3.5-turbo"


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_text(text: str) -> str:
    return text.strip().lower()


def _infer_protocol(intent: str) -> str:
    text = _normalize_text(intent)
    if "icmp" in text:
        return "ICMP"
    if "udp" in text:
        return "UDP"
    if "tcp" in text:
        return "TCP"
    return "TCP"


def _infer_port(intent: str) -> Optional[int]:
    matches = re.findall(r"port\s*(?:is|=)?\s*(\d+)", intent, flags=re.IGNORECASE)
    if matches:
        return _safe_int(matches[-1], 8080)
    return None


def _infer_checksum_type(intent: str) -> str:
    text = _normalize_text(intent)
    if "crc32" in text or "crc-32" in text:
        return "crc32"
    if "sum16" in text or "16-bit sum" in text:
        return "sum16"
    if "sum8" in text or "8-bit sum" in text:
        return "sum8"
    if "ascii" in text and "sum" in text:
        return "ascii_sum"
    if "sha256" in text or "sha-256" in text:
        return "sha256"
    return "sha256"


def _infer_payload_length(intent: str) -> Optional[int]:
    matches = re.findall(r"length\s*(?:must be|=|is)?\s*(\d+)", intent, flags=re.IGNORECASE)
    if matches:
        return _safe_int(matches[-1], None)
    return None


def _infer_rules(intent: str, payload: str) -> list[str]:
    text = _normalize_text(intent)
    rules: list[str] = []

    if "uppercase" in text:
        rules.append("payload.isupper()")
        rules.append("payload.isalpha()")
    if "no digits" in text or "no numbers" in text or "numbers not allowed" in text or "digits not allowed" in text or "drop if payload contains numbers" in text:
        rules.append("not any(c.isdigit() for c in payload)")
    length_value = _infer_payload_length(intent)
    if length_value is not None:
        rules.append(f"len(payload) == {length_value}")
    return rules


def _infer_magic(intent: str) -> str:
    match = re.search(r"magic\s*(?:is|=|value)?\s*(?:0x)?([0-9a-fA-F]{2,16})", intent)
    if not match:
        return "cafe"
    value = match.group(1)
    if len(value) % 2:
        value = "0" + value
    return value.lower()


def _infer_version(intent: str) -> int:
    match = re.search(r"version\s*(?:is|=)?\s*(\d+)", intent, flags=re.IGNORECASE)
    if not match:
        return 1
    return max(0, min(255, _safe_int(match.group(1), 1)))


def _wants_custom_header(intent: str) -> bool:
    text = _normalize_text(intent)
    return "custom binary header" in text or "binary header" in text or "custom header" in text


def _wants_packet_checksum(intent: str) -> bool:
    text = _normalize_text(intent)
    return "checksum" in text or "crc" in text or "sum16" in text or "sum8" in text


def _infer_binary_features(intent: str) -> tuple[list[dict], Optional[dict]]:
    custom_header: list[dict] = []
    packet_checksum = None
    wants_header = _wants_custom_header(intent)
    wants_checksum = _wants_packet_checksum(intent)

    if wants_header or wants_checksum:
        magic = _infer_magic(intent)
        custom_header.extend(
            [
                {"name": "magic", "type": "bytes", "length": len(magic) // 2, "value": magic},
                {"name": "version", "type": "uint8", "value": _infer_version(intent)},
                {"name": "payload_len", "type": "uint16", "endian": "big", "source": "payload_length"},
            ]
        )

    if wants_checksum:
        method = _infer_checksum_type(intent)
        custom_header.append({"name": "checksum", "type": "uint32", "endian": "big", "source": "checksum"})
        packet_checksum = {
            "method": method,
            "field": "checksum",
            "scope": "header_without_checksum_plus_payload",
            "width": 32,
        }

    return custom_header, packet_checksum


def _compile_with_openai(user_request: str, payload: str) -> dict:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not configured")

    prompt = (
        "You are a PACKETPI packet contract compiler. "
        "Translate the user request into one valid JSON object only. "
        "Required keys: protocol, scapy_code, rules. "
        "protocol must be TCP, UDP, or ICMP. "
        "scapy_code must be one expression using only IP(dst=receiver_ip), TCP/UDP/ICMP fields, and Raw(load=payload). "
        "Use receiver_ip and payload as variables. Do not include imports, loops, functions, comments, or extra statements. "
        "rules must be a list of Python boolean expression strings using only payload, len, any, all, comparisons, "
        "boolean operators, and string methods such as isupper() or isdigit(). "
        "For custom binary headers, include custom_header as a list of fields. "
        "Allowed custom_header field types: bytes with hex value, uint8, uint16, uint32, uint64. "
        "Integer fields may have value or source equal to payload_length or checksum. "
        "For variable checksums, include packet_checksum with method crc32, sum8, sum16, sum32, ascii_sum, or sha256; "
        "field must name a custom_header integer field whose source is checksum. "
        "When the user asks for uppercase payload text, require uppercase alphabetic text, not strings with digits. "
        "Do not include contract_id or integrity; PACKETPI will bind those deterministically. "
        f"User request: {user_request}\n"
        f"Payload sample: {payload}\n"
    )

    response = requests.post(
        OPENAI_API_URL,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": OPENAI_MODEL,
            "messages": [
                {"role": "system", "content": "You are a packet contract generation engine."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.0,
        },
        timeout=20,
    )
    response.raise_for_status()
    payload_text = response.json()["choices"][0]["message"]["content"]
    try:
        return json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"OpenAI response could not be parsed as JSON: {exc}\n{payload_text}")


def _fallback_scapy_code(protocol: str, port: Optional[int]) -> str:
    if protocol == "ICMP":
        return "IP(dst=receiver_ip)/ICMP()/Raw(load=payload)"
    if protocol == "UDP":
        return f"IP(dst=receiver_ip)/UDP(dport={port or 8080})/Raw(load=payload)"
    return f"IP(dst=receiver_ip)/TCP(dport={port or 8080})/Raw(load=payload)"


def compile_contract(user_request: str, payload: str = "") -> dict:
    contract = None
    source = "fallback"
    if os.getenv("OPENAI_API_KEY"):
        try:
            contract = _compile_with_openai(user_request, payload)
            source = "openai"
        except Exception:
            contract = None

    if contract is None:
        protocol = _infer_protocol(user_request)
        port = _infer_port(user_request)
        rules = _infer_rules(user_request, payload)
        fields = {"dport": port or 8080} if protocol in {"TCP", "UDP"} else {}
        custom_header, packet_checksum = _infer_binary_features(user_request)

        contract = {
            "protocol": protocol,
            "fields": fields,
            "scapy_code": _fallback_scapy_code(protocol, port),
            "rules": rules,
            "custom_header": custom_header,
            "integrity": {
                "method": "sha256",
                "value": sha256_hex(payload),
            },
        }
        if packet_checksum is not None:
            contract["packet_checksum"] = packet_checksum

    contract = normalize_contract(contract, payload, refresh_integrity=True)
    contract.setdefault("metadata", {})
    contract["metadata"]["description"] = user_request
    contract["metadata"]["source"] = source
    return contract
