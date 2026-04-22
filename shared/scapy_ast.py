from __future__ import annotations

import ast
from typing import Any

ALLOWED_LAYERS = {"IP", "TCP", "UDP", "ICMP", "Raw"}

ALLOWED_FIELDS = {
    "IP": {"dst", "src", "ttl", "id", "tos", "flags", "proto"},
    "TCP": {"sport", "dport", "seq", "ack", "flags", "window"},
    "UDP": {"sport", "dport", "len", "chksum"},
    "ICMP": {"type", "code", "id", "seq"},
    "Raw": {"load"},
}

ALLOWED_NAMES = {"payload", "receiver_ip"}


class ScapyCodeError(ValueError):
    pass


def _literal(node: ast.AST, variables: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, bool, type(None))):
        return node.value
    if isinstance(node, ast.Name) and node.id in ALLOWED_NAMES:
        if node.id not in variables:
            raise ScapyCodeError(f"Variable {node.id!r} is not available")
        return variables[node.id]
    raise ScapyCodeError("Only constants and approved variables are allowed in packet fields")


def _parse_call(node: ast.AST, variables: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(node, ast.Call):
        raise ScapyCodeError("Packet expression must be a chain of layer calls")
    if not isinstance(node.func, ast.Name):
        raise ScapyCodeError("Only direct Scapy layer calls are allowed")

    layer_name = node.func.id
    if layer_name not in ALLOWED_LAYERS:
        raise ScapyCodeError(f"Layer {layer_name!r} is not allowed")
    if node.args:
        raise ScapyCodeError("Positional arguments are not allowed in Scapy layer calls")

    fields: dict[str, Any] = {}
    seen: set[str] = set()
    for keyword in node.keywords:
        if keyword.arg is None:
            raise ScapyCodeError("Expanded keyword arguments are not allowed")
        if keyword.arg not in ALLOWED_FIELDS[layer_name]:
            raise ScapyCodeError(f"Field {keyword.arg!r} is not allowed for {layer_name}")
        if keyword.arg in seen:
            raise ScapyCodeError(f"Duplicate field {keyword.arg!r} in {layer_name}")
        seen.add(keyword.arg)
        fields[keyword.arg] = _literal(keyword.value, variables)

    return {"layer": layer_name, "fields": fields}


def _flatten_layers(node: ast.AST, variables: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _flatten_layers(node.left, variables) + _flatten_layers(node.right, variables)
    return [_parse_call(node, variables)]


def parse_scapy_code(scapy_code: str, payload: str = "", receiver_ip: str = "") -> list[dict[str, Any]]:
    try:
        tree = ast.parse(scapy_code, mode="eval")
    except SyntaxError as exc:
        raise ScapyCodeError(f"Invalid Scapy expression: {exc}") from exc

    variables = {"payload": payload, "receiver_ip": receiver_ip}
    layers = _flatten_layers(tree.body, variables)
    names = [layer["layer"] for layer in layers]
    if not names or names[0] != "IP":
        raise ScapyCodeError("Packet must start with IP()")
    if "Raw" not in names:
        raise ScapyCodeError("Packet must include Raw(load=payload)")
    if sum(1 for name in names if name in {"TCP", "UDP", "ICMP"}) != 1:
        raise ScapyCodeError("Packet must include exactly one TCP, UDP, or ICMP layer")
    if names[-1] != "Raw":
        raise ScapyCodeError("Raw payload must be the final layer")
    return layers


def build_packet_from_scapy_code(scapy_code: str, payload: str, receiver_ip: str):
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.packet import Raw

    layer_classes = {
        "IP": IP,
        "TCP": TCP,
        "UDP": UDP,
        "ICMP": ICMP,
        "Raw": Raw,
    }
    packet = None
    for layer in parse_scapy_code(scapy_code, payload=payload, receiver_ip=receiver_ip):
        layer_class = layer_classes[layer["layer"]]
        built_layer = layer_class(**layer["fields"])
        packet = built_layer if packet is None else packet / built_layer
    return packet
