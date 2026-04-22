from __future__ import annotations

# contract_parser.py - Interprets contract JSON for validation

def get_protocol(contract: dict) -> str:
    return str(contract.get("protocol", "TCP")).upper()


def get_fields(contract: dict) -> dict:
    return contract.get("fields", {})


def get_rules(contract: dict) -> list:
    return contract.get("rules", [])


def get_custom_fields(contract: dict) -> list[dict]:
    return contract.get("custom_fields", [])
