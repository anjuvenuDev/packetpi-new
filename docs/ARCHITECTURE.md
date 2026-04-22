# Architecture

PACKETPI has three layers:

1. Sender API and website
2. Receiver API, sniffer, logs, and PCAP
3. Shared contract, packet, and validation library

## Flow

```text
User prompt + payload
        |
        v
Sender compiles contract
        |
        v
Safe Scapy AST parser validates generated Scapy expression
        |
        v
Sender builds packet with contract binding
        |
        v
Sender syncs contract to receiver over HTTP
        |
        v
Sender transmits packet with Scapy send()
        |
        v
Receiver sniffs packet with Scapy sniff()
        |
        v
Receiver extracts CID/HASH binding
        |
        v
Receiver validates structure, protocol, custom header, checksum, SHA-256, and rules
        |
        v
Receiver logs PASS or FAIL and appends PCAP
```

## Safe Scapy Generation

LLM-generated Scapy code is not executed with `exec`.

Allowed packet expression form:

```python
IP(dst=receiver_ip)/TCP(dport=8080)/Raw(load=payload)
```

Allowed layers:

- `IP`
- `TCP`
- `UDP`
- `ICMP`
- `Raw`

The AST parser converts the expression into layer specs, then PACKETPI builds Scapy layers programmatically.

## Safe Validation Rules

Rules are parsed with AST and interpreted by `shared/safe_eval.py`.

Allowed examples:

```python
len(payload) == 5
payload.isupper()
payload.isalpha()
not any(c.isdigit() for c in payload)
```

Disallowed examples:

```python
__import__("os").system("id")
open("/etc/passwd").read()
```

## Contract Binding

PACKETPI sends:

```text
[custom binary header]<payload>||CID:<contract_id>||HASH:<sha256>
```

The receiver extracts the contract ID, looks up the contract received over HTTP, recomputes hashes/checksums, runs rules, and logs the decision.

## Custom Binary Headers and Checksums

Contracts may include:

```json
{
  "custom_header": [
    {"name": "magic", "type": "bytes", "length": 2, "value": "beef"},
    {"name": "version", "type": "uint8", "value": 2},
    {"name": "payload_len", "type": "uint16", "endian": "big", "source": "payload_length"},
    {"name": "checksum", "type": "uint32", "endian": "big", "source": "checksum"}
  ],
  "packet_checksum": {
    "method": "crc32",
    "field": "checksum",
    "scope": "header_without_checksum_plus_payload",
    "width": 32
  }
}
```

PACKETPI computes and validates those bytes itself. The LLM only describes the structure.
