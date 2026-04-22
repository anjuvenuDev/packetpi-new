# PACKETPI

PACKETPI is a distributed programmable networking system for prompt-driven packet generation, real Scapy transmission, real Scapy sniffing, validation, JSON logs, PCAP capture, and Streamlit visualization.

The system is designed for two devices:

```text
Device A: Sender
Device B: Receiver
```

The sender compiles a natural language prompt into a safe packet contract, sends the contract to the receiver over HTTP, and transmits a real packet with Scapy `send()`. The receiver sniffs with Scapy `sniff()`, validates the packet against the contract, logs PASS/FAIL, and writes a Wireshark-compatible PCAP.

Repository:

```text
https://github.com/anjuvenuDev/packetpi-new
```

## Features

- Natural language prompt to packet contract
- LLM-generated Scapy expression, safely parsed with AST
- LLM-generated validation rules, safely interpreted with AST
- No raw `exec()` for generated packet code or validation rules
- Real Scapy `send()` packet transmission
- Real Scapy `sniff()` packet capture
- TCP, UDP, and ICMP support
- Contract binding inside packet payload
- SHA-256 integrity validation
- Optional custom binary headers
- Optional variable packet checksums: `crc32`, `sum8`, `sum16`, `sum32`, `ascii_sum`, truncated `sha256`
- Receiver-side PASS/FAIL logs
- Wireshark-compatible PCAP
- Sender and receiver Streamlit websites
- Raspberry Pi / ARM compatible Python stack

## Platform Requirements

For real PACKETPI packet tests, use Linux for the sender and receiver backends.

Recommended:

- Raspberry Pi OS
- Ubuntu, Debian, Arch, Fedora, or similar Linux
- Linux VM with bridged networking
- Linux over Tailscale or WireGuard for remote devices

Not recommended for the packet backends:

- Windows native
- macOS native
- WSL

The websites can be opened from any OS, but the actual Scapy `send()` and `sniff()` backends should run on Linux. Scapy raw sockets and packet capture behave differently on Windows/macOS, and WSL networking is virtualized enough that receiver sniffing is not reliable for this project.

For laptop testing, use one of these:

- One Linux laptop for local loopback demo with `interface: lo`
- Two Linux laptops on the same LAN
- Linux live USB on each laptop
- Linux VMs with bridged adapters, not NAT

## Quick Start: Clone and Install

For the shortest website-only walkthrough, read [Easy Use Guide](docs/EASY_USE.md).

```bash
git clone https://github.com/anjuvenuDev/packetpi-new.git
cd packetpi-new
bash scripts/setup.sh
```

This creates `.venv`, installs dependencies, creates `logs/events.json`, and creates `config.json` from `config.example.json` if needed.

## Local Demo on One Machine

Use this first to confirm the system works.

Terminal 1:

```bash
scripts/run_receiver_api.sh
```

Terminal 2:

```bash
scripts/run_sender_api.sh
```

Terminal 3:

```bash
scripts/run_receiver_ui.sh
```

Open:

```text
http://127.0.0.1:8501
```

Terminal 4:

```bash
scripts/run_sender_ui.sh
```

Open:

```text
http://127.0.0.1:8502
```

In the receiver website, click `Clear Logs`.

In the sender website:

- Click `PASS: HELLO`
- Click `Receiver FAIL: HEL12`
- Click `PASS: Binary Header + CRC32`

Watch the receiver website show PASS/FAIL rows. Download PCAP from the receiver website and open it in Wireshark.

## Multi-Device Setup

Clone and install on both devices:

```bash
git clone https://github.com/anjuvenuDev/packetpi-new.git
cd packetpi-new
bash scripts/setup.sh
```

On the receiver, edit `config.json` and set the sniffing interface:

```json
"interface": "eth0"
```

or:

```json
"interface": "wlan0"
```

For VPN testing:

```json
"interface": "tailscale0"
```

or:

```json
"interface": "wg0"
```

Start receiver:

```bash
scripts/run_receiver_api.sh
scripts/run_receiver_ui.sh
```

Start sender:

```bash
scripts/run_sender_api.sh
scripts/run_sender_ui.sh
```

In the sender website, set:

```text
Receiver IP = <receiver-ip>
```

Then click a quick test.

For devices far apart, use Tailscale or WireGuard. Public internet paths with NAT/firewalls usually do not preserve raw Scapy-crafted packets reliably.

## Why the API Scripts Use sudo

Scapy raw packet send/sniff typically needs elevated privileges. The scripts deliberately use the project virtualenv Python with sudo:

```bash
sudo .venv/bin/python -m uvicorn ...
```

This avoids the common error:

```text
ModuleNotFoundError: No module named fastapi
```

which happens when `sudo python3` uses root's system Python instead of the repo `.venv`.

## Contract Shape

Example compiled contract:

```json
{
  "contract_id": "uuid",
  "protocol": "UDP",
  "fields": {
    "dport": 8080
  },
  "scapy_code": "IP(dst=receiver_ip)/UDP(dport=8080)/Raw(load=payload)",
  "rules": [
    "payload.isupper()",
    "payload.isalpha()",
    "len(payload) == 5"
  ],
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
  },
  "integrity": {
    "method": "sha256",
    "value": "sha256-of-payload"
  }
}
```

On the wire:

```text
[custom binary header bytes]<payload>||CID:<contract_id>||HASH:<sha256>
```

## Documentation

- [Easy Use Guide](docs/EASY_USE.md)
- [Installation](docs/INSTALL.md)
- [Local Demo](docs/LOCAL_DEMO.md)
- [Multi-Device Setup](docs/MULTI_DEVICE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

## Project Layout

```text
sender/      FastAPI sender backend and Scapy packet builder
receiver/    FastAPI receiver backend and Scapy sniffer
shared/      contract compiler, safe AST parsers, payload/validation logic
ui/          Streamlit sender and receiver websites
scripts/     setup and run scripts
docs/        installation, demo, multi-device, architecture, troubleshooting
logs/        runtime JSON logs and PCAP output
```

## Notes

- Run receiver API before sender tests.
- Receiver API default port: `8001`
- Sender API default port: `8000`
- Receiver website default port: `8501`
- Sender website default port: `8502`
- PCAP output: `logs/capture.pcap`
- JSON logs: `logs/events.json`
