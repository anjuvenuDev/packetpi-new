# Installation

This guide assumes Linux. PACKETPI uses Scapy raw packet send/sniff operations, so the API backends should be run with root privileges or equivalent network capabilities.

For a click-by-click walkthrough, use [Easy Use Guide](EASY_USE.md).

## Operating System Requirement

For real packet transmission and sniffing, run the PACKETPI backends on Linux.

Recommended systems:

- Raspberry Pi OS
- Ubuntu
- Debian
- Arch Linux
- Fedora
- Linux VM with bridged networking

Not recommended for sender/receiver packet backends:

- Windows native
- macOS native
- WSL

The Streamlit websites can be viewed from any OS, but the sender and receiver API backends should run on Linux because they use Scapy `send()` and `sniff()` with raw sockets/capture interfaces.

For laptops, the easiest testing options are:

- Install/boot Linux directly
- Use a Linux live USB
- Use a Linux VM with a bridged network adapter

Avoid VM NAT networking for multi-device tests because the receiver needs to see packets addressed to its own network interface.

## Clone

```bash
git clone https://github.com/anjuvenuDev/packetpi-new.git
cd packetpi-new
```

## Install

```bash
bash scripts/setup.sh
```

The setup script creates `.venv`, installs `requirements.txt`, creates `logs/events.json`, and copies `config.example.json` to `config.json` if needed.

## Configure Receiver Interface

On the receiver device, edit `config.json`:

```json
{
  "interface": "lo",
  "port": 8080,
  "sender_backend_port": 8000,
  "receiver_backend_port": 8001,
  "auto_start_sniffer": true,
  "log_unbound_packets": false,
  "ignored_validation_ports": [8501, 8502]
}
```

Use:

- `lo` for single-machine local testing
- `eth0` for Ethernet on many Raspberry Pi/Linux systems
- `wlan0` for Wi-Fi on many Raspberry Pi/Linux systems
- `tailscale0` for Tailscale VPN testing
- `wg0` for WireGuard VPN testing

Check interfaces:

```bash
ip addr
```

## Why Scripts Use sudo with .venv Python

Do not run:

```bash
sudo python3 -m uvicorn ...
```

That uses root's system Python, which often cannot see packages installed in `.venv`.

Use the provided scripts instead:

```bash
scripts/run_receiver_api.sh
scripts/run_sender_api.sh
```

They run:

```bash
sudo .venv/bin/python -m uvicorn ...
```

That preserves the project dependencies while giving Scapy raw socket privileges.
