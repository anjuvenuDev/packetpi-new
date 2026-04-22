# Easy Use Guide

This is the shortest path for a new user.

## What You Need

- Linux machine for real packet tests
- Python 3.9+
- Wireshark if you want to inspect PCAP files
- Two terminals for backend APIs
- Two terminals for websites

For two laptops, use Linux on both laptops. For devices far apart, use Tailscale or WireGuard.

## First-Time Setup

```bash
git clone https://github.com/anjuvenuDev/packetpi-new.git
cd packetpi-new
bash scripts/setup.sh
```

## Start Everything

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

Terminal 4:

```bash
scripts/run_sender_ui.sh
```

Open:

```text
Receiver website: http://127.0.0.1:8501
Sender website:   http://127.0.0.1:8502
```

## What To Click

In the receiver website:

1. Click `Clear Logs`.
2. Check that `Sniffer` says `ON`.

In the sender website:

1. Keep `Receiver IP` as `127.0.0.1` for local testing.
2. Click `PASS: HELLO`.
3. Go to receiver website and confirm `PASS`.
4. Click `Receiver FAIL: HEL12`.
5. Go to receiver website and confirm `FAIL`.
6. Click `PASS: Binary Header + CRC32`.
7. Go to receiver website and confirm `PASS`.

## Multi-Device Website Use

On the receiver device:

```bash
scripts/run_receiver_api.sh
scripts/run_receiver_ui.sh
```

On the sender device:

```bash
scripts/run_sender_api.sh
scripts/run_sender_ui.sh
```

In the sender website, set:

```text
Receiver IP = receiver device IP
```

Examples:

```text
192.168.1.50
100.x.y.z for Tailscale
10.8.0.2 for WireGuard
```

Then click the same quick test buttons.

## Download PCAP

In the receiver website, click:

```text
Download PCAP
```

Open it in Wireshark.

## If Something Fails

Check that both APIs are running:

```bash
scripts/check_services.sh
```

If a port is already in use:

```bash
sudo fuser -k 8000/tcp
sudo fuser -k 8001/tcp
```

Then restart the APIs.

If Scapy permission errors appear, use the provided API scripts. They already run the project virtualenv with `sudo`.

If the receiver shows no packets, check `config.json` on the receiver:

```json
"interface": "lo"
```

Use `lo` for local testing. Use `eth0`, `wlan0`, `tailscale0`, or `wg0` for real network testing.
