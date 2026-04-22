# Multi-Device Setup

PACKETPI is designed for:

```text
Device A: Sender
Device B: Receiver
```

Each device should clone the same repo and run the setup script.

## Clone on Both Devices

```bash
git clone https://github.com/anjuvenuDev/packetpi.git
cd packetpi
bash scripts/setup.sh
```

## Same LAN

On receiver:

1. Set `config.json` interface to the network interface receiving packets:

```json
"interface": "eth0"
```

or:

```json
"interface": "wlan0"
```

2. Start receiver API and website:

```bash
scripts/run_receiver_api.sh
scripts/run_receiver_ui.sh
```

On sender:

1. Start sender API and website:

```bash
scripts/run_sender_api.sh
scripts/run_sender_ui.sh
```

2. In the sender website, set:

```text
Receiver IP = <receiver LAN IP>
```

Example:

```text
Receiver IP = 192.168.1.50
```

3. Click `PASS: HELLO`.

The receiver website should show `PASS`.

## Devices Far Apart

For devices in different networks or kilometers apart, use a VPN. Raw Scapy packets generally do not survive normal public internet NAT/firewall paths reliably.

Recommended options:

- Tailscale for easy setup
- WireGuard for more transparent raw IP testing

### Tailscale

Install Tailscale on both devices and bring them into the same tailnet.

On receiver:

```bash
tailscale ip -4
ip link show tailscale0
```

Set receiver `config.json`:

```json
"interface": "tailscale0"
```

Start receiver:

```bash
scripts/run_receiver_api.sh
scripts/run_receiver_ui.sh
```

On sender, use the receiver Tailscale IP in the sender website:

```text
Receiver IP = 100.x.y.z
```

### WireGuard

If using WireGuard, set receiver `config.json`:

```json
"interface": "wg0"
```

Use the receiver WireGuard IP in the sender website:

```text
Receiver IP = 10.8.0.2
```

## Connectivity Checks

From sender:

```bash
ping <receiver-ip>
curl http://<receiver-ip>:8001/health
```

If `curl /health` fails, the sender cannot sync contracts to the receiver yet.

## Firewall

Open the receiver API and UI ports if needed:

```bash
sudo ufw allow 8001/tcp
sudo ufw allow 8501/tcp
```

On firewalld:

```bash
sudo firewall-cmd --add-port=8001/tcp --permanent
sudo firewall-cmd --add-port=8501/tcp --permanent
sudo firewall-cmd --reload
```
