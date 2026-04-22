# Troubleshooting

## ModuleNotFoundError: No module named fastapi

Cause: running system Python with `sudo` instead of the project virtualenv.

Use:

```bash
scripts/run_receiver_api.sh
scripts/run_sender_api.sh
```

or manually:

```bash
sudo .venv/bin/python -m uvicorn receiver.receiver_api:app --host 0.0.0.0 --port 8001
sudo .venv/bin/python -m uvicorn sender.sender_api:app --host 0.0.0.0 --port 8000
```

## Address already in use

Find what is using the port:

```bash
sudo ss -ltnp 'sport = :8001'
sudo ss -ltnp 'sport = :8000'
```

Stop the old process:

```bash
sudo fuser -k 8001/tcp
sudo fuser -k 8000/tcp
```

## PermissionError: Operation not permitted

Scapy needs raw socket privileges for `send()` and `sniff()`.

Run API backends with:

```bash
scripts/run_receiver_api.sh
scripts/run_sender_api.sh
```

## Receiver Website Shows No Logs

Check receiver API:

```bash
curl http://127.0.0.1:8001/health
```

Check sender can reach receiver:

```bash
curl http://<receiver-ip>:8001/health
```

Check `config.json` interface on receiver. For local testing use:

```json
"interface": "lo"
```

For VPN testing use:

```json
"interface": "tailscale0"
```

or:

```json
"interface": "wg0"
```

## PCAP Unavailable

First check receiver API:

```bash
curl http://127.0.0.1:8001/health
```

Then check the file:

```bash
ls -lh logs/capture.pcap
```

Download directly:

```bash
curl -o capture.pcap http://127.0.0.1:8001/download_pcap
```

If the health endpoint fails, restart receiver API.

## Extra FAIL Rows on Loopback

Loopback captures local API/UI traffic too. PACKETPI ignores known backend/UI ports from `config.json`:

```json
"ignored_validation_ports": [8501, 8502]
```

The sender and receiver API ports are ignored automatically.

## Duplicate PASS Rows

On Linux loopback, the sniffer can see both transmit and receive directions. Duplicate PASS rows for one packet are normal during local testing.
