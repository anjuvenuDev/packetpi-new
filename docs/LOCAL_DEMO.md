# Local Demo

Use this when running everything on one machine.

For a shorter version, use [Easy Use Guide](EASY_USE.md).

## Terminal 1: Receiver API

```bash
cd packetpi-new
scripts/run_receiver_api.sh
```

## Terminal 2: Sender API

```bash
cd packetpi-new
scripts/run_sender_api.sh
```

## Terminal 3: Receiver Website

```bash
cd packetpi-new
scripts/run_receiver_ui.sh
```

Open:

```text
http://127.0.0.1:8501
```

## Terminal 4: Sender Website

```bash
cd packetpi-new
scripts/run_sender_ui.sh
```

Open:

```text
http://127.0.0.1:8502
```

## Test from Website

In the receiver website:

1. Click `Clear Logs`.
2. Confirm sniffer is `ON`.

In the sender website:

1. Keep `Receiver IP` as `127.0.0.1`.
2. Click `PASS: HELLO`.
3. Check receiver website for `PASS`.
4. Click `Receiver FAIL: HEL12`.
5. Check receiver website for `FAIL`.
6. Click `PASS: Binary Header + CRC32`.
7. Check receiver website for `PASS`.

## PCAP

Download PCAP from the receiver website. The file is also written to:

```text
logs/capture.pcap
```

Open it with Wireshark.

On loopback, the receiver may see duplicate PASS rows for one packet. That is normal because Linux loopback can expose both transmit and receive directions.
