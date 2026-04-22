import requests
import streamlit as st


SENDER_API_BASE = "http://localhost:8000"
DEFAULT_RECEIVER_IP = "127.0.0.1"


def api_get(base_url: str, path: str, timeout: int = 5):
    response = requests.get(f"{base_url}{path}", timeout=timeout)
    response.raise_for_status()
    return response


def api_post(base_url: str, path: str, payload: dict, timeout: int = 20):
    response = requests.post(f"{base_url}{path}", json=payload, timeout=timeout)
    try:
        data = response.json()
    except ValueError:
        data = {"raw": response.text}
    return response.status_code, data


st.set_page_config(page_title="PACKETPI Sender", layout="wide")
st.title("PACKETPI Sender")

if "last_response" not in st.session_state:
    st.session_state.last_response = None

with st.sidebar:
    st.header("Backend")
    sender_base = st.text_input("Sender API", value=SENDER_API_BASE)
    receiver_ip = st.text_input("Receiver IP", value=DEFAULT_RECEIVER_IP)
    try:
        health = api_get(sender_base, "/health").json()
        st.success(f"Sender API: {health.get('status', 'ok')}")
    except requests.exceptions.RequestException as exc:
        st.error(f"Sender API unavailable: {exc}")

left, right = st.columns([0.9, 1.1])

with left:
    st.subheader("Packet")
    prompt = st.text_area("Prompt", value="TCP packet where payload is uppercase and length 5", height=120)
    payload = st.text_input("Payload", value="HELLO")
    force_send = st.checkbox("Send even if sender validation fails", value=False)

    send_clicked = st.button("Generate & Send", type="primary", use_container_width=True)

    st.subheader("Quick Tests")
    pass_clicked = st.button("PASS: HELLO", use_container_width=True)
    fail_clicked = st.button("Receiver FAIL: HEL12", use_container_width=True)
    binary_clicked = st.button("PASS: Binary Header + CRC32", use_container_width=True)

request_body = None
if send_clicked:
    request_body = {
        "receiver_ip": receiver_ip,
        "payload": payload,
        "user_request": prompt,
        "send_on_validation_fail": force_send,
    }
elif pass_clicked:
    request_body = {
        "receiver_ip": receiver_ip,
        "payload": "HELLO",
        "user_request": "TCP packet where payload is uppercase and length 5",
    }
elif fail_clicked:
    request_body = {
        "receiver_ip": receiver_ip,
        "payload": "HEL12",
        "user_request": "TCP packet where payload is uppercase and length 5",
        "send_on_validation_fail": True,
    }
elif binary_clicked:
    request_body = {
        "receiver_ip": receiver_ip,
        "payload": "HELLO",
        "user_request": "UDP packet with custom binary header magic 0xBEEF version 2 and crc32 checksum where payload is uppercase and length 5",
    }

if request_body is not None:
    status_code, data = api_post(sender_base, "/generate_and_send", request_body)
    st.session_state.last_response = {"status_code": status_code, "data": data}

with right:
    st.subheader("Result")
    response = st.session_state.last_response
    if response is None:
        st.info("Send a packet or choose a quick test.")
    else:
        data = response["data"]
        validation = data.get("validation") or data.get("detail", {})
        status = data.get("status") or validation.get("status") or "UNKNOWN"
        if response["status_code"] == 200 and status == "PASS":
            st.success("Packet sent and validation passed")
        elif response["status_code"] == 200:
            st.warning("Packet sent with validation failure")
        else:
            st.error("Packet was not sent")

        metrics = st.columns(3)
        metrics[0].metric("HTTP", response["status_code"])
        metrics[1].metric("Status", status)
        metrics[2].metric("Sent", str(data.get("sent", False)))

        if data.get("packet_summary"):
            st.write(data["packet_summary"])
        if data.get("contract"):
            st.subheader("Generated Scapy")
            st.code(data["contract"].get("scapy_code", ""), language="python")
            st.subheader("Contract")
            st.json(data["contract"])
        st.subheader("Raw Response")
        st.json(data)
