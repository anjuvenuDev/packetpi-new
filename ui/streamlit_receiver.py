import json
import time

import requests
import streamlit as st


RECEIVER_API_BASE = "http://localhost:8001"


def api_get(base_url: str, path: str, timeout: int = 10):
    response = requests.get(f"{base_url}{path}", timeout=timeout)
    response.raise_for_status()
    return response


def api_post(base_url: str, path: str, timeout: int = 10):
    response = requests.post(f"{base_url}{path}", timeout=timeout)
    response.raise_for_status()
    return response


st.set_page_config(page_title="PACKETPI Receiver", layout="wide")
st.title("PACKETPI Receiver")

if "last_clear_status" not in st.session_state:
    st.session_state.last_clear_status = ""

st.sidebar.header("Receiver Backend")
receiver_base = st.sidebar.text_input("API URL", value=RECEIVER_API_BASE)
auto_refresh = st.sidebar.toggle("Auto refresh", value=False)
receiver_only = st.sidebar.toggle("Receiver logs only", value=True)
hide_failures = st.sidebar.toggle("Hide FAIL rows", value=False)
latest_limit = st.sidebar.slider("Rows", min_value=10, max_value=500, value=100, step=10)

col_a, col_b = st.sidebar.columns(2)
with col_a:
    if st.button("Refresh", use_container_width=True):
        st.rerun()
with col_b:
    if st.button("Start", use_container_width=True):
        try:
            st.sidebar.json(api_post(receiver_base, "/start_sniffer").json())
        except requests.exceptions.RequestException as exc:
            st.sidebar.error(str(exc))

if st.sidebar.button("Clear Logs", type="primary", use_container_width=True):
    try:
        api_post(receiver_base, "/clear_logs")
        st.session_state.last_clear_status = "Logs cleared"
        st.rerun()
    except requests.exceptions.RequestException as exc:
        st.sidebar.error(str(exc))

if st.sidebar.button("Clear Logs + PCAP", use_container_width=True):
    try:
        api_post(receiver_base, "/clear_all")
        st.session_state.last_clear_status = "Logs and PCAP cleared"
        st.rerun()
    except requests.exceptions.RequestException as exc:
        st.sidebar.error(str(exc))

if st.session_state.last_clear_status:
    st.sidebar.success(st.session_state.last_clear_status)

try:
    health = api_get(receiver_base, "/health", timeout=5).json()
except requests.exceptions.RequestException as exc:
    health = {}
    st.error(f"Receiver API is not reachable: {exc}")

try:
    logs = api_get(receiver_base, "/logs").json()
except requests.exceptions.RequestException:
    logs = []

filtered_logs = list(logs)
if receiver_only:
    filtered_logs = [entry for entry in filtered_logs if entry.get("direction") == "receiver"]
if hide_failures:
    filtered_logs = [entry for entry in filtered_logs if entry.get("status") != "FAIL"]
filtered_logs = filtered_logs[-latest_limit:][::-1]

pass_count = sum(1 for entry in filtered_logs if entry.get("status") == "PASS")
fail_count = sum(1 for entry in filtered_logs if entry.get("status") == "FAIL")
sniffer_status = health.get("sniffer") or {}
packet_stats = health.get("packet_stats") or {}

metric_cols = st.columns(5)
metric_cols[0].metric("PASS", pass_count)
metric_cols[1].metric("FAIL", fail_count)
metric_cols[2].metric("Captured", sniffer_status.get("captured", 0))
metric_cols[3].metric("Sniffer", "ON" if sniffer_status.get("running") else "OFF")
metric_cols[4].metric("Logged", packet_stats.get("logged", len(logs)))

if sniffer_status.get("last_error"):
    st.warning(sniffer_status["last_error"])

if packet_stats:
    debug_cols = st.columns(3)
    debug_cols[0].metric("Ignored Port", packet_stats.get("dropped_ignored_port", 0))
    debug_cols[1].metric("Missing Binding", packet_stats.get("dropped_unbound", 0))
    debug_cols[2].metric("Handled", packet_stats.get("handled", 0))
    if packet_stats.get("last_drop_reason"):
        st.caption(f"Last dropped: {packet_stats['last_drop_reason']} - {packet_stats.get('last_drop_summary', '')}")

if filtered_logs:
    rows = []
    for entry in filtered_logs:
        errors = entry.get("errors") or []
        rows.append(
            {
                "time": entry.get("timestamp"),
                "status": entry.get("status"),
                "contract": (entry.get("contract_id") or "")[:8],
                "summary": entry.get("packet_summary"),
                "errors": "; ".join(errors),
            }
        )

    st.subheader("Validation Logs")
    st.dataframe(rows, use_container_width=True, hide_index=True)

    latest = filtered_logs[0]
    st.subheader("Latest Event")
    status = latest.get("status", "UNKNOWN")
    if status == "PASS":
        st.success(latest.get("packet_summary", "PASS"))
    else:
        st.error(latest.get("packet_summary", "FAIL"))
        if latest.get("errors"):
            st.json(latest["errors"])
else:
    st.info("No validation logs match the current filters.")

download_cols = st.columns(2)
with download_cols[0]:
    st.download_button(
        label="Download Visible Logs",
        data=json.dumps(filtered_logs, indent=2),
        file_name="packetpi-visible-logs.json",
        mime="application/json",
        use_container_width=True,
    )
with download_cols[1]:
    if health:
        try:
            pcap_resp = api_get(receiver_base, "/download_pcap", timeout=15)
            st.download_button(
                label=f"Download PCAP ({len(pcap_resp.content) // 1024} KB)",
                data=pcap_resp.content,
                file_name="capture.pcap",
                mime="application/octet-stream",
                use_container_width=True,
            )
        except requests.exceptions.RequestException as exc:
            st.button("PCAP unavailable", disabled=True, use_container_width=True)
            st.caption(str(exc))
    else:
        st.button("PCAP unavailable", disabled=True, use_container_width=True)

if auto_refresh:
    time.sleep(2)
    st.rerun()
