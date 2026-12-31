
"""LogSentry Week 4 - Streamlit security dashboard."""

from io import StringIO

import pandas as pd
import streamlit as st

from logsentry import (
    THRESHOLD,
    WINDOW_SECONDS,
    parse_logs,
    parse_linux_logs,
    detect,
    alert_rows,
)

st.set_page_config(
    page_title="LogSentry Dashboard",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ LogSentry Security Dashboard")
st.caption("Authentication Log Analysis | Week 4")

st.markdown(
    "Upload a custom authentication log or Linux SSH auth.log "
    "to analyse login activity and suspicious behaviour."
)

# Sidebar settings
st.sidebar.header("Log Settings")

log_format = st.sidebar.selectbox(
    "Select log format",
    ["custom", "linux"],
)

uploaded_file = st.file_uploader(
    "Upload your authentication log",
    type=["log", "txt"],
)

if uploaded_file is None:
    st.info("Upload a .log or .txt file to start the analysis.")

    st.markdown("### Try the included sample logs")
    st.caption(
        "You can upload sample_auth.log or sample_linux_auth.log "
        "from the LogSentry project folder."
    )
    st.stop()

# Read uploaded file
try:
    log_text = uploaded_file.getvalue().decode("utf-8-sig")
except UnicodeDecodeError:
    st.error("The uploaded file is not valid UTF-8 text.")
    st.stop()

if not log_text.strip():
    st.warning("The uploaded log file is empty.")
    st.stop()

lines = log_text.splitlines()

# Parse using the existing Week 3 parsers
parser = parse_linux_logs if log_format == "linux" else parse_logs

try:
    records, skipped = parser(lines)
    totals, alerts = detect(records)
except (ValueError, KeyError, TypeError) as error:
    st.error(f"Could not analyse this log file: {error}")
    st.stop()

failed_count = sum(totals["IP"].values())
success_count = sum(
    1 for record in records if record["status"] == "SUCCESS"
)
alert_count = len(alerts)

st.divider()
st.subheader("Login Activity Summary")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Logins", len(records))
col2.metric("Failed Logins", failed_count)
col3.metric("Successful Logins", success_count)
col4.metric("Security Alerts", alert_count)

st.caption(
    f"File: {uploaded_file.name} | "
    f"Total lines: {len(lines)} | "
    f"Skipped lines: {skipped}"
)

st.divider()

# Failed logins over time
st.subheader("📈 Failed Logins Over Time")

failed_records = [
    record for record in records
    if record["status"] == "FAILED"
]

if failed_records:
    failed_df = pd.DataFrame(failed_records)
    failed_df["timestamp"] = pd.to_datetime(failed_df["timestamp"])

    chart_data = (
        failed_df.set_index("timestamp")
        .resample("1min")
        .size()
        .rename("Failed Logins")
    )

    st.line_chart(chart_data)
else:
    st.info("No failed login activity found in this file.")

st.divider()

# Flagged IP addresses
st.subheader("🚨 Flagged IP Addresses")

ip_counts = totals["IP"].most_common()

if ip_counts:
    ip_df = pd.DataFrame(
        ip_counts,
        columns=["IP Address", "Failed Login Count"],
    )

    flagged_ips = {
        value
        for (kind, value) in alerts
        if kind in ("IP", "Possible spray")
    }

    ip_df["Status"] = ip_df["IP Address"].apply(
        lambda ip: "Flagged" if ip in flagged_ips else "Observed"
    )

    st.dataframe(
        ip_df,
        use_container_width=True,
        hide_index=True,
    )
else:
    st.info("No failed login IP addresses found.")

st.divider()

# Security alerts
st.subheader("🔍 Security Alerts")

rows = alert_rows(alerts)

if rows:
    alerts_df = pd.DataFrame(rows)
    st.dataframe(
        alerts_df,
        use_container_width=True,
        hide_index=True,
    )

    csv_data = alerts_df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Alerts CSV",
        data=csv_data,
        file_name="dashboard_alerts.csv",
        mime="text/csv",
    )
else:
    st.success("No security alerts detected.")

st.divider()

st.subheader("Analysis Notes")
st.write(f"- Detection threshold: {THRESHOLD} failures")
st.write(f"- Detection time window: {WINDOW_SECONDS} seconds")
st.write(f"- Malformed or unsupported lines: {skipped}")
st.caption(
    "Alerts indicate suspicious patterns for investigation. "
    "They do not prove malicious intent. Analyse only logs "
    "from systems you own or are authorised to monitor."
)
