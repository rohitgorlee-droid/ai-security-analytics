"""Streamlit dashboard. Run with: streamlit run app.py"""
import pandas as pd
import streamlit as st

from analytics import analyze, generate_sample_logs

st.set_page_config(page_title="AI Security Analytics", layout="wide")
st.title("AI Security Analytics")
st.write("Upload a log file to find suspicious activity, or explore the sample data.")

uploaded = st.sidebar.file_uploader("Log file (CSV)", type="csv")
sensitivity = st.sidebar.slider("Share of events the model treats as unusual",
                                0.01, 0.10, 0.02, 0.01)

try:
    logs = pd.read_csv(uploaded) if uploaded else generate_sample_logs()
    result = analyze(logs, sensitivity)
except Exception as e:
    st.error(f"Could not analyze the file. {e}")
    st.stop()

alerts = result[result["severity"] != "Normal"].sort_values(
    "risk_score", ascending=False)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Events", len(result))
c2.metric("Alerts", len(alerts))
c3.metric("High severity", int((result["severity"] == "High").sum()))
c4.metric("Failed actions", int(result["failed"].sum()))

left, right = st.columns(2)
left.subheader("Alerts by day")
left.bar_chart(alerts.groupby(alerts["timestamp"].dt.date).size())
right.subheader("Alerts by user")
right.bar_chart(alerts["user"].value_counts())

st.subheader("Alerts, highest risk first")
columns = ["timestamp", "user", "ip", "action", "status", "bytes_sent",
           "risk_score", "severity", "reasons"]
if alerts.empty:
    st.info("No suspicious events found.")
else:
    st.dataframe(alerts[columns], hide_index=True)
    st.download_button("Download alerts", alerts[columns].to_csv(index=False),
                       "alerts.csv", "text/csv")
