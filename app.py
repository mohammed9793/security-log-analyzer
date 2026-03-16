import streamlit as st
import pandas as pd

st.title("Security Log Analyzer")

uploaded = st.file_uploader("Upload log file", type="csv")

if uploaded is not None:

    try:
        df = pd.read_csv(uploaded, encoding="latin1")
    except:
        df = pd.read_csv(uploaded)

    st.subheader("Raw Logs")
    st.dataframe(df)

    if "ip" in df.columns and "status" in df.columns:

        failed = df[df["status"] == "failed"]

        st.subheader("Failed Login Attempts")
        st.dataframe(failed)

        # عدد المحاولات لكل IP
        ip_counts = failed["ip"].value_counts()

        st.subheader("Failed Attempts per IP")
        st.bar_chart(ip_counts)

        # كشف brute force
        brute_force_threshold = 5
        brute_force_ips = ip_counts[ip_counts >= brute_force_threshold]

        st.subheader("Detected Brute Force Attacks")

        if len(brute_force_ips) > 0:
            st.error("⚠️ Possible Brute Force Detected")
            st.write(brute_force_ips)
        else:
            st.success("No brute force detected")

        # أخطر IP
        if len(ip_counts) > 0:
            most_dangerous_ip = ip_counts.idxmax()
            most_attempts = ip_counts.max()

            st.subheader("Most Dangerous IP")
            st.write(f"IP: {most_dangerous_ip}")
            st.write(f"Failed attempts: {most_attempts}")

        # Attack Score
        st.subheader("Attack Score")

        total_failed = len(failed)

        if total_failed < 5:
            score = "Low"
        elif total_failed < 20:
            score = "Medium"
        else:
            score = "High"

        st.write(f"Attack Score: **{score}**")

        # Security Report
        st.subheader("Security Report")

        report = f"""
Total Logs: {len(df)}

Failed Attempts: {total_failed}

Most Dangerous IP: {most_dangerous_ip}

Attack Score: {score}
"""

        st.code(report)