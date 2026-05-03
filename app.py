import streamlit as st
import json
from groq import Groq

st.set_page_config(page_title="Network Threat Hunter", page_icon="🔍", layout="wide")

st.markdown("""
<style>
    .score-box { padding:1rem 1.5rem; border-radius:12px; margin-bottom:1rem; font-size:1.1rem; font-weight:600; }
    .score-critical { background:#FCEBEB; color:#A32D2D; border:1px solid #F09595; }
    .score-high     { background:#FCEBEB; color:#A32D2D; border:1px solid #F09595; }
    .score-medium   { background:#FAEEDA; color:#854F0B; border:1px solid #FAC775; }
    .score-low      { background:#EAF3DE; color:#3B6D11; border:1px solid #C0DD97; }
    .alert-box { background:#FCEBEB; border-left:4px solid #A32D2D; padding:0.5rem 1rem; margin:0.3rem 0; border-radius:4px; font-size:0.9rem; }
    .info-box  { background:#E8F4F4; border-left:4px solid #1A7A7A; padding:0.5rem 1rem; margin:0.3rem 0; border-radius:4px; font-size:0.9rem; }
</style>
""", unsafe_allow_html=True)

st.title("🔍 Network Threat Hunter")
st.markdown("Upload your capture results from Kali Linux for AI-powered threat analysis.")
st.divider()

# API Key
with st.expander("⚙️ API Key Settings"):
    api_key = st.secrets.get("GROQ_API_KEY", "") if hasattr(st, "secrets") else ""
if not api_key:
    with st.expander("⚙️ API Key Settings"):
        api_key = st.text_input("Groq API Key", type="password", placeholder="gsk_...")
else:
    st.success("🔑 API key loaded automatically.", icon="✅")
    st.caption("Get your free key at console.groq.com")

st.divider()

tab1, tab2 = st.tabs(["📁 PCAP / Network Analysis", "🔍 Nmap Port Scan Analysis"])

# ── TAB 1: NETWORK ANALYSIS ──────────────────────────────────────────────────
with tab1:
    st.subheader("Network Traffic Analysis")
    uploaded = st.file_uploader("Upload network_results.json from Kali", type="json", key="net")

    if uploaded and api_key:
        data = json.load(uploaded)

        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("🚨 Alerts", len(data.get("alerts", [])))
        with col2:
            st.metric("🌐 Top Talkers", len(data.get("top_talkers", [])))
        with col3:
            st.metric("📡 Port Scans", len(data.get("port_scans", [])))
        with col4:
            st.metric("📤 Large Transfers", len(data.get("large_transfers", [])))

        st.divider()

        # Alerts
        alerts = data.get("alerts", [])
        if alerts:
            st.subheader("🚨 Alerts Detected")
            for alert in alerts:
                st.markdown(f'<div class="alert-box">⚠️ {alert}</div>', unsafe_allow_html=True)
        else:
            st.success("✅ No alerts detected in this capture.")

        # Top talkers
        if data.get("top_talkers"):
            st.subheader("🌐 Top Talkers")
            st.dataframe(data["top_talkers"], use_container_width=True)

        # Protocols
        if data.get("protocols"):
            st.subheader("📊 Protocol Distribution")
            st.bar_chart(data["protocols"])

        # Port scans
        if data.get("port_scans"):
            st.subheader("🔓 Port Scan Activity")
            st.dataframe(data["port_scans"], use_container_width=True)

        # Large transfers
        if data.get("large_transfers"):
            st.subheader("📤 Large Data Transfers")
            st.dataframe(data["large_transfers"], use_container_width=True)

        # Suspicious DNS
        if data.get("dns_queries"):
            st.subheader("🌍 Suspicious DNS Queries")
            st.dataframe(data["dns_queries"], use_container_width=True)

        st.divider()

        # AI Analysis
        if st.button("🤖 Generate AI Threat Report", type="primary", use_container_width=True):
            with st.spinner("AI is analyzing your network traffic..."):
                try:
                    client = Groq(api_key=api_key)
                    prompt = f"""You are an expert SOC analyst and network security specialist.
Analyze this network capture data and provide a professional threat assessment report.

Network Data:
- Alerts: {json.dumps(data.get('alerts', []))}
- Top Talkers: {json.dumps(data.get('top_talkers', [])[:5])}
- Port Scans: {json.dumps(data.get('port_scans', []))}
- Large Transfers: {json.dumps(data.get('large_transfers', []))}
- Suspicious DNS: {json.dumps(data.get('dns_queries', []))}
- Protocols: {json.dumps(data.get('protocols', {}))}

Provide your analysis in this exact format:

## 🔴 Network Threat Assessment Report

**Overall Risk Score:** [1-10]/10
**Threat Level:** [Critical/High/Medium/Low/Clean]

## Executive Summary
[2-3 sentences plain English summary of what you found]

## Threat Findings
[List each threat found with explanation]

## Attack Indicators
[List specific IOCs — IPs, ports, domains that are suspicious]

## Immediate Actions Required
1. [action]
2. [action]
3. [action]

## Analyst Notes
[Any additional context or patterns noticed]"""

                    response = client.chat.completions.create(
                        model="llama-3.3-70b-versatile",
                        messages=[{"role": "user", "content": prompt}],
                        temperature=0.1,
                        max_tokens=1500,
                    )
                    report = response.choices[0].message.content
                    st.subheader("🤖 AI Threat Report")
                    st.markdown(report)

                except Exception as e:
                    st.error(f"Error: {str(e)}")

    elif uploaded and not api_key:
        st.warning("Please enter your Groq API key above.")

# ── TAB 2: NMAP ANALYSIS ─────────────────────────────────────────────────────
with tab2:
    st.subheader("Nmap Port Scan Analysis")
    nmap_uploaded = st.file_uploader("Upload nmap_results.json from Kali", type="json", key="nmap")

    if nmap_uploaded and api_key:
        nmap_data = json.load(nmap_uploaded)

        st.info(f"🎯 Target: **{nmap_data.get('target', 'Unknown')}** | Scanned: {nmap_data.get('timestamp', '')}")

        open_ports = nmap_data.get("open_ports", [])
        st.metric("🔓 Open Ports Found", len(open_ports))

        if open_ports:
            st.subheader("Open Ports")
            st.dataframe(open_ports, use_container_width=True)

            # Highlight dangerous ports
            dangerous = [p for p in open_ports if any(x in p.get("port", "") for x in ["23", "445", "3389", "4444", "1337", "21"])]
            if dangerous:
                st.subheader("⚠️ High Risk Ports")
                for p in dangerous:
                    st.markdown(f'<div class="alert-box">🚨 Port {p["port"]} — {p["service"]} — HIGH RISK</div>', unsafe_allow_html=True)

        if st.button("🤖 Generate AI Port Scan Report", type="primary", use_container_width=True):
            with st.spinner("AI is analyzing open ports..."):
                try:
                    client = Groq(api_key=api_key)
                    prompt = f"""You are an expert SOC analyst and penetration testing specialist.
Analyze these nmap scan results and provide a professional vulnerability assessment.

Target: {nmap_data.get('target')}
Open Ports: {json.dumps(open_ports)}
Raw Output: {nmap_data.get('raw_output', '')[:2000]}

Provide your analysis in this format:

## 🔍 Port Scan Threat Assessment

**Target:** {nmap_data.get('target')}
**Risk Score:** [1-10]/10
**Exposure Level:** [Critical/High/Medium/Low]

## Open Services Analysis
[For each open port — explain what it is, why it matters, and if it's dangerous]

## Vulnerability Assessment
[What vulnerabilities could be exploited through these open ports]

## Attack Surface Summary
[What an attacker could do with these open ports]

## Hardening Recommendations
1. [recommendation]
2. [recommendation]
3. [recommendation]

## Priority Actions
[What to fix first and why]"""

                    response = client.chat.completions.create(
                        model="llama-3.3-70b-versatile",
                        messages=[{"role": "user", "content": prompt}],
                        temperature=0.1,
                        max_tokens=1500,
                    )
                    report = response.choices[0].message.content
                    st.subheader("🤖 AI Port Scan Report")
                    st.markdown(report)

                except Exception as e:
                    st.error(f"Error: {str(e)}")

    elif nmap_uploaded and not api_key:
        st.warning("Please enter your Groq API key above.")

st.divider()
st.caption("Network Threat Hunter — Built with Kali Linux, tshark, nmap and Groq AI · For educational and professional use")