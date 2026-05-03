# 🔍 Network Threat Hunter

> AI-powered network threat detection using Kali Linux, tshark, nmap and Groq AI

## 🖥️ Live Demo
👉 [Try it here](https://network-threat-hunter-soc.streamlit.app)

## 📸 Screenshots

### Dashboard Overview
![Demo 1](demo1.png)

### Alerts Detected
![Demo 2](demo2.png)

### Port Scan Analysis
![Demo 3](demo3.png)

### Suspicious DNS Queries
![Demo 4](demo4.png)

### AI Threat Report
![Demo 5](demo5.png)

### Nmap Port Scan Report
![Demo 6](demo6.png)

## What it does
- Captures live network traffic using tshark on Kali Linux
- Detects port scans, suspicious DNS queries, large data transfers
- Scans targets with nmap for open ports and vulnerabilities
- AI generates professional SOC threat report using Llama 3

## How to use
1. Run `capture.py` on Kali Linux
2. Upload the results JSON to the web app
3. Click **Generate AI Threat Report**

## Tools Used
- Kali Linux + tshark + nmap
- Python
- Groq API (Llama 3.3 70B)
- Streamlit

## Project Structure