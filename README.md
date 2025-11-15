# CBP - Simple Packet Detector

This repository contains `CBP.py`, a small packet-sniffing script using Scapy for basic anomaly and signature detection (SYN-rate detection, large packet alerts, and simple signature checks).

Important notes:
- Run the script with Administrator privileges on Windows (or root on Linux) to allow packet capture.
- On Windows, install Npcap (https://nmap.org/npcap/) before running the script.

Quick start (Windows, from cmd.exe run as Administrator):

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python CBP.py --iface "<your-interface>" --count 1
```

Replace `<your-interface>` with an interface from `scapy.get_if_list()`.

See `CBP.py` for configuration options and thresholds.
