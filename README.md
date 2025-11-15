
# Intrusion Detection System (CBP)

This repository contains an Intrusion Detection System (IDS) prototype centered around `CBP.py`.
The script uses Scapy to capture packets and performs basic detection heuristics:

- SYN-rate detection (per-source sliding window) to identify SYN floods
- Large-packet alerts for anomaly detection
- Simple signature checks (layer-aware) with alert cooldowns

Why the refactor?
- The original minimal example used brittle techniques (e.g., converting the whole packet to a string and accessing IP fields without checks). I refactored the script to be safer and more usable while preserving the IDS intent. The refactored script includes configuration flags, logging, and rate-based detection.

Original script
- If you prefer the minimal, original script behavior, a copy called `CBP_original.py` can be kept in the repository. Ask me to create it and I'll add it so you can compare both implementations.

Important notes:
- Run the script with Administrator privileges on Windows (or root on Linux) to allow packet capture.
- On Windows, install Npcap (https://nmap.org/npcap/) before running the script.

Quick start (Windows, from cmd.exe run as Administrator):

```cmd
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
python CBP.py --iface "<your-interface>" --count 1
```

Replace `<your-interface>` with an interface from `scapy.get_if_list()`.

See `CBP.py` for configuration options and thresholds.
