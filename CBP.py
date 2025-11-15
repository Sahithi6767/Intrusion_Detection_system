import scapy.all as scapy
import time
import logging
import argparse
from collections import defaultdict, deque

# Global variables for attack signatures and thresholds (simple examples)
SIGNATURES = [
    {"signature": "SYN", "description": "SYN flood attack"},
    {"signature": "TCP", "description": "TCP scan attack"}
]

# Defaults (configurable via CLI)
NORMAL_PACKET_SIZE = 200  # bytes
SYN_THRESHOLD = 20        # SYNs per window to consider suspicious
SYN_WINDOW_SECONDS = 10   # sliding window size in seconds
ALERT_COOLDOWN = 5.0      # seconds to suppress repeat alerts per source/event

# State for rate-based detection and cooldowns
_syn_times = defaultdict(deque)      # src_ip -> deque[timestamps]
_last_alert_time = defaultdict(float)  # (event, src) -> last alert time

logger = logging.getLogger(__name__)


def packet_callback(packet):
    """Callback for each captured packet.

    - Defensive: checks for layer existence before accessing fields.
    - SYN-rate detection using a sliding window per source IP.
    - Large-packet detection.
    - Simple signature handling (layer-based) with cooldowns.
    """
    try:
        now = time.time()

        # Safely determine source IP (supports IPv4/IPv6)
        src = None
        if packet.haslayer(scapy.IP):
            src = packet[scapy.IP].src
        elif packet.haslayer(scapy.IPv6):
            src = packet[scapy.IPv6].src

        # Determine packet length robustly
        try:
            pkt_len = len(bytes(packet))
        except Exception:
            # fallback to scapy's len if bytes() fails
            pkt_len = len(packet)

        # Large packet anomaly detection (with cooldown per src)
        if pkt_len > NORMAL_PACKET_SIZE and src:
            if now - _last_alert_time.get(("large", src), 0) > ALERT_COOLDOWN:
                logger.warning("[ALERT] Large packet detected from %s (size=%d bytes)", src, pkt_len)
                _last_alert_time[("large", src)] = now

        # SYN flood detection: check for TCP layer and SYN flag
        if packet.haslayer(scapy.TCP) and src:
            tcp = packet[scapy.TCP]
            # Check SYN bit robustly (works even if flags is an enum/string)
            try:
                syn_set = bool(int(tcp.flags) & 0x02)
            except Exception:
                # fallback: string representation
                syn_set = "S" in str(tcp.flags)

            if syn_set:
                dq = _syn_times[src]
                dq.append(now)
                # evict timestamps outside the sliding window
                cutoff = now - SYN_WINDOW_SECONDS
                while dq and dq[0] < cutoff:
                    dq.popleft()

                if len(dq) >= SYN_THRESHOLD:
                    if now - _last_alert_time.get(("syn", src), 0) > ALERT_COOLDOWN:
                        logger.warning("[ALERT] Potential SYN flood from %s (%d SYNs in %ds)", src, len(dq), SYN_WINDOW_SECONDS)
                        _last_alert_time[("syn", src)] = now

        # Signature-based detection: explicit layer checks instead of string searches
        for sig in SIGNATURES:
            name = sig.get("signature", "").upper()
            if name == "SYN":
                # covered by SYN-rate detection above
                continue
            if name == "TCP" and packet.haslayer(scapy.TCP) and src:
                if now - _last_alert_time.get(("sig", name, src), 0) > ALERT_COOLDOWN:
                    logger.warning("[ALERT] %s detected from %s", sig.get("description"), src)
                    _last_alert_time[("sig", name, src)] = now

    except Exception:
        logger.exception("Error while processing packet")


def start_sniffing(interface=None, count=0):
    """Start sniffing on the given interface.

    If interface is None, pick Scapy's default (first returned by get_if_list()).
    """
    if interface is None:
        interfaces = scapy.get_if_list()
        interface = interfaces[0] if interfaces else None

    logger.info("Starting network traffic capture on interface: %s", interface)
    try:
        scapy.sniff(iface=interface, prn=packet_callback, store=False, count=count)
    except PermissionError:
        logger.error("Permission denied: sniffing requires elevated privileges (run as admin/root)")
    except Exception:
        logger.exception("Failed to start sniffing")


def parse_args():
    p = argparse.ArgumentParser(description="Simple packet detector (safe defaults)")
    p.add_argument("--iface", help="Interface to sniff on (default: first available)")
    p.add_argument("--syn-threshold", type=int, default=SYN_THRESHOLD, help="SYN threshold")
    p.add_argument("--syn-window", type=int, default=SYN_WINDOW_SECONDS, help="SYN sliding window seconds")
    p.add_argument("--size-threshold", type=int, default=NORMAL_PACKET_SIZE, help="Large packet size threshold bytes")
    p.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 means unlimited)")
    return p.parse_args()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = parse_args()

    # Apply CLI-configured thresholds
    NORMAL_PACKET_SIZE = args.size_threshold
    SYN_THRESHOLD = args.syn_threshold
    SYN_WINDOW_SECONDS = args.syn_window

    start_sniffing(interface=args.iface, count=args.count)