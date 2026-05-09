# engine.py
from scapy.all import sniff, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dns import DNS
from collections import defaultdict
from datetime import datetime, timedelta
import threading
import time

from rules import DEFAULT_FIREWALL_RULES, DEFAULT_IDS_SIGNATURES
import alerts as alert_store

# ── State ─────────────────────────────────────────────────────────────────────
firewall_rules  = list(DEFAULT_FIREWALL_RULES)
ids_signatures  = list(DEFAULT_IDS_SIGNATURES)
is_running      = False
engine_thread   = None
engine_lock     = threading.Lock()

# ── Traffic stats ─────────────────────────────────────────────────────────────
stats = {
    "total_packets":   0,
    "blocked_packets": 0,
    "allowed_packets": 0,
    "ids_alerts":      0,
}

# ── IDS tracking windows (short-term memory per IP) ───────────────────────────
# These track behavior over a rolling time window
port_scan_tracker  = defaultdict(set)           # src_ip → set of dst_ports
syn_flood_tracker  = defaultdict(list)          # src_ip → list of timestamps
icmp_flood_tracker = defaultdict(list)          # src_ip → list of timestamps
ssh_brute_tracker  = defaultdict(list)          # src_ip → list of timestamps
arp_ip_mac_map     = {}                         # ip → mac (for ARP spoof detection)
tracker_lock       = threading.Lock()

# ── Thresholds ────────────────────────────────────────────────────────────────
PORT_SCAN_THRESHOLD  = 15    # unique ports in 10 seconds = port scan
SYN_FLOOD_THRESHOLD  = 50    # SYN packets in 5 seconds = flood
ICMP_FLOOD_THRESHOLD = 20    # ICMP packets in 5 seconds = flood
SSH_BRUTE_THRESHOLD  = 8     # SSH connections in 10 seconds = brute force
WINDOW_SECONDS       = 10    # sliding time window

def _clean_window(timestamps: list, window_seconds: int = WINDOW_SECONDS) -> list:
    """Remove timestamps older than the window."""
    cutoff = datetime.now() - timedelta(seconds=window_seconds)
    return [t for t in timestamps if t > cutoff]

# ── Firewall rule checker ─────────────────────────────────────────────────────
def check_firewall_rules(protocol: str, src_ip: str, dst_ip: str,
                          src_port: int, dst_port: int) -> tuple:
    """
    Returns (action, rule) where action is 'BLOCK' or 'ALLOW'.
    Checks rules in order — first match wins.
    """
    for rule in firewall_rules:
        if not rule.enabled:
            continue

        # Protocol match
        if rule.protocol and rule.protocol != "ANY":
            if rule.protocol.upper() != protocol.upper():
                continue

        # IP match
        if rule.src_ip and rule.src_ip != src_ip:
            continue
        if rule.dst_ip and rule.dst_ip != dst_ip:
            continue

        # Port match
        if rule.dst_port and rule.dst_port != dst_port:
            continue
        if rule.src_port and rule.src_port != src_port:
            continue

        # Match found
        rule.hit_count += 1
        return rule.action, rule

    return "ALLOW", None   # default allow if no rule matches

# ── IDS anomaly detection ─────────────────────────────────────────────────────
def check_ids(packet) -> list:
    """
    Run IDS checks against a packet.
    Returns list of triggered signature names.
    """
    triggered = []
    now       = datetime.now()

    if not packet.haslayer(IP):
        # ARP spoof check (no IP layer needed)
        if packet.haslayer(ARP):
            arp = packet[ARP]
            with tracker_lock:
                known_mac = arp_ip_mac_map.get(arp.psrc)
                if known_mac and known_mac != arp.hwsrc:
                    triggered.append(("ARP Spoofing", arp.psrc, arp.pdst, "ARP"))
                    ids_signatures[4].hit_count += 1
                else:
                    arp_ip_mac_map[arp.psrc] = arp.hwsrc
        return triggered

    src_ip = packet[IP].src

    # ── Port scan detection ──────────────────────────────────────────────────
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        dst_port = tcp.dport

        with tracker_lock:
            port_scan_tracker[src_ip].add(dst_port)
            unique_ports = len(port_scan_tracker[src_ip])

        if unique_ports >= PORT_SCAN_THRESHOLD:
            triggered.append(("Port Scan Detected", src_ip, packet[IP].dst, "TCP"))
            ids_signatures[0].hit_count += 1
            with tracker_lock:
                port_scan_tracker[src_ip] = set()  # reset after alert

        # ── SYN flood detection ──────────────────────────────────────────────
        if "S" in str(tcp.flags) and "A" not in str(tcp.flags):
            with tracker_lock:
                syn_flood_tracker[src_ip].append(now)
                syn_flood_tracker[src_ip] = _clean_window(
                    syn_flood_tracker[src_ip], 5
                )
                count = len(syn_flood_tracker[src_ip])

            if count >= SYN_FLOOD_THRESHOLD:
                triggered.append(("SYN Flood Attack", src_ip, packet[IP].dst, "TCP"))
                ids_signatures[1].hit_count += 1
                with tracker_lock:
                    syn_flood_tracker[src_ip] = []

        # ── NULL scan detection (no flags) ───────────────────────────────────
        if str(tcp.flags) == "0" or tcp.flags == 0:
            triggered.append(("NULL Scan", src_ip, packet[IP].dst, "TCP"))
            ids_signatures[6].hit_count += 1

        # ── XMAS scan detection (FIN+PSH+URG) ────────────────────────────────
        flags = str(tcp.flags)
        if "F" in flags and "P" in flags and "U" in flags:
            triggered.append(("XMAS Scan", src_ip, packet[IP].dst, "TCP"))
            ids_signatures[7].hit_count += 1

        # ── SSH brute force detection ─────────────────────────────────────────
        if dst_port == 22:
            with tracker_lock:
                ssh_brute_tracker[src_ip].append(now)
                ssh_brute_tracker[src_ip] = _clean_window(ssh_brute_tracker[src_ip])
                count = len(ssh_brute_tracker[src_ip])

            if count >= SSH_BRUTE_THRESHOLD:
                triggered.append(("Brute Force SSH", src_ip, packet[IP].dst, "TCP"))
                ids_signatures[5].hit_count += 1
                with tracker_lock:
                    ssh_brute_tracker[src_ip] = []

    # ── ICMP flood detection ─────────────────────────────────────────────────
    if packet.haslayer(ICMP):
        with tracker_lock:
            icmp_flood_tracker[src_ip].append(now)
            icmp_flood_tracker[src_ip] = _clean_window(
                icmp_flood_tracker[src_ip], 5
            )
            count = len(icmp_flood_tracker[src_ip])

        if count >= ICMP_FLOOD_THRESHOLD:
            triggered.append(("ICMP Flood", src_ip, packet[IP].dst, "ICMP"))
            ids_signatures[2].hit_count += 1
            with tracker_lock:
                icmp_flood_tracker[src_ip] = []

    # ── DNS amplification detection ──────────────────────────────────────────
    if packet.haslayer(DNS) and len(packet) > 512:
        triggered.append(("DNS Amplification", src_ip, packet[IP].dst, "UDP"))
        ids_signatures[3].hit_count += 1

    return triggered

# ── Main packet processor ─────────────────────────────────────────────────────
def process_packet(packet):
    """Called for every captured packet — runs firewall + IDS checks."""
    global stats

    # Extract packet fields
    protocol = "UNKNOWN"
    src_ip   = "?"
    dst_ip   = "?"
    src_port = None
    dst_port = None
    info     = ""

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        info     = f"{src_port} → {dst_port}"
    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        info     = f"{src_port} → {dst_port}"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        info     = "Echo"
    elif packet.haslayer(ARP):
        protocol = "ARP"
        if packet.haslayer(ARP):
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst

    stats["total_packets"] += 1

    # ── 1. Firewall check ────────────────────────────────────────────────────
    action, matched_rule = check_firewall_rules(
        protocol, src_ip, dst_ip, src_port or 0, dst_port or 0
    )

    if action == "BLOCK" and matched_rule:
        stats["blocked_packets"] += 1
        alert_store.add_alert(
            alert_type   = "FIREWALL",
            name         = f"Blocked: {matched_rule.name}",
            severity     = matched_rule.severity,
            src          = src_ip,
            dst          = f"{dst_ip}:{dst_port}" if dst_port else dst_ip,
            protocol     = protocol,
            description  = matched_rule.description,
            packet_info  = info,
        )
    else:
        stats["allowed_packets"] += 1

    # ── 2. IDS check ─────────────────────────────────────────────────────────
    ids_hits = check_ids(packet)
    for sig_name, ids_src, ids_dst, ids_proto in ids_hits:
        stats["ids_alerts"] += 1

        # Find severity from signature list
        severity = "HIGH"
        for sig in ids_signatures:
            if sig.name == sig_name:
                severity = sig.severity
                description = sig.description
                break

        alert_store.add_alert(
            alert_type  = "IDS",
            name        = sig_name,
            severity    = severity,
            src         = ids_src,
            dst         = ids_dst,
            protocol    = ids_proto,
            description = description,
            packet_info = info,
        )

# ── Start / Stop ──────────────────────────────────────────────────────────────
def start_engine(interface=None, packet_filter=""):
    global is_running, engine_thread

    if is_running:
        return {"status": "already_running"}

    is_running = True

    def run():
        global is_running
        try:
            sniff(
                iface      = interface if interface else None,
                filter     = packet_filter if packet_filter else None,
                prn        = process_packet,
                store      = False,
                stop_filter= lambda p: not is_running
            )
        except Exception as e:
            print(f"Engine error: {e}")
        finally:
            is_running = False

    engine_thread = threading.Thread(target=run, daemon=True)
    engine_thread.start()
    return {"status": "started"}

def stop_engine():
    global is_running
    is_running = False
    return {"status": "stopped"}

def get_stats():
    return {**stats, "is_running": is_running}

def get_rules():
    return [
        {
            "id":          r.id,
            "name":        r.name,
            "action":      r.action,
            "protocol":    r.protocol or "ANY",
            "dst_port":    r.dst_port,
            "severity":    r.severity,
            "description": r.description,
            "enabled":     r.enabled,
            "hit_count":   r.hit_count,
        }
        for r in firewall_rules
    ]

def toggle_rule(rule_id: int) -> dict:
    for rule in firewall_rules:
        if rule.id == rule_id:
            rule.enabled = not rule.enabled
            return {"id": rule_id, "enabled": rule.enabled}
    return {"error": "Rule not found"}

def get_interfaces():
    return get_if_list()