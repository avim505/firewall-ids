# rules.py
from dataclasses import dataclass, field
from typing import Optional
import re

@dataclass
class FirewallRule:
    """A single firewall rule."""
    id:          int
    name:        str
    action:      str          # "BLOCK" or "ALLOW"
    protocol:    Optional[str] = None   # TCP, UDP, ICMP, ANY
    src_ip:      Optional[str] = None   # IP or None for any
    dst_ip:      Optional[str] = None
    dst_port:    Optional[int] = None
    src_port:    Optional[int] = None
    direction:   str = "INBOUND"        # INBOUND or OUTBOUND
    severity:    str = "LOW"            # LOW, MEDIUM, HIGH, CRITICAL
    enabled:     bool = True
    description: str = ""
    hit_count:   int = 0

@dataclass
class IDSSignature:
    """An IDS detection signature."""
    id:          int
    name:        str
    severity:    str           # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    enabled:     bool = True
    hit_count:   int = 0

# ── Default Firewall Rules ────────────────────────────────────────────────────
DEFAULT_FIREWALL_RULES = [
    FirewallRule(
        id=1, name="Block Telnet",
        action="BLOCK", protocol="TCP", dst_port=23,
        severity="HIGH",
        description="Telnet transmits credentials in plaintext"
    ),
    FirewallRule(
        id=2, name="Block FTP",
        action="BLOCK", protocol="TCP", dst_port=21,
        severity="MEDIUM",
        description="FTP transmits data in plaintext — use SFTP instead"
    ),
    FirewallRule(
        id=3, name="Block SMB External",
        action="BLOCK", protocol="TCP", dst_port=445,
        severity="CRITICAL",
        description="SMB port — commonly exploited (EternalBlue/WannaCry)"
    ),
    FirewallRule(
        id=4, name="Block NetBIOS",
        action="BLOCK", protocol="TCP", dst_port=139,
        severity="HIGH",
        description="NetBIOS — legacy protocol, frequent attack vector"
    ),
    FirewallRule(
        id=5, name="Block RDP External",
        action="BLOCK", protocol="TCP", dst_port=3389,
        severity="CRITICAL",
        description="RDP exposed to internet — major ransomware entry point"
    ),
    FirewallRule(
        id=6, name="Allow HTTPS",
        action="ALLOW", protocol="TCP", dst_port=443,
        severity="LOW",
        description="Standard encrypted web traffic"
    ),
    FirewallRule(
        id=7, name="Allow HTTP",
        action="ALLOW", protocol="TCP", dst_port=80,
        severity="LOW",
        description="Standard web traffic"
    ),
    FirewallRule(
        id=8, name="Allow DNS",
        action="ALLOW", protocol="UDP", dst_port=53,
        severity="LOW",
        description="DNS resolution"
    ),
    FirewallRule(
        id=9, name="Allow SSH",
        action="ALLOW", protocol="TCP", dst_port=22,
        severity="LOW",
        description="Secure shell — encrypted remote access"
    ),
    FirewallRule(
        id=10, name="Block MySQL External",
        action="BLOCK", protocol="TCP", dst_port=3306,
        severity="CRITICAL",
        description="Database port should never be exposed externally"
    ),
]

# ── IDS Signatures ────────────────────────────────────────────────────────────
DEFAULT_IDS_SIGNATURES = [
    IDSSignature(
        id=1, name="Port Scan Detected",
        severity="HIGH",
        description="Single IP attempting connections to many different ports"
    ),
    IDSSignature(
        id=2, name="SYN Flood Attack",
        severity="CRITICAL",
        description="High volume of SYN packets from single source — possible DDoS"
    ),
    IDSSignature(
        id=3, name="ICMP Flood",
        severity="HIGH",
        description="Excessive ICMP packets from single source — possible ping flood"
    ),
    IDSSignature(
        id=4, name="DNS Amplification",
        severity="HIGH",
        description="Unusually large DNS responses — possible amplification attack"
    ),
    IDSSignature(
        id=5, name="ARP Spoofing",
        severity="CRITICAL",
        description="Multiple MACs claiming same IP — possible man-in-the-middle"
    ),
    IDSSignature(
        id=6, name="Brute Force SSH",
        severity="HIGH",
        description="Multiple rapid connection attempts to SSH port"
    ),
    IDSSignature(
        id=7, name="NULL Scan",
        severity="MEDIUM",
        description="TCP packet with no flags set — stealth reconnaissance technique"
    ),
    IDSSignature(
        id=8, name="XMAS Scan",
        severity="MEDIUM",
        description="TCP packet with FIN+PSH+URG flags — Nmap stealth scan"
    ),
]