# 🛡️ Simple Firewall & Intrusion Detection System

A real-time network packet filtering and intrusion detection system built with Python and Scapy. Analyzes live network traffic, enforces firewall rules, detects attack patterns, and displays everything on a live security dashboard with severity-filtered alerts, toggleable rules, and top threat analysis.

Built as a cybersecurity portfolio project demonstrating applied knowledge of network security, threat detection, and packet-level traffic analysis — the same core concepts used in enterprise security tools like Snort, pfSense, and Wireshark.

---

## ⚙️ Features

- **Rule-based packet filtering** — 10 default firewall rules blocking dangerous ports with enable/disable toggles
- **8 IDS detection signatures** — port scans, SYN floods, ICMP floods, ARP spoofing, SSH brute force, NULL scans, XMAS scans, DNS amplification
- **Sliding time-window analysis** — tracks behavior per IP over rolling time windows to detect sustained attacks
- **Severity classification** — every alert ranked LOW / MEDIUM / HIGH / CRITICAL
- **Alert filtering** — filter live alerts by severity in real time
- **Hit counter tracking** — see exactly how many times each rule has fired
- **REST API** — Flask backend exposes all engine data as JSON
- **Real-time dashboard** — frontend polls every 1.5 seconds and updates live

---

## 🧠 Security Concepts Demonstrated

| Concept                    | Implementation                                                    |
| -------------------------- | ----------------------------------------------------------------- |
| Stateful packet inspection | Every packet checked against ordered rule set — first match wins  |
| Default-allow policy       | Packets not matching any rule are allowed through                 |
| Port-based threat blocking | Rules target known dangerous ports (RDP 3389, SMB 445, Telnet 23) |
| Port scan detection        | Tracks unique destination ports per source IP in 10-second window |
| SYN flood detection        | Counts SYN-only packets per source IP in 5-second window          |
| ARP spoofing detection     | Maintains IP-to-MAC mapping, alerts on MAC change for known IP    |
| TCP stealth scan detection | Identifies NULL (no flags) and XMAS (FIN+PSH+URG) scan patterns   |
| SSH brute force detection  | Counts rapid SSH connection attempts per source IP                |
| Sliding window analysis    | Time-bounded counters prevent false positives                     |
| Alert severity triage      | CRITICAL / HIGH / MEDIUM / LOW for response prioritization        |

---

## 🛠️ Tech Stack

| Layer           | Technology                    | Purpose                                  |
| --------------- | ----------------------------- | ---------------------------------------- |
| Packet Capture  | Scapy 2.5.0                   | Raw packet capture and protocol parsing  |
| Rule Engine     | Python 3                      | Firewall rule matching and IDS detection |
| Threat Tracking | Python collections, threading | Per-IP sliding window behavior analysis  |
| Backend         | Flask                         | REST API exposing engine data            |
| API Layer       | Flask-CORS                    | Cross-origin requests from frontend      |
| Frontend        | HTML, CSS, JavaScript         | Live dashboard and alert table           |
| Packet Driver   | Npcap (Windows only)          | Raw socket access on Windows             |

---

## 🚀 Setup & Installation

### Requirements

- Python 3.8+
- Windows: Npcap installed (https://npcap.com/#download)
- Mac/Linux: No extra drivers needed

### Steps

```bash
# Clone
git clone https://github.com/YOUR_USERNAME/firewall-ids.git
cd firewall-ids

# Create and activate venv
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Mac/Linux

# Install dependencies
pip install flask flask-cors scapy

# Run — Windows (PowerShell as Administrator)
python app.py

# Run — Mac/Linux
sudo python app.py
```

Then open `index.html` in your browser.

---

## 🔥 Default Firewall Rules

| Rule                 | Action | Port | Severity | Why                               |
| -------------------- | ------ | ---- | -------- | --------------------------------- |
| Block Telnet         | BLOCK  | 23   | HIGH     | Plaintext credentials             |
| Block FTP            | BLOCK  | 21   | MEDIUM   | Plaintext data — use SFTP         |
| Block SMB External   | BLOCK  | 445  | CRITICAL | EternalBlue/WannaCry vector       |
| Block NetBIOS        | BLOCK  | 139  | HIGH     | Legacy attack vector              |
| Block RDP External   | BLOCK  | 3389 | CRITICAL | Ransomware entry point            |
| Block MySQL External | BLOCK  | 3306 | CRITICAL | Database never exposed externally |
| Allow HTTPS          | ALLOW  | 443  | LOW      | Encrypted web traffic             |
| Allow HTTP           | ALLOW  | 80   | LOW      | Standard web traffic              |
| Allow DNS            | ALLOW  | 53   | LOW      | DNS resolution                    |
| Allow SSH            | ALLOW  | 22   | LOW      | Encrypted remote access           |

---

## 🚨 IDS Detection Signatures

| Signature         | Severity | Detection Method                              |
| ----------------- | -------- | --------------------------------------------- |
| Port Scan         | HIGH     | 15+ unique ports from one IP in 10 seconds    |
| SYN Flood         | CRITICAL | 50+ SYN-only packets from one IP in 5 seconds |
| ICMP Flood        | HIGH     | 20+ ICMP packets from one IP in 5 seconds     |
| ARP Spoofing      | CRITICAL | MAC address change for a known IP             |
| SSH Brute Force   | HIGH     | 8+ SSH attempts from one IP in 10 seconds     |
| NULL Scan         | MEDIUM   | TCP packet with zero flags                    |
| XMAS Scan         | MEDIUM   | TCP packet with FIN+PSH+URG flags             |
| DNS Amplification | HIGH     | DNS response over 512 bytes                   |

---

## 🧪 Testing — Windows PowerShell

```powershell
# Trigger firewall blocks
Test-NetConnection -ComputerName scanme.nmap.org -Port 3389
Test-NetConnection -ComputerName scanme.nmap.org -Port 23
Test-NetConnection -ComputerName scanme.nmap.org -Port 21
Test-NetConnection -ComputerName scanme.nmap.org -Port 445

# Trigger IDS detections
ping 8.8.8.8 -n 30
ping google.com -n 20
```

> scanme.nmap.org is a legal public test server provided by the Nmap team for exactly this purpose.

---

## 🔌 API Endpoints

| Method | Endpoint         | Description                        |
| ------ | ---------------- | ---------------------------------- |
| POST   | /start           | Start the engine                   |
| POST   | /stop            | Stop the engine                    |
| GET    | /alerts          | Get alerts (filter by severity)    |
| GET    | /stats           | Packet counts and threat summary   |
| GET    | /rules           | All firewall rules with hit counts |
| POST   | /rules/id/toggle | Enable or disable a rule           |
| POST   | /alerts/clear    | Clear all alerts                   |
| GET    | /interfaces      | List network interfaces            |

---

## ⚠️ Legal & Ethical Notice

This tool is built for **educational purposes and authorized network monitoring only.**

- Only run on networks you own or have explicit permission to monitor
- Only test against authorized servers — use scanme.nmap.org for safe testing
- Unauthorized packet capture violates the CFAA, UK Computer Misuse Act, GDPR, and equivalent laws

---

## 📚 Certification Relevance

| Certification     | Domains Covered                                                 |
| ----------------- | --------------------------------------------------------------- |
| ISC2 CC           | Domain 4: Network Security, Domain 5: Security Operations       |
| CompTIA Security+ | Domain 3: Implementation, Domain 4: Incident Response           |
| CompTIA CySA+     | Domain 2: Vulnerability Management, Domain 3: Incident Response |
| CompTIA Network+  | Domain 2: Network Security, Domain 4: Troubleshooting           |

---

## 🗺️ Possible Extensions

- IP blocklist — auto-block IPs triggering multiple alerts
- Email/webhook alerts for CRITICAL detections
- PCAP export for Wireshark analysis
- Custom rule builder UI
- GeoIP mapping of attacking IPs
- ML-based anomaly detection

---

## 👤 Author

**Avinesh Mohanaranjan**
IT Graduate | Technical Support Manager

- GitHub: [@avim505](https://github.com/avim505)
- LinkedIn: [avineshmohanaranjan](https://linkedin.com/in/avineshmohanaranjan)

---

## 📄 License

MIT License — free to use, modify, and distribute with attribution.
