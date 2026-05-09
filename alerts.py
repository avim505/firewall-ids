# alerts.py
from datetime import datetime
import threading

alerts     = []
alert_lock = threading.Lock()
MAX_ALERTS = 1000

SEVERITY_COLORS = {
    "LOW":      "#3fb950",
    "MEDIUM":   "#d29922",
    "HIGH":     "#ffa657",
    "CRITICAL": "#f85149",
}

def add_alert(alert_type: str, name: str, severity: str,
              src: str, dst: str, protocol: str,
              description: str, packet_info: str = "") -> dict:
    """Log a new alert."""
    alert = {
        "id":          len(alerts) + 1,
        "timestamp":   datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "type":        alert_type,   # "FIREWALL" or "IDS"
        "name":        name,
        "severity":    severity,
        "color":       SEVERITY_COLORS.get(severity, "#8b949e"),
        "src":         src,
        "dst":         dst,
        "protocol":    protocol,
        "description": description,
        "packet_info": packet_info,
    }

    with alert_lock:
        if len(alerts) >= MAX_ALERTS:
            alerts.pop(0)
        alerts.append(alert)

    return alert

def get_alerts(limit: int = 100, severity_filter: str = None) -> list:
    """Return recent alerts with optional severity filter."""
    with alert_lock:
        result = alerts[-limit:]
        if severity_filter and severity_filter != "ALL":
            result = [a for a in result if a["severity"] == severity_filter]
        return list(reversed(result))

def get_alert_stats() -> dict:
    """Return alert summary statistics."""
    with alert_lock:
        if not alerts:
            return {
                "total": 0,
                "critical": 0, "high": 0,
                "medium": 0,   "low": 0,
                "firewall_blocks": 0,
                "ids_detections": 0,
                "top_threats": [],
            }

        severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        type_counts     = {"FIREWALL": 0, "IDS": 0}
        threat_counts   = {}
        src_counts      = {}

        for a in alerts:
            severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1
            type_counts[a["type"]]         = type_counts.get(a["type"], 0) + 1
            threat_counts[a["name"]]       = threat_counts.get(a["name"], 0) + 1
            src_counts[a["src"]]           = src_counts.get(a["src"], 0) + 1

        top_threats = sorted(threat_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        top_sources = sorted(src_counts.items(),    key=lambda x: x[1], reverse=True)[:5]

        return {
            "total":           len(alerts),
            "critical":        severity_counts.get("CRITICAL", 0),
            "high":            severity_counts.get("HIGH", 0),
            "medium":          severity_counts.get("MEDIUM", 0),
            "low":             severity_counts.get("LOW", 0),
            "firewall_blocks": type_counts.get("FIREWALL", 0),
            "ids_detections":  type_counts.get("IDS", 0),
            "top_threats":     [{"name": n, "count": c} for n, c in top_threats],
            "top_sources":     [{"ip": ip, "count": c} for ip, c in top_sources],
        }

def clear_alerts() -> dict:
    with alert_lock:
        alerts.clear()
    return {"status": "cleared"}