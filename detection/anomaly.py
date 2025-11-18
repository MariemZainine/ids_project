import time
from scapy.layers.inet import IP, TCP
from config import ANOMALY_WINDOW, MAX_PACKETS, MAX_PORTS

TRAFFIC = {}

def analyze_anomaly(pkt):
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP].src
    now = time.time()

    if ip not in TRAFFIC:
        TRAFFIC[ip] = {
            "start": now,
            "count": 0,
            "ports": set()
        }

    data = TRAFFIC[ip]

    if now - data["start"] > ANOMALY_WINDOW:
        anomaly = None

        if data["count"] > MAX_PACKETS or len(data["ports"]) > MAX_PORTS:
            anomaly = {
                "alert_type": "Anomalie de trafic",
                "src_ip": ip,
                "severity": "low"
            }

        TRAFFIC[ip] = {
            "start": now,
            "count": 0,
            "ports": set()
        }
        return anomaly

    data["count"] += 1
    if pkt.haslayer(TCP):
        data["ports"].add(pkt[TCP].dport)

    return None
