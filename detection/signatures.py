import time
from scapy.layers.inet import IP, TCP

WINDOW = 60
SSH_ATTEMPTS = {}
SYN_ATTACKS = {}
PORT_SCAN = {}

def _clean_old(events):
    now = time.time()
    return [t for t in events if now - t <= WINDOW]

def detect_ssh_bruteforce(pkt):
    if pkt.haslayer(IP) and pkt.haslayer(TCP):
        ip = pkt[IP].src
        if pkt[TCP].dport == 22:
            SSH_ATTEMPTS.setdefault(ip, []).append(time.time())
            SSH_ATTEMPTS[ip] = _clean_old(SSH_ATTEMPTS[ip])

            if len(SSH_ATTEMPTS[ip]) > 10:
                return {
                    "alert_type": "SSH Brute Force",
                    "src_ip": ip,
                    "severity": "high"
                }
    return None

def detect_syn_flood(pkt):
    if pkt.haslayer(IP) and pkt.haslayer(TCP):
        if pkt[TCP].flags == "S":
            ip = pkt[IP].src
            SYN_ATTACKS.setdefault(ip, []).append(time.time())
            SYN_ATTACKS[ip] = _clean_old(SYN_ATTACKS[ip])

            if len(SYN_ATTACKS[ip]) > 200:
                return {
                    "alert_type": "SYN Flood",
                    "src_ip": ip,
                    "severity": "critical"
                }
    return None

def detect_port_scan(pkt):
    if pkt.haslayer(IP) and pkt.haslayer(TCP):
        ip = pkt[IP].src
        port = pkt[TCP].dport

        PORT_SCAN.setdefault(ip, []).append((port, time.time()))
        now = time.time()
        PORT_SCAN[ip] = [(p, t) for p, t in PORT_SCAN[ip] if now - t <= WINDOW]

        ports = {p for p, _ in PORT_SCAN[ip]}

        if len(ports) > 30:
            return {
                "alert_type": "Port Scan",
                "src_ip": ip,
                "severity": "medium"
            }
    return None

def analyze_packet(pkt):
    alerts = []
    for detector in [detect_ssh_bruteforce, detect_syn_flood, detect_port_scan]:
        result = detector(pkt)
        if result:
            alerts.append(result)
    return alerts
