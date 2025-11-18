# main.py
"""
Point d'entrée de l'IDS réseau.
- Initialise la base de données
- Lance la capture de paquets avec Scapy
- Applique détection par signatures + anomalies
- Enregistre les alertes
"""

from capture.sniffer_scapy import start_sniff
from detection.signatures import analyze_packet as analyze_signatures
from detection.anomaly import analyze_anomaly as analyze_anomaly
from storage.logger import log_alert
from storage.database import init_db


def packet_handler(pkt):
    """
    Callback appelé pour chaque paquet capturé.
    """
    # 1) Signatures
    signature_alerts = analyze_signatures(pkt)
    for alert in signature_alerts:
        log_alert(alert)

    # 2) Anomalies (ML + seuils)
    anomaly_alert = analyze_anomaly(pkt)
    if anomaly_alert:
        log_alert(anomaly_alert)


def main():
    print("[+] Initialisation de la base de données...")
    init_db()

    print("[+] Démarrage de la capture et du moteur de détection...")
    start_sniff(packet_handler)


if __name__ == "__main__":
    main()

