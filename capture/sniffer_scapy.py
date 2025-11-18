from scapy.all import sniff
from config import IFACE

def start_sniff(callback):
    print(f"[+] Capture sur {IFACE}")
    sniff(iface=IFACE, prn=callback, store=False)
