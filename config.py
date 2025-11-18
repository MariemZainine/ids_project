# ================================
# CONFIGURATION IDS
# ================================

# Interface réseau utilisée pour le sniffing (adapter avec ip a)
IFACE = "ens36"   # Remplace par ton interface réelle si différente

# Chemin vers la base SQLite
DB_PATH = "storage/alerts.db"

# Fichier de logs
LOG_FILE = "storage/ids.log"

# Modèle ML pour anomalies (optionnel)
ANOMALY_MODEL_PATH = "models/train_model.pkl"

# Fenêtre de temps pour analyse (en secondes)
TIME_WINDOW_SECONDS = 60

# Seuils pour détection simple basée sur règles
ICMP_THRESHOLD = 100
SYNFLOOD_THRESHOLD = 200
PORTSCAN_THRESHOLD = 50

# ================================
# VARIABLES REQUISES PAR anomaly.py
# ================================
ANOMALY_WINDOW = TIME_WINDOW_SECONDS
MAX_PACKETS = 500           # nombre max de paquets autorisés par fenêtre
MAX_PORTS = 50              # nombre max de ports contactés par fenêtre
