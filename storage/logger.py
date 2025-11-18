import sqlite3
from datetime import datetime
from config import DB_PATH, LOG_FILE

def log_alert(alert):
    alert["timestamp"] = datetime.utcnow().isoformat()

    print("[ALERT]", alert)

    with open(LOG_FILE, "a") as f:
        f.write(str(alert) + "\n")

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO alerts (timestamp, src_ip, alert_type, severity) VALUES (?, ?, ?, ?)",
        (alert["timestamp"], alert.get("src_ip"), alert["alert_type"], alert["severity"])
    )
    conn.commit()
    conn.close()
