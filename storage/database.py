import sqlite3
from config import DB_PATH

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        alert_type TEXT,
        severity TEXT
    )
    """)
    conn.commit()
    conn.close()

def insert_alert(timestamp, src_ip, dst_ip, alert_type, severity, details):
    """
    Insère une alerte dans la base.
    """
    conn = sqlite3.connect(ALERTS_DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO alerts (timestamp, src_ip, dst_ip, alert_type,
severity, details)
        VALUES (?, ?, ?, ?, ?, ?);
        """,
        (timestamp, src_ip, dst_ip, alert_type, severity, details)
    )
    conn.commit()
    conn.close()