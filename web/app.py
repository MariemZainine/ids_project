from flask import Flask, render_template
import sqlite3
import os
from config import DB_PATH

# Correction : chemin absolu pour templates
app = Flask(__name__, template_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "template"))

@app.route("/")
def index():
    # Connexion à la base SQLite
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT timestamp, src_ip, alert_type, severity FROM alerts ORDER BY id DESC")
    alerts = c.fetchall()
    conn.close()

    # Affiche les alertes dans le template
    return render_template("index.html", alerts=alerts)

if __name__ == "__main__":
    # Flask écoute sur toutes les interfaces pour être accessible depuis Kali ou PC hôte
    app.run(host="0.0.0.0", port=5000, debug=True)
