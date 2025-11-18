# models/train_model.py
"""
Script d'entraînement d'un modèle simple d'IsolationForest
à partir d'un CSV de features.
Ce fichier est optionnel mais montre comment générer model.pkl.
"""

import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import os

DATA_CSV = "models/training_data.csv"
MODEL_PATH = "models/model.pkl"


def main():
    if not os.path.exists(DATA_CSV):
        print(f"[!] Fichier {DATA_CSV} introuvable. Crée un dataset avec colonnes: packet_count,ports_count,syn_count")
        return

    df = pd.read_csv(DATA_CSV)

    # On s'assure que les colonnes existent
    for col in ("packet_count", "ports_count", "syn_count"):
        if col not in df.columns:
            print(f"[!] Colonne manquante: {col}")
            return

    X = df[["packet_count", "ports_count", "syn_count"]].values

    print("[+] Entraînement du modèle IsolationForest...")
    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(X)

    joblib.dump(model, MODEL_PATH)
    print(f"[+] Modèle sauvegardé dans {MODEL_PATH}")


if __name__ == "__main__":
    main()
