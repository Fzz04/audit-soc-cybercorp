import glob
import json
import os
import pandas as pd

def main():
    fichiers = sorted(glob.glob(os.path.join("data", "*.json")))
    fichiers = [f for f in fichiers if not f.endswith("dataset_sources.json")]

    if not fichiers:
        print("[!] Aucun fichier JSON trouve dans data/. Lancez d'abord download_datasets.py.")
        return

    print("=== AUDIT DE LA COLLECTE (OTRF SECURITY-DATASETS) ===\n")
    total_events = 0
    for chemin in fichiers:
        df = pd.read_json(chemin, lines=True)
        total_events += len(df)
        print(f"Fichier : {os.path.basename(chemin)} | Evenements : {len(df)}")
        if "Channel" in df.columns and "EventID" in df.columns:
            top_events = df.groupby(["Channel", "EventID"]).size().reset_index(name="Count")
            print(top_events.to_string(index=False))
        print("-" * 60)

    print(f"\nTotal global d'evenements collectes : {total_events}")

if __name__ == "__main__":
    main()