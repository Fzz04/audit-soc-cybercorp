import os
import pandas as pd

def main():
    if not os.path.exists("results/alerts.csv"):
        print("[!] alerts.csv introuvable. Lancez d'abord run_detection.py.")
        return

    df_alerts = pd.read_csv("results/alerts.csv")
    df_alerts["Timestamp_UTC"] = pd.to_datetime(df_alerts["Timestamp"], utc=True, errors="coerce")
    df_timeline = df_alerts.sort_values(["SourceDataset", "Timestamp_UTC"]).copy()
    df_timeline.insert(0, "Step", range(1, len(df_timeline) + 1))

    cols = ["Step", "Timestamp", "Hostname", "SourceDataset", "Tactic", "TechniqueID", "RuleID", "RuleTitle", "Level", "Process"]
    df_timeline[cols].to_csv("results/investigation_timeline.csv", index=False, encoding="utf-8")

    print("=== CHRONOLOGIE D'INVESTIGATION GENEREE (results/investigation_timeline.csv) ===\n")
    print(df_timeline[["Step", "Timestamp", "Hostname", "TechniqueID", "RuleTitle"]].head(15).to_string(index=False))

if __name__ == "__main__":
    main()