import glob
import os
import pandas as pd
import yaml

def evaluer_regle(df, regle):
    sel = regle.get("detection", {}).get("selection", {})
    masque = pd.Series(True, index=df.index)

    for cle, valeur in sel.items():
        if cle == "EventID" and "EventID" in df.columns:
            masque &= pd.to_numeric(df["EventID"], errors="coerce") == int(valeur)
        elif cle == "EventID_in" and "EventID" in df.columns:
            masque &= pd.to_numeric(df["EventID"], errors="coerce").isin([int(v) for v in valeur])
        elif cle == "DestinationPort_in" and "DestinationPort" in df.columns:
            masque &= pd.to_numeric(df["DestinationPort"], errors="coerce").isin([int(v) for v in valeur])
        elif cle.endswith("_contains"):
            col = cle.replace("_contains", "")
            if col in df.columns:
                masque &= df[col].fillna("").astype(str).str.lower().str.contains(str(valeur).lower(), regex=False)
            else:
                return df.iloc[0:0]
        elif cle.endswith("_contains_any"):
            col = cle.replace("_contains_any", "")
            if col in df.columns:
                sub = pd.Series(False, index=df.index)
                for item in valeur:
                    sub |= df[col].fillna("").astype(str).str.lower().str.contains(str(item).lower(), regex=False)
                masque &= sub
            else:
                return df.iloc[0:0]
    return df[masque]

def main():
    os.makedirs("results", exist_ok=True)
    fichiers_logs = sorted(glob.glob(os.path.join("data", "*.json")))
    fichiers_logs = [f for f in fichiers_logs if not f.endswith("dataset_sources.json")]

    tableaux = []
    for chemin in fichiers_logs:
        df = pd.read_json(chemin, lines=True)
        df["SourceDataset"] = os.path.basename(chemin)
        tableaux.append(df)
    df_logs = pd.concat(tableaux, ignore_index=True)

    fichiers_regles = sorted(glob.glob(os.path.join("rules", "*.yml")))
    alertes = []

    for f_regle in fichiers_regles:
        with open(f_regle, "r", encoding="utf-8") as f:
            regle = yaml.safe_load(f)
        matches = evaluer_regle(df_logs, regle)
        mitre = regle.get("mitre_attack", {})
        for _, row in matches.iterrows():
            ts = row.get("UtcTime") if pd.notna(row.get("UtcTime")) else row.get("@timestamp", "")
            alertes.append({
                "RuleID": regle.get("id"),
                "RuleTitle": regle.get("title"),
                "Level": regle.get("level"),
                "Tactic": mitre.get("tactic"),
                "TechniqueID": mitre.get("technique_id"),
                "Timestamp": ts,
                "Hostname": row.get("Hostname", "UNKNOWN"),
                "SourceDataset": row.get("SourceDataset"),
                "Process": row.get("Image", row.get("TargetImage", "N/A")),
            })

    df_alertes = pd.DataFrame(alertes)
    df_alertes.to_csv("results/alerts.csv", index=False, encoding="utf-8")
    print(f"=== AUDIT DE DETECTION TERMINE : {len(df_alertes)} alertes generees ===\n")
    if not df_alertes.empty:
        print(df_alertes.groupby(["RuleID", "RuleTitle", "Level", "TechniqueID"]).size().reset_index(name="Count").to_string(index=False))

if __name__ == "__main__":
    main()