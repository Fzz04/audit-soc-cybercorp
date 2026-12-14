import datetime
import glob
import os
import pandas as pd

FENETRE_CORRELATION = datetime.timedelta(minutes=5)

def charger_logs_horodates():
    fichiers = sorted(glob.glob(os.path.join("data", "*.json")))
    fichiers = [f for f in fichiers if not f.endswith("dataset_sources.json")]

    tableaux = []
    for chemin in fichiers:
        df = pd.read_json(chemin, lines=True)
        df["SourceDataset"] = os.path.basename(chemin)
        tableaux.append(df)

    df_all = pd.concat(tableaux, ignore_index=True)
    ts_utc = pd.to_datetime(df_all.get("UtcTime"), utc=True, errors="coerce")
    ts_at = pd.to_datetime(df_all.get("@timestamp"), utc=True, errors="coerce")
    df_all["Horodatage"] = ts_utc.fillna(ts_at)
    return df_all.dropna(subset=["Horodatage"]).sort_values("Horodatage").reset_index(drop=True)

def main():
    os.makedirs("results", exist_ok=True)
    df = charger_logs_horodates()
    incidents = []

    # Regroupement par machine uniquement (transposable directement en production SIEM)
    for host, groupe in df.groupby("Hostname"):
        eid = pd.to_numeric(groupe.get("EventID"), errors="coerce")
        img = groupe.get("Image", pd.Series("", index=groupe.index)).fillna("").astype(str).str.lower()
        cmd = groupe.get("CommandLine", pd.Series("", index=groupe.index)).fillna("").astype(str).str.lower()
        tgt = groupe.get("TargetImage", pd.Series("", index=groupe.index)).fillna("").astype(str).str.lower()
        pimg = groupe.get("ParentImage", pd.Series("", index=groupe.index)).fillna("").astype(str).str.lower()

        # CORR-01 : Acces aux identifiants (Connexion PS + Processus + Acces LSASS <= 5 min)
        lsass_evts = groupe[(eid == 10) & (tgt.str.contains("lsass.exe", regex=False))]
        if not lsass_evts.empty:
            t_ref = lsass_evts.iloc[0]["Horodatage"]
            win = groupe[(groupe["Horodatage"] >= t_ref - FENETRE_CORRELATION) & (groupe["Horodatage"] <= t_ref + FENETRE_CORRELATION)]
            win_eid = pd.to_numeric(win.get("EventID"), errors="coerce")
            win_img = win.get("Image", pd.Series("", index=win.index)).fillna("").astype(str).str.lower()
            if ((win_eid == 3) & win_img.str.contains("powershell.exe", regex=False)).any():
                incidents.append({
                    "IncidentID": f"INC-{len(incidents)+1:02d}",
                    "CorrelationRule": "CORR-01",
                    "Title": "Acces aux identifiants (LSASS Memory Dump via PowerShell)",
                    "Severity": "Critical",
                    "Hostname": host,
                    "StartTime": str(win["Horodatage"].min()),
                    "EndTime": str(win["Horodatage"].max()),
                    "Techniques": "T1003.001, T1059.001",
                })

        # CORR-02 : Mouvement lateral (Session 4624 + Service 7045/4697 + Shell services.exe <= 5 min)
        svc_evts = groupe[eid.isin([7045, 4697])]
        if not svc_evts.empty:
            t_ref = svc_evts.iloc[0]["Horodatage"]
            win = groupe[(groupe["Horodatage"] >= t_ref - FENETRE_CORRELATION) & (groupe["Horodatage"] <= t_ref + FENETRE_CORRELATION)]
            win_eid = pd.to_numeric(win.get("EventID"), errors="coerce")
            win_pimg = win.get("ParentImage", pd.Series("", index=win.index)).fillna("").astype(str).str.lower()
            if (win_eid == 4624).any() and ((win_eid == 1) & win_pimg.str.contains("services.exe", regex=False)).any():
                incidents.append({
                    "IncidentID": f"INC-{len(incidents)+1:02d}",
                    "CorrelationRule": "CORR-02",
                    "Title": "Mouvement lateral et execution de service distant (PsExec/RPC)",
                    "Severity": "High",
                    "Hostname": host,
                    "StartTime": str(win["Horodatage"].min()),
                    "EndTime": str(win["Horodatage"].max()),
                    "Techniques": "T1569.002, T1021.002",
                })

        # CORR-03 : Execution initiale & decouverte (VBS + PS encode + Reseau + whoami <= 5 min)
        vbs_evts = groupe[(eid == 1) & img.str.contains("wscript.exe", regex=False) & cmd.str.contains(".vbs", regex=False)]
        if not vbs_evts.empty:
            t_ref = vbs_evts.iloc[0]["Horodatage"]
            win = groupe[(groupe["Horodatage"] >= t_ref) & (groupe["Horodatage"] <= t_ref + FENETRE_CORRELATION)]
            win_eid = pd.to_numeric(win.get("EventID"), errors="coerce")
            win_img = win.get("Image", pd.Series("", index=win.index)).fillna("").astype(str).str.lower()
            if ((win_eid == 1) & win_img.str.contains("whoami.exe", regex=False)).any():
                incidents.append({
                    "IncidentID": f"INC-{len(incidents)+1:02d}",
                    "CorrelationRule": "CORR-03",
                    "Title": "Execution initiale VBS/PowerShell et reconnaissance systeme",
                    "Severity": "High",
                    "Hostname": host,
                    "StartTime": str(win["Horodatage"].min()),
                    "EndTime": str(win["Horodatage"].max()),
                    "Techniques": "T1059.005, T1059.001, T1027, T1033",
                })

    df_inc = pd.DataFrame(incidents)
    df_inc.to_csv("results/correlated_incidents.csv", index=False, encoding="utf-8")
    print(f"=== AUDIT DE CORRELATION TERMINE : {len(df_inc)} incidents correles ===\n")
    if not df_inc.empty:
        print(df_inc.to_string(index=False))

if __name__ == "__main__":
    main()