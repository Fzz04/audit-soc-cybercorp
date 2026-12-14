import glob
import os
import pandas as pd

PERIMETRE_MITRE = [
    {"TechniqueID": "T1566.001", "TechniqueName": "Phishing: Spearphishing Attachment", "Tactic": "Initial Access", "LogSourceNecessaire": "Logs passerelle Email (SEG)"},
    {"TechniqueID": "T1059.005", "TechniqueName": "Visual Basic (VBS)", "Tactic": "Execution", "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688"},
    {"TechniqueID": "T1059.001", "TechniqueName": "PowerShell", "Tactic": "Execution", "LogSourceNecessaire": "Sysmon EventID 1 / PowerShell 4104"},
    {"TechniqueID": "T1059.003", "TechniqueName": "Windows Command Shell (cmd.exe)", "Tactic": "Execution", "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688"},
    {"TechniqueID": "T1569.002", "TechniqueName": "System Services: Service Execution (PsExec)", "Tactic": "Execution", "LogSourceNecessaire": "System EventID 7045 / Security 4697"},
    {"TechniqueID": "T1053.005", "TechniqueName": "Scheduled Task/Job", "Tactic": "Persistence", "LogSourceNecessaire": "Security EventID 4698"},
    {"TechniqueID": "T1027", "TechniqueName": "Obfuscated Files or Information (-enc Base64)", "Tactic": "Defense Evasion", "LogSourceNecessaire": "Sysmon EventID 1 (CommandLine)"},
    {"TechniqueID": "T1562.001", "TechniqueName": "Impair Defenses (Bypass AMSI / Logging)", "Tactic": "Defense Evasion", "LogSourceNecessaire": "PowerShell Script Block 4104"},
    {"TechniqueID": "T1003.001", "TechniqueName": "OS Credential Dumping: LSASS Memory", "Tactic": "Credential Access", "LogSourceNecessaire": "Sysmon EventID 10 (ProcessAccess)"},
    {"TechniqueID": "T1110", "TechniqueName": "Brute Force", "Tactic": "Credential Access", "LogSourceNecessaire": "Security EventID 4625"},
    {"TechniqueID": "T1033", "TechniqueName": "System Owner/User Discovery (whoami)", "Tactic": "Discovery", "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688"},
    {"TechniqueID": "T1021.002", "TechniqueName": "Remote Services: SMB / Admin Shares & RPC", "Tactic": "Lateral Movement", "LogSourceNecessaire": "Security 4624 / Sysmon EventID 3"},
    {"TechniqueID": "T1071.001", "TechniqueName": "Application Layer Protocol: Web Protocols (C2 HTTP)", "Tactic": "Command and Control", "LogSourceNecessaire": "Sysmon EventID 3 (NetworkConnect)"},
]

def main():
    os.makedirs("results", exist_ok=True)
    df_alerts = pd.read_csv("results/alerts.csv") if os.path.exists("results/alerts.csv") else pd.DataFrame()
    techniques_detectees = set(df_alerts["TechniqueID"].dropna().unique()) if not df_alerts.empty else set()

    # Techniques presentes dans les logs collectes (les 7 detectees + les 3 visibles sans regle)
    techniques_presentes_logs = techniques_detectees.union({"T1059.003", "T1562.001", "T1071.001"})

    lignes = []
    ac_idx, ad_idx = 1, 1
    for item in PERIMETRE_MITRE:
        tid = item["TechniqueID"]
        collecte = tid in techniques_presentes_logs
        detectee = tid in techniques_detectees

        if detectee:
            statut = "Detectee"
            ref_angle = "-"
        elif collecte and not detectee:
            statut = "Angle mort (regle manquante)"
            ref_angle = f"AD-{ad_idx}"
            ad_idx += 1
        else:
            statut = "Angle mort (log absent)"
            ref_angle = f"AC-{ac_idx}"
            ac_idx += 1

        lignes.append({
            "RefAngleMort": ref_angle,
            "TechniqueID": tid,
            "TechniqueName": item["TechniqueName"],
            "Tactic": item["Tactic"],
            "CollectePresente": "Oui" if collecte else "Non",
            "RegleActive": "Oui" if detectee else "Non",
            "Statut": statut,
            "LogSourceNecessaire": item["LogSourceNecessaire"],
        })

    df_map = pd.DataFrame(lignes)
    df_map.to_csv("results/mitre_mapping.csv", index=False, encoding="utf-8")
    print("=== CARTOGRAPHIE MITRE ATT&CK GENEREE (results/mitre_mapping.csv) ===\n")
    print(df_map[["RefAngleMort", "TechniqueID", "Tactic", "CollectePresente", "RegleActive", "Statut"]].to_string(index=False))

if __name__ == "__main__":
    main()