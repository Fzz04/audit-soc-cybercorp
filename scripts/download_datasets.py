import io
import json
import os
import zipfile
import requests

REPO_OTRF_URL = "https://github.com/OTRF/Security-Datasets"
RAW_BASE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master"

DATASETS_OTRF = [
    {
        "scenario": "S1 - Execution initiale (VBS / PowerShell)",
        "mitre_techniques": ["T1059.005", "T1059.001", "T1027", "T1033"],
        "otrf_repo_path": "datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
        "url": f"{RAW_BASE_URL}/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
    },
    {
        "scenario": "S2 - Acces aux identifiants (LSASS / Mimikatz)",
        "mitre_techniques": ["T1003.001"],
        "otrf_repo_path": "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
        "url": f"{RAW_BASE_URL}/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
    },
    {
        "scenario": "S3 - Mouvement lateral (PsExec / DCERPC)",
        "mitre_techniques": ["T1569.002", "T1021.002"],
        "otrf_repo_path": "datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip",
        "url": f"{RAW_BASE_URL}/datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip",
    },
]

def main():
    os.makedirs("data", exist_ok=True)
    manifest = {
        "repository": REPO_OTRF_URL,
        "branch": "master",
        "datasets": [],
    }

    for item in DATASETS_OTRF:
        print(f"[+] Telechargement depuis OTRF : {item['otrf_repo_path']}")
        resp = requests.get(item["url"], timeout=60)
        resp.raise_for_status()

        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            for member in zf.namelist():
                if member.endswith(".json"):
                    zf.extract(member, "data")
                    local_path = os.path.join("data", member)
                    print(f"    -> Extrait : {local_path}")
                    manifest["datasets"].append({
                        "scenario": item["scenario"],
                        "otrf_repository": REPO_OTRF_URL,
                        "otrf_path": item["otrf_repo_path"],
                        "raw_url": item["url"],
                        "local_file": local_path.replace("\\", "/"),
                        "mitre_techniques": item["mitre_techniques"],
                    })

    with open("data/dataset_sources.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
    print("\n[OK] Manifeste des sources OTRF enregistre dans data/dataset_sources.json")

if __name__ == "__main__":
    main()