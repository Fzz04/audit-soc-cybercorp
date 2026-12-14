# Audit de l'efficacité globale d'un SOC — Cas CYBERCORP

Évaluation technique de la couverture **MITRE ATT&CK** et de la performance de bout en bout de la chaîne opérationnelle **Collecte → Corrélation → Détection → Investigation** par rejeu de télémétrie d'attaque réelle, accompagnée d'un **tableau de bord interactif Streamlit**.

---

## 1. Source des jeux de données (OTRF Security-Datasets)

Les journaux d'audit proviennent du dépôt officiel **OTRF Security-Datasets** :
- **Dépôt GitHub officiel :** https://github.com/OTRF/Security-Datasets (branche master)
- **Manifeste de traçabilité :** data/dataset_sources.json

| Scénario d'attaque | Chemin exact dans le dépôt OTRF (master) | Techniques MITRE ATT&CK |
| :--- | :--- | :--- |
| **S1 — Exécution initiale (VBS / PowerShell)** | datasets/atomic/windows/execution/host/empire_launcher_vbs.zip | T1059.005, T1059.001, T1027, T1033 |
| **S2 — Accès aux identifiants (LSASS / Mimikatz)** | datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip | T1003.001 |
| **S3 — Mouvement latéral (PsExec / DCERPC)** | datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip | T1569.002, T1021.002 |

---

## 2. Architecture du projet

- data/ : Journaux JSON OTRF (12 441 événements) et manifeste dataset_sources.json
- rules/ : 7 règles de détection YAML mappées sur MITRE ATT&CK
- scripts/ : Pipeline Python (collecte, détection, corrélation, investigation, KPI) + dashboard.py
- results/ : Sorties CSV/JSON (alertes, incidents, timeline, mapping) et 3 graphiques PNG
- report/ : Livrables d'audit (Rapport PDF/DOCX, support de soutenance)
- requirements.txt : Dépendances Python
- README.md : Documentation complète du projet

---

## 3. Résultats clés de l'audit

- **Couverture MITRE ATT&CK globale :** 53,8 % (7 techniques détectées sur 13 auditées)
- **Taux de détection sur télémétrie collectée :** 70,0 % (7 techniques détectées sur 10 présentes dans les logs)
- **Détection des scénarios d'attaque :** 100,0 % (3/3 scénarios détectés)
- **Angles morts identifiés :** 6 (AC-1 à AC-3 pour défauts de collecte ; AD-1 à AD-3 pour défauts de détection)
- **Efficacité de la corrélation :** Regroupement multi-signaux par hôte réduisant 24 alertes unitaires à 4 incidents corrélés (0 faux positif corrélé)

---

## 4. Installation, exécution du pipeline et lancement du Dashboard GUI

1. Cloner le dépôt et activer l'environnement virtuel :
   git clone https://github.com/Fzz04/audit-soc-cybercorp.git
   cd audit-soc-cybercorp
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt

2. Exécuter l'intégralité de la chaîne d'audit SOC (CLI) :
   python scripts/download_datasets.py
   python scripts/explore_logs.py
   python scripts/run_detection.py
   python scripts/run_correlation.py
   python scripts/investigate_attack.py
   python scripts/mitre_mapping.py
   python scripts/measure_effectiveness.py

3. Lancer l'interface graphique interactive (Dashboard Streamlit) :
   streamlit run scripts/dashboard.py

---

**Auteure :** ZAYD Fatema Zahra — Cycle d'Ingénieur IIR (EMSI)
