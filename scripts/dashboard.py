import json
import os
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Audit SOC CYBERCORP — Dashboard",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Audit de l'efficacité globale d'un SOC — CYBERCORP")
st.caption("Évaluation de la couverture MITRE ATT&CK et de la chaîne Collecte → Corrélation → Détection → Investigation (OTRF Security-Datasets)")

# Verification des fichiers de resultats
required_files = [
    "results/metrics_summary.json",
    "results/mitre_mapping.csv",
    "results/alerts.csv",
    "results/correlated_incidents.csv",
    "results/investigation_timeline.csv",
]
if not all(os.path.exists(f) for f in required_files):
    st.error("Certains fichiers de résultats sont manquants. Exécutez d'abord le pipeline complet dans scripts/.")
    st.stop()

with open("results/metrics_summary.json", "r", encoding="utf-8") as f:
    metrics = json.load(f)

df_map = pd.read_csv("results/mitre_mapping.csv")
df_alerts = pd.read_csv("results/alerts.csv")
df_inc = pd.read_csv("results/correlated_incidents.csv")
df_time = pd.read_csv("results/investigation_timeline.csv")

# Barre laterale : Source OTRF & Filtres
st.sidebar.header("📂 Sources & Périmètre")
st.sidebar.markdown("**Dépôt OTRF :** [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets)")
if os.path.exists("data/dataset_sources.json"):
    with open("data/dataset_sources.json", "r", encoding="utf-8") as f:
        src_data = json.load(f)
    for ds in src_data.get("datasets", []):
        st.sidebar.info(f"**{ds['scenario']}**\n\n`{ds['otrf_path']}`")

# KPI principaux en haut de page
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Scénarios détectés", f"{metrics['taux_detection_scenarios_pct']} %", "3 / 3 attaques")
col2.metric("Couverture MITRE", f"{metrics['couverture_mitre_perimetre_pct']} %", f"{metrics['techniques_detectees']}/{metrics['techniques_perimetre_total']} techniques")
col3.metric("Détection sur logs", f"{metrics['taux_detection_techniques_presentes_pct']} %", f"{metrics['techniques_detectees']}/{metrics['techniques_presentes_logs']} présentes")
col4.metric("Angles morts", f"{metrics['angles_morts_total']}", f"{metrics['angles_morts_collecte']} collecte | {metrics['angles_morts_detection']} détection")
col5.metric("Réduction du bruit", "-87,5 %", f"{metrics['alertes_unitaires_total']} alertes → {metrics['incidents_correles_total']} incidents")

st.divider()

# 4 Onglets correspondant a la chaine SOC
tab1, tab2, tab3, tab4 = st.tabs([
    "📊 1. Synthèse & Graphiques",
    "🎯 2. Cartographie MITRE & Angles Morts",
    "🚨 3. Détection & Corrélation",
    "🕵️ 4. Investigation (Kill Chain)",
])

with tab1:
    st.subheader("Visualisation globale de l'efficacité SOC")
    c1, c2 = st.columns(2)
    if os.path.exists("results/chart_mitre_coverage.png"):
        c1.image("results/chart_mitre_coverage.png", caption="Couverture MITRE ATT&CK par tactique et qualité des alertes", use_container_width=True)
    if os.path.exists("results/chart_attck_heatmap.png"):
        c2.image("results/chart_attck_heatmap.png", caption="Heatmap MITRE ATT&CK simplifiée", use_container_width=True)
    if os.path.exists("results/chart_attack_timeline.png"):
        st.image("results/chart_attack_timeline.png", caption="Chronologie d'investigation SOC (Extrait Kill Chain)", use_container_width=True)

with tab2:
    st.subheader("Matrice des 13 techniques auditées et identification des 6 angles morts")
    filtre_statut = st.multiselect(
        "Filtrer par statut :",
        options=df_map["Statut"].unique().tolist(),
        default=df_map["Statut"].unique().tolist(),
    )
    df_map_filtered = df_map[df_map["Statut"].isin(filtre_statut)]

    def color_statut(val):
        if val == "Detectee":
            return "background-color: #d4efdf; color: #145a32; font-weight: bold;"
        elif "regle manquante" in val:
            return "background-color: #fcf3cf; color: #7d6608; font-weight: bold;"
        return "background-color: #fadbd8; color: #78281f; font-weight: bold;"

    st.dataframe(df_map_filtered.style.map(color_statut, subset=["Statut"]), use_container_width=True, hide_index=True)

with tab3:
    st.subheader("Incidents corrélés finaux (0 faux positif corrélé)")
    st.dataframe(df_inc, use_container_width=True, hide_index=True)

    st.subheader(f"Journal des alertes unitaires ({len(df_alerts)} alertes générées)")
    filtre_level = st.multiselect(
        "Filtrer par sévérité :",
        options=df_alerts["Level"].unique().tolist(),
        default=df_alerts["Level"].unique().tolist(),
    )
    st.dataframe(df_alerts[df_alerts["Level"].isin(filtre_level)], use_container_width=True, hide_index=True)

with tab4:
    st.subheader("Reconstruction chronologique de l'attaque (Kill Chain)")
    hosts = ["Tous les hôtes"] + sorted(df_time["Hostname"].dropna().unique().tolist())
    choix_host = st.selectbox("Filtrer par machine compromise :", hosts)
    df_time_view = df_time if choix_host == "Tous les hôtes" else df_time[df_time["Hostname"] == choix_host]
    st.dataframe(df_time_view, use_container_width=True, hide_index=True)