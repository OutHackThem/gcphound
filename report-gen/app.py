#!/usr/bin/env python3

#Simple Streamlit dashboard for GCP findings CSV files.
#Functional but instructions not posted yet. 

from pathlib import Path
from typing import List

import pandas as pd
import plotly.express as px
import streamlit as st

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


def category_from_filename(csv_path: Path) -> str:
    parts = csv_path.stem.split("_")
    if not parts:
        return "UNKNOWN"
    if parts[0].lower() == "cloud" and len(parts) > 1:
        return f"{parts[0]}_{parts[1]}".upper()
    return parts[0].upper()


def load_findings(findings_dir: Path) -> pd.DataFrame:
    csv_files = sorted(findings_dir.glob("*.csv"))
    if not csv_files:
        return pd.DataFrame()

    frames: List[pd.DataFrame] = []
    for csv_file in csv_files:
        try:
            frame = pd.read_csv(csv_file)
            frame["source_file"] = csv_file.name
            frame["category"] = category_from_filename(csv_file)
            frames.append(frame)
        except Exception as error:
            st.warning(f"Could not read {csv_file.name}: {error}")

    if not frames:
        return pd.DataFrame()

    data = pd.concat(frames, ignore_index=True)
    if "severity" not in data.columns:
        data["severity"] = "UNKNOWN"

    data["severity"] = (
        data["severity"].fillna("UNKNOWN").astype(str).str.strip().str.upper()
    )
    return data


def apply_filters(data: pd.DataFrame) -> pd.DataFrame:
    st.sidebar.header("Filters")

    severities = sorted(data["severity"].dropna().unique(), key=lambda x: SEVERITY_ORDER.index(x) if x in SEVERITY_ORDER else 999)
    categories = sorted(data["category"].dropna().unique())
    projects = sorted(data["project"].dropna().unique()) if "project" in data.columns else []

    selected_severities = st.sidebar.multiselect("Severity", severities, default=severities)
    selected_categories = st.sidebar.multiselect("Category", categories, default=categories)
    selected_projects = st.sidebar.multiselect("Project", projects, default=projects)
    search_text = st.sidebar.text_input("Search (test ID/name/resource)").strip().lower()

    filtered = data.copy()
    if selected_severities:
        filtered = filtered[filtered["severity"].isin(selected_severities)]
    if selected_categories:
        filtered = filtered[filtered["category"].isin(selected_categories)]
    if selected_projects and "project" in filtered.columns:
        filtered = filtered[filtered["project"].isin(selected_projects)]

    if search_text:
        search_columns = [col for col in ["test_id", "test_name", "resource", "issue"] if col in filtered.columns]
        if search_columns:
            mask = pd.Series(False, index=filtered.index)
            for col in search_columns:
                mask = mask | filtered[col].fillna("").astype(str).str.lower().str.contains(search_text)
            filtered = filtered[mask]

    return filtered


def render_kpis(data: pd.DataFrame) -> None:
    total = len(data)
    critical = int((data["severity"] == "CRITICAL").sum())
    high = int((data["severity"] == "HIGH").sum())
    medium = int((data["severity"] == "MEDIUM").sum())
    low = int((data["severity"] == "LOW").sum())

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total", total)
    c2.metric("Critical", critical)
    c3.metric("High", high)
    c4.metric("Medium", medium)
    c5.metric("Low", low)


def render_charts(data: pd.DataFrame) -> None:
    left, right = st.columns(2)

    severity_counts = (
        data["severity"].value_counts().rename_axis("severity").reset_index(name="count")
    )
    severity_counts["severity"] = pd.Categorical(
        severity_counts["severity"], categories=SEVERITY_ORDER, ordered=True
    )
    severity_counts = severity_counts.sort_values("severity")

    with left:
        st.subheader("Findings by Severity")
        fig = px.bar(
            severity_counts,
            x="severity",
            y="count",
            color="severity",
            color_discrete_map={
                "CRITICAL": "#b91c1c",
                "HIGH": "#ea580c",
                "MEDIUM": "#d97706",
                "LOW": "#2563eb",
                "INFO": "#0891b2",
                "UNKNOWN": "#6b7280",
            },
        )
        fig.update_layout(showlegend=False, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Top 10 Test IDs")
        if "test_id" in data.columns:
            top_tests = data["test_id"].fillna("UNKNOWN").value_counts().head(10)
            top_df = top_tests.rename_axis("test_id").reset_index(name="count")
            fig2 = px.bar(top_df, x="count", y="test_id", orientation="h")
            fig2.update_layout(margin=dict(l=10, r=10, t=10, b=10), yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig2, use_container_width=True)
        else:
            st.info("No test_id column found.")

    st.subheader("Category x Severity")
    heat = (
        data.groupby(["category", "severity"]).size().reset_index(name="count")
        if not data.empty
        else pd.DataFrame(columns=["category", "severity", "count"])
    )
    if not heat.empty:
        heat["severity"] = pd.Categorical(heat["severity"], categories=SEVERITY_ORDER, ordered=True)
        heat = heat.sort_values(["category", "severity"])
        fig3 = px.density_heatmap(
            heat,
            x="severity",
            y="category",
            z="count",
            color_continuous_scale="YlOrRd",
        )
        fig3.update_layout(margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig3, use_container_width=True)


def render_table(data: pd.DataFrame) -> None:
    st.subheader("Findings Table")

    preferred_columns = [
        "scan_time",
        "category",
        "severity",
        "test_id",
        "test_name",
        "project",
        "resource",
        "issue",
        "risk_reason",
        "source_file",
    ]
    visible_columns = [col for col in preferred_columns if col in data.columns]

    show_all = st.checkbox("Show all columns", value=False)
    table_data = data if show_all else data[visible_columns]

    st.dataframe(table_data, use_container_width=True, height=420)

    csv_data = table_data.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered results (CSV)",
        data=csv_data,
        file_name="filtered_findings.csv",
        mime="text/csv",
    )


def main() -> None:
    st.set_page_config(
        page_title="GCP Findings Dashboard",
        page_icon=":bar_chart:",
        layout="wide",
    )

    st.title("GCP Security Findings Dashboard")
    st.caption("Data source: CSV files from the findings folder")

    default_findings = (Path(__file__).resolve().parent.parent / "findings").resolve()
    findings_path_input = st.sidebar.text_input("Findings folder path", str(default_findings))
    findings_dir = Path(findings_path_input)

    if not findings_dir.exists() or not findings_dir.is_dir():
        st.error(f"Folder not found: {findings_dir}")
        return

    data = load_findings(findings_dir)
    if data.empty:
        st.warning("No CSV findings were loaded.")
        return

    filtered = apply_filters(data)

    st.markdown("---")
    render_kpis(filtered)
    st.markdown("---")
    render_charts(filtered)
    st.markdown("---")
    render_table(filtered)


if __name__ == "__main__":
    main()
