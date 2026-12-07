"""
PhishGuard AI - Cybersecurity URL Threat Analysis Dashboard
------------------------------------------------------------
A beginner-friendly, transparent URL phishing detection prototype built with
Streamlit, rule-based lexical analysis, Scikit-learn ML, SQLite, Plotly, and fpdf2.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from database import (
    clear_scan_history,
    get_scan_by_id,
    get_scan_history,
    get_scan_stats,
    init_db,
    save_scan,
)
from detector import (
    LIMITATIONS_SUMMARY,
    SAMPLE_DEMO_URLS,
    ScanResult,
    analyze_url,
)
from ml_model import (
    DEFAULT_DATASET_PATH,
    MLResult,
    load_model_and_metadata,
    predict_url_ml,
    train_and_save_model,
)
from report import generate_pdf_report

BASE_DIR = Path(__file__).resolve().parent
LOGO_PATH = BASE_DIR / "assets" / "shield_logo.svg"

RISK_COLORS = {
    "Low": "#10B981",
    "Medium": "#F59E0B",
    "High": "#EF4444",
}

RISK_BADGE_COLORS = {
    "Low": "green",
    "Medium": "orange",
    "High": "red",
}

RISK_ICONS = {
    "Low": ":material/verified_user:",
    "Medium": ":material/warning:",
    "High": ":material/gpp_bad:",
}

NAV_PAGES = [
    "Dashboard Overview",
    "URL Scanner",
    "Scan History",
    "ML Insights & Demos",
    "Security & Limitations",
]

st.set_page_config(
    page_title="PhishGuard AI | URL Phishing & Risk Analyzer",
    page_icon=str(LOGO_PATH) if LOGO_PATH.exists() else ":shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

init_db()


@st.cache_resource
def get_cached_ml_artifacts() -> tuple[Any, dict[str, Any]]:
    """Load or train the Scikit-learn model once per server process."""
    return load_model_and_metadata()


@st.cache_data(ttl=120)
def load_dataset_preview() -> pd.DataFrame:
    """Load the labelled starter dataset for display in ML Insights."""
    if DEFAULT_DATASET_PATH.exists():
        return pd.read_csv(DEFAULT_DATASET_PATH)
    return pd.DataFrame(columns=["url", "label", "category"])


def _init_session_state() -> None:
    st.session_state.setdefault("nav_page", "Dashboard Overview")
    st.session_state.setdefault("scanner_url_input", "")
    st.session_state.setdefault("last_scan_payload", None)


def _navigate_to(page_name: str) -> None:
    """Callback to switch pages before sidebar radio instantiates."""
    st.session_state["nav_page"] = page_name


def _run_demo_callback(demo_url: str, switch_to_scanner: bool = False) -> None:
    """Callback to prefill and scan a demonstration URL before widgets render."""
    st.session_state["scanner_url_input"] = demo_url
    st.session_state["last_scan_payload"] = _run_full_scan(demo_url)
    if switch_to_scanner:
        st.session_state["nav_page"] = "URL Scanner"


def _risk_gauge_figure(score: int, risk_level: str) -> go.Figure:
    """Create a dark-themed Plotly risk gauge indicator (0-100)."""
    bar_color = RISK_COLORS.get(risk_level, "#38BDF8")
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 32, "color": "#F8FAFC"}},
            title={
                "text": f"Risk Classification: {risk_level}",
                "font": {"size": 15, "color": "#CBD5E1"},
            },
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#64748B"},
                "bar": {"color": bar_color, "thickness": 0.72},
                "bgcolor": "#0B1426",
                "borderwidth": 1,
                "bordercolor": "#1E3A5F",
                "steps": [
                    {"range": [0, 29], "color": "rgba(16, 185, 129, 0.18)"},
                    {"range": [30, 59], "color": "rgba(245, 158, 11, 0.18)"},
                    {"range": [60, 100], "color": "rgba(239, 68, 68, 0.20)"},
                ],
                "threshold": {
                    "line": {"color": "#F8FAFC", "width": 2},
                    "thickness": 0.75,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        height=240,
        margin=dict(l=20, r=20, t=45, b=15),
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#E2E8F0"},
    )
    return fig


def _run_full_scan(raw_url: str) -> dict[str, Any]:
    """
    Execute both static detection engines, persist valid scans to SQLite,
    and return a combined structured payload.
    """
    rule_res: ScanResult = analyze_url(raw_url)
    if not rule_res.is_valid:
        return {"is_valid": False, "error_message": rule_res.error_message}

    ml_res: MLResult = predict_url_ml(rule_res.url)
    scan_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reason_dicts = [asdict(r) for r in rule_res.reasons]

    scan_id = save_scan(
        url=rule_res.url,
        defanged_url=rule_res.defanged_url,
        detection_method=rule_res.detection_method,
        risk_score=rule_res.risk_score,
        risk_level=rule_res.risk_level,
        reasons=reason_dicts,
        ml_score=ml_res.ml_risk_score,
        ml_level=ml_res.ml_risk_level,
        ml_method=ml_res.detection_method,
        scanned_at=scan_ts,
    )

    return {
        "is_valid": True,
        "scan_id": scan_id,
        "scanned_at": scan_ts,
        "url": rule_res.url,
        "defanged_url": rule_res.defanged_url,
        "risk_score": rule_res.risk_score,
        "risk_level": rule_res.risk_level,
        "detection_method": rule_res.detection_method,
        "reasons": reason_dicts,
        "parsed_info": rule_res.parsed_info,
        "limitations": rule_res.limitations,
        "ml_score": ml_res.ml_risk_score,
        "ml_level": ml_res.ml_risk_level,
        "ml_probability": ml_res.phishing_probability,
        "ml_label": ml_res.predicted_label,
        "ml_method": ml_res.detection_method,
        "ml_top_features": ml_res.top_features,
    }


def _render_sidebar() -> str:
    """Render sidebar branding, navigation, and safety status."""
    with st.sidebar:
        if LOGO_PATH.exists():
            col_logo, col_title = st.columns([1, 3], vertical_alignment="center")
            with col_logo:
                st.image(str(LOGO_PATH), width=52, alt="PhishGuard AI shield emblem")
            with col_title:
                st.markdown("### PhishGuard AI")
                st.caption("URL Threat Intelligence Prototype")
        else:
            st.markdown("### PhishGuard AI")
            st.caption("URL Threat Intelligence Prototype")

        st.divider()
        selected = st.radio(
            "Workspace navigation",
            options=NAV_PAGES,
            key="nav_page",
            label_visibility="collapsed",
        )

        st.divider()
        stats = get_scan_stats()
        st.caption("Session database summary")
        c1, c2 = st.columns(2)
        with c1:
            st.metric("Scans", stats["total_scans"])
        with c2:
            st.metric("High alerts", stats["high_count"])

        st.info(
            "Static lexical inspection only. Submitted URLs are never visited or executed.",
            title="Zero-fetch sandbox",
            icon=":material/security:",
        )

    return selected


def _render_dashboard_overview() -> None:
    """Render the main KPI overview, Plotly charts, and recent scans."""
    st.title(":material/shield: PhishGuard AI security dashboard")
    st.caption(
        "Real-time static URL risk scoring combining transparent heuristic rules and a separate Scikit-learn classifier."
    )

    stats = get_scan_stats()
    history_df = get_scan_history(limit=50)

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        with st.container(border=True):
            st.metric("Total URLs scanned", stats["total_scans"])
    with k2:
        with st.container(border=True):
            st.metric("Average rule score", f"{stats['avg_score']} / 100")
    with k3:
        with st.container(border=True):
            st.metric("High risk alerts", stats["high_count"])
    with k4:
        with st.container(border=True):
            st.metric("Low signal scans", stats["low_count"])

    if history_df.empty:
        with st.container(border=True):
            st.info(
                "No URLs have been scanned yet. Open **URL Scanner** or click a demonstration URL below to populate dashboard analytics.",
                title="Ready for your first scan",
                icon=":material/radar:",
            )
            st.button(
                "Open URL Scanner",
                type="primary",
                icon=":material/search:",
                on_click=_navigate_to,
                args=("URL Scanner",),
            )
        return

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        with st.container(border=True):
            st.subheader("Risk level distribution")
            dist_df = pd.DataFrame(
                {
                    "Risk Level": ["Low", "Medium", "High"],
                    "Scans": [stats["low_count"], stats["medium_count"], stats["high_count"]],
                }
            )
            fig_pie = px.pie(
                dist_df,
                names="Risk Level",
                values="Scans",
                hole=0.58,
                color="Risk Level",
                color_discrete_map=RISK_COLORS,
            )
            fig_pie.update_traces(textinfo="label+value+percent", textfont_color="#F8FAFC")
            fig_pie.update_layout(
                height=320,
                margin=dict(l=10, r=10, t=20, b=10),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                legend=dict(orientation="h", yanchor="bottom", y=-0.12, xanchor="center", x=0.5),
            )
            st.plotly_chart(
                fig_pie,
                width="stretch",
                theme="streamlit",
                alt="Donut chart showing count and share of Low, Medium, and High risk URL scans",
            )

    with chart_col2:
        with st.container(border=True):
            st.subheader("Recent scan risk trajectory")
            trend_df = history_df.sort_values("id", ascending=True).tail(20).copy()
            trend_df["Scan #"] = trend_df["id"].astype(str)
            fig_trend = px.bar(
                trend_df,
                x="Scan #",
                y="risk_score",
                color="risk_level",
                color_discrete_map=RISK_COLORS,
                hover_data=["defanged_url", "scanned_at", "ml_score"],
                labels={"risk_score": "Rule Risk Score", "risk_level": "Risk Level"},
            )
            fig_trend.add_hline(y=60, line_dash="dash", line_color="#EF4444", annotation_text="High (60+)")
            fig_trend.add_hline(y=30, line_dash="dot", line_color="#F59E0B", annotation_text="Medium (30+)")
            fig_trend.update_layout(
                height=320,
                margin=dict(l=10, r=10, t=20, b=10),
                yaxis_range=[0, 105],
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(
                fig_trend,
                width="stretch",
                theme="streamlit",
                alt="Bar chart showing rule-based risk scores across the 20 most recent URL scans",
            )

    with st.container(border=True):
        st.subheader("Recent scan activity")
        preview = history_df[
            ["id", "scanned_at", "defanged_url", "risk_score", "risk_level", "ml_score", "reason_count"]
        ].head(10)
        st.dataframe(
            preview,
            width="stretch",
            hide_index=True,
            alt="Table of the 10 most recent URL scans with rule score, risk level, and ML score",
            column_config={
                "id": st.column_config.NumberColumn("ID", width="small"),
                "scanned_at": st.column_config.TextColumn("Timestamp"),
                "defanged_url": st.column_config.TextColumn("Defanged URL", width="large"),
                "risk_score": st.column_config.ProgressColumn(
                    "Rule Score", min_value=0, max_value=100, format="%d / 100"
                ),
                "risk_level": st.column_config.TextColumn("Risk Level"),
                "ml_score": st.column_config.NumberColumn("ML Score", format="%d / 100"),
                "reason_count": st.column_config.NumberColumn("Flags"),
            },
        )


def _render_scan_results(payload: dict[str, Any]) -> None:
    """Display full risk assessment, separate ML output, reasons, and PDF download."""
    level = payload["risk_level"]
    score = payload["risk_score"]
    badge_color = RISK_BADGE_COLORS.get(level, "blue")
    icon = RISK_ICONS.get(level, ":material/info:")

    st.divider()
    st.subheader("Scan assessment results")

    col_primary, col_ml = st.columns([1.15, 0.85])

    with col_primary:
        with st.container(border=True):
            st.badge(f"Primary Engine: {payload['detection_method']}", color="blue", icon=":material/rule:")
            st.markdown(f"**Defanged target:** `{payload['defanged_url']}`")
            st.caption(f"Scanned at {payload['scanned_at']}  |  Record ID #{payload['scan_id']}")

            st.plotly_chart(
                _risk_gauge_figure(score, level),
                width="stretch",
                theme="streamlit",
                alt=f"Risk gauge showing rule-based score {score} out of 100 classified as {level} risk",
            )
            st.progress(score / 100, text=f"Rule-based risk score: {score}/100 ({level} risk)")
            st.badge(f"{level} risk classification", color=badge_color, icon=icon)

    with col_ml:
        with st.container(border=True):
            st.badge(
                f"Separate ML Module: {payload['ml_method']}",
                color="violet",
                icon=":material/psychology:",
            )
            st.caption(
                "Computed independently from the rule score above using 17 lexical URL features."
            )
            ml_score = payload["ml_score"]
            ml_level = payload["ml_level"]
            ml_prob_pct = round(payload["ml_probability"] * 100, 1)

            m1, m2 = st.columns(2)
            with m1:
                st.metric("ML risk score", f"{ml_score} / 100")
            with m2:
                st.metric("Phishing probability", f"{ml_prob_pct}%")

            st.progress(ml_score / 100, text=f"ML prediction: {payload['ml_label']} ({ml_level})")

            st.markdown("**Top lexical features evaluated by model:**")
            feat_df = pd.DataFrame(payload["ml_top_features"])
            if not feat_df.empty:
                st.dataframe(
                    feat_df,
                    width="stretch",
                    hide_index=True,
                    alt="Top lexical features and their values for this URL",
                    column_config={
                        "feature": "Feature",
                        "importance": st.column_config.NumberColumn("Model Weight", format="%.3f"),
                        "url_value": "Observed Value",
                    },
                )

    # Reasons & Evidence
    with st.container(border=True):
        st.subheader(f"Detection reasons ({len(payload['reasons'])} rule flags)")
        reasons = payload["reasons"]
        if not reasons:
            st.info(
                "No suspicious lexical patterns were matched by the rule-based engine. "
                "Remember: a Low score does NOT confirm the site is legitimate or safe.",
                title="Zero heuristic rules triggered",
                icon=":material/info:",
            )
        else:
            for item in reasons:
                sev = item.get("severity", "Medium")
                sev_color = RISK_BADGE_COLORS.get(sev, "blue")
                with st.container(border=True):
                    top_l, top_r = st.columns([3, 1], vertical_alignment="center")
                    with top_l:
                        st.markdown(f"**{item['title']}**")
                    with top_r:
                        st.badge(f"{sev} (+{item['points']} pts)", color=sev_color)
                    st.write(item["explanation"])
                    st.caption(f"Evidence: `{item['evidence']}`")

    # Parsed Anatomy + PDF Export
    anat_col, dl_col = st.columns([1.3, 0.7])
    with anat_col:
        with st.container(border=True):
            st.subheader("Safe URL structural breakdown")
            parsed_rows = [
                {"Component": k.replace("_", " ").title(), "Value": str(v)}
                for k, v in payload["parsed_info"].items()
            ]
            st.dataframe(
                pd.DataFrame(parsed_rows),
                width="stretch",
                hide_index=True,
                alt="Parsed components of the submitted URL",
            )

    with dl_col:
        with st.container(border=True):
            st.subheader("Export scan report")
            st.write("Download a formatted PDF report containing the URL, timestamp, scores, reasons, and prototype disclaimers.")
            pdf_bytes = generate_pdf_report(
                url=payload["url"],
                defanged_url=payload["defanged_url"],
                scan_date=payload["scanned_at"],
                risk_score=payload["risk_score"],
                risk_level=payload["risk_level"],
                detection_method=payload["detection_method"],
                reasons=payload["reasons"],
                ml_score=payload["ml_score"],
                ml_level=payload["ml_level"],
                ml_method=payload["ml_method"],
                limitations=payload["limitations"],
            )
            st.download_button(
                label="Download PDF report",
                data=pdf_bytes,
                file_name=f"phishguard_scan_{payload['scan_id']}.pdf",
                mime="application/pdf",
                type="primary",
                icon=":material/picture_as_pdf:",
                width="stretch",
            )

    # Mandatory limitations warning
    st.warning(
        payload["limitations"],
        title="Important limitations — Low score does not equal safe",
        icon=":material/warning:",
    )


def _render_url_scanner() -> None:
    """Render the interactive URL Scanner and sample demo selector."""
    st.title(":material/radar: URL threat scanner")
    st.caption(
        "Inspect suspicious URLs statically without making network connections or opening links."
    )

    with st.container(border=True):
        st.subheader("Submit a URL for static analysis")
        with st.form("url_scan_form", clear_on_submit=False):
            in_col, btn_col = st.columns([4, 1], vertical_alignment="bottom")
            with in_col:
                target_url = st.text_input(
                    "Target URL to inspect",
                    key="scanner_url_input",
                    placeholder="https://example.com/login",
                    help="Include http:// or https://. The URL is parsed locally and never visited.",
                )
            with btn_col:
                submitted = st.form_submit_button(
                    "Scan URL",
                    type="primary",
                    icon=":material/security:",
                    width="stretch",
                )

        if submitted:
            result = _run_full_scan(target_url)
            if not result["is_valid"]:
                st.error(
                    result["error_message"],
                    title="Invalid URL input",
                    icon=":material/error:",
                )
            else:
                st.session_state["last_scan_payload"] = result

    # Sample Demonstration URLs right below for effortless live demoing
    with st.container(border=True):
        st.subheader("Sample demonstration URLs")
        st.caption(
            "Demonstration examples only — these synthetic/educational samples are NOT verified live threat intelligence."
        )
        demo_cols = st.columns(len(SAMPLE_DEMO_URLS))
        for idx, sample in enumerate(SAMPLE_DEMO_URLS):
            with demo_cols[idx]:
                st.button(
                    f"Demo {idx + 1}",
                    key=f"demo_btn_{idx}",
                    help=f"{sample['label']} — {sample['note']}",
                    width="stretch",
                    icon=":material/science:",
                    on_click=_run_demo_callback,
                    args=(sample["url"], False),
                )
                st.caption(sample["label"].split("—")[0].strip())

    if st.session_state.get("last_scan_payload"):
        _render_scan_results(st.session_state["last_scan_payload"])


def _render_scan_history() -> None:
    """Render SQLite scan history table, detail viewer, PDF export, and clear action."""
    st.title(":material/history: SQLite scan history")
    st.caption("All URL scans are logged locally in SQLite with timestamps and full detection reasons.")

    history_df = get_scan_history(limit=200)
    if history_df.empty:
        st.info(
            "Scan history is currently empty. Scan a URL in **URL Scanner** to record history.",
            title="No saved scans",
            icon=":material/inbox:",
        )
        return

    top_l, top_r = st.columns([3, 1], vertical_alignment="center")
    with top_l:
        filter_level = st.segmented_control(
            "Filter by risk level",
            options=["All", "High", "Medium", "Low"],
            default="All",
            key="history_risk_filter",
        )
    with top_r:
        with st.popover("Clear history", icon=":material/delete:", width="stretch"):
            st.warning("This permanently deletes all saved scan records from SQLite.")
            confirm_clear = st.checkbox("Confirm permanent deletion", key="confirm_clear_history")
            if st.button(
                "Delete all records",
                type="primary",
                disabled=not confirm_clear,
                key="execute_clear_history",
                width="stretch",
            ):
                removed = clear_scan_history()
                st.session_state["last_scan_payload"] = None
                st.success(f"Cleared {removed} scan record(s) from SQLite.")
                st.rerun()

    filtered_df = history_df if filter_level in (None, "All") else history_df[history_df["risk_level"] == filter_level]

    st.dataframe(
        filtered_df[
            [
                "id",
                "scanned_at",
                "defanged_url",
                "risk_score",
                "risk_level",
                "ml_score",
                "ml_level",
                "detection_method",
                "reason_count",
            ]
        ],
        width="stretch",
        hide_index=True,
        alt="Historical log of scanned URLs stored in SQLite",
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small"),
            "scanned_at": "Timestamp",
            "defanged_url": st.column_config.TextColumn("Defanged URL", width="large"),
            "risk_score": st.column_config.ProgressColumn(
                "Rule Score", min_value=0, max_value=100, format="%d / 100"
            ),
            "risk_level": "Rule Level",
            "ml_score": st.column_config.NumberColumn("ML Score", format="%d / 100"),
            "ml_level": "ML Level",
            "detection_method": "Primary Method",
            "reason_count": "Flags",
        },
    )

    if not filtered_df.empty:
        with st.container(border=True):
            st.subheader("Inspect saved record & download PDF")
            options = [
                f"#{row.id} | {row.scanned_at} | {row.risk_level} ({row.risk_score}/100) | {row.defanged_url[:60]}"
                for row in filtered_df.itertuples()
            ]
            selected_label = st.selectbox("Choose a historical scan", options=options, key="history_select_scan")
            selected_id = int(selected_label.split("|")[0].strip().lstrip("#"))
            record = get_scan_by_id(selected_id)

            if record:
                c1, c2 = st.columns([2, 1])
                with c1:
                    st.markdown(f"**Defanged URL:** `{record['defanged_url']}`")
                    st.caption(
                        f"Primary: {record['detection_method']} ({record['risk_score']}/100 {record['risk_level']}) | "
                        f"ML: {record['ml_method'] or 'N/A'} ({record['ml_score'] if record['ml_score'] is not None else 'N/A'}/100)"
                    )
                    if record["reasons"]:
                        for idx, r in enumerate(record["reasons"], start=1):
                            st.markdown(f"{idx}. **{r.get('title')}** (+{r.get('points')} pts) — `{r.get('evidence')}`")
                    else:
                        st.write("No heuristic flags were triggered for this scan.")
                with c2:
                    pdf_bytes = generate_pdf_report(
                        url=record["url"],
                        defanged_url=record["defanged_url"],
                        scan_date=record["scanned_at"],
                        risk_score=record["risk_score"],
                        risk_level=record["risk_level"],
                        detection_method=record["detection_method"],
                        reasons=record["reasons"],
                        ml_score=record["ml_score"],
                        ml_level=record["ml_level"],
                        ml_method=record["ml_method"],
                    )
                    st.download_button(
                        label="Download PDF for this scan",
                        data=pdf_bytes,
                        file_name=f"phishguard_scan_{record['id']}.pdf",
                        mime="application/pdf",
                        type="primary",
                        icon=":material/download:",
                        width="stretch",
                    )


def _render_ml_and_demos() -> None:
    """Render genuine Scikit-learn model metrics, feature importances, and demo URLs."""
    st.title(":material/psychology: Machine learning module & demo cases")
    st.caption(
        "PhishGuard AI separates its transparent rule-based heuristic scoring from its Scikit-learn classifier so neither is misrepresented."
    )

    _, metadata = get_cached_ml_artifacts()

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        with st.container(border=True):
            st.metric("Test accuracy", f"{round(metadata['accuracy'] * 100, 1)}%")
    with m2:
        with st.container(border=True):
            st.metric("F1 score", f"{round(metadata['f1_score'] * 100, 1)}%")
    with m3:
        with st.container(border=True):
            st.metric("Dataset rows", metadata["total_samples"])
    with m4:
        with st.container(border=True):
            st.metric("Lexical features", len(metadata["feature_columns"]))

    left, right = st.columns([1.2, 0.8])
    with left:
        with st.container(border=True):
            st.subheader("Top RandomForest feature importances")
            imp_items = [
                {"Feature": k, "Importance": v}
                for k, v in metadata.get("feature_importances", {}).items()
            ]
            imp_df = pd.DataFrame(imp_items).head(10).sort_values("Importance", ascending=True)
            fig_imp = px.bar(
                imp_df,
                x="Importance",
                y="Feature",
                orientation="h",
                color="Importance",
                color_continuous_scale=["#0284C7", "#38BDF8"],
            )
            fig_imp.update_layout(
                height=340,
                margin=dict(l=10, r=10, t=15, b=15),
                coloraxis_showscale=False,
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(
                fig_imp,
                width="stretch",
                theme="streamlit",
                alt="Horizontal bar chart of the top 10 most influential lexical URL features in the RandomForest model",
            )

    with right:
        with st.container(border=True):
            st.subheader("Model evaluation details")
            st.write(f"**Algorithm:** {metadata['model_type']}")
            st.write(
                f"**Split:** {metadata['train_samples']} train / {metadata['test_samples']} test "
                f"({metadata['benign_samples']} benign, {metadata['phishing_samples']} phishing patterns)"
            )
            st.write(
                f"**Precision / Recall:** {round(metadata['precision'] * 100, 1)}% / {round(metadata['recall'] * 100, 1)}%"
            )
            st.info(metadata["note"], title="Dataset scope", icon=":material/dataset:")
            if st.button("Retrain ML model from CSV", icon=":material/refresh:", width="stretch"):
                train_and_save_model()
                get_cached_ml_artifacts.clear()
                st.success("Retrained RandomForestClassifier and updated model artifacts.")
                st.rerun()

    with st.container(border=True):
        st.subheader("Sample demonstration URLs (Not verified threat intelligence)")
        for idx, sample in enumerate(SAMPLE_DEMO_URLS):
            c_txt, c_btn = st.columns([4, 1], vertical_alignment="center")
            with c_txt:
                st.markdown(f"**{sample['label']}**")
                st.code(sample["url"], language=None)
                st.caption(sample["note"])
            with c_btn:
                st.button(
                    "Load & scan",
                    key=f"load_demo_{idx}",
                    width="stretch",
                    icon=":material/play_arrow:",
                    on_click=_run_demo_callback,
                    args=(sample["url"], True),
                )

    with st.container(border=True):
        st.subheader("Labelled training dataset preview")
        df_preview = load_dataset_preview()
        st.dataframe(
            df_preview,
            width="stretch",
            hide_index=True,
            alt="Starter labelled dataset of benign and phishing-pattern URLs used to train the ML module",
        )


def _render_security_and_limitations() -> None:
    """Explain security safeguards, detection transparency, and limitations."""
    st.title(":material/policy: Security safeguards & limitations")
    st.caption("How PhishGuard AI keeps analysis safe and why a Low score is never a guarantee.")

    st.warning(
        LIMITATIONS_SUMMARY,
        title="Prototype safety disclaimer",
        icon=":material/warning:",
    )

    c1, c2 = st.columns(2)
    with c1:
        with st.container(border=True):
            st.subheader("Built-in security controls")
            st.markdown(
                """
                - **Zero Network Calls:** Submitted URLs are parsed strictly as text via Python's `urllib.parse` and `ipaddress` libraries. The app never visits, resolves, or downloads submitted pages.
                - **Strict Input Validation:** Dangerous schemes (`javascript:`, `data:`, `file:`, `vbscript:`), whitespace, control characters, and malformed URLs are blocked before analysis.
                - **URL Defanging:** Displayed and exported URLs are converted to non-clickable `hxxp://` / `[.]` format to reduce accidental clicks.
                - **Parameterized SQLite Queries:** Every database read and write uses `?` bindings to prevent SQL injection.
                - **No Secrets Exposed:** No external API keys or credentials are required or stored in source files.
                """
            )

    with c2:
        with st.container(border=True):
            st.subheader("Rule-based vs. machine learning")
            st.markdown(
                """
                - **Rule-Based Heuristic Engine (`detector.py`):** Evaluates 8 explicit cybersecurity rules (suspicious keywords, length, IP host, multiple subdomains, `@` trick, Punycode `xn--`, HTTP vs HTTPS, and unusual domain structure) and adds transparent point weights.
                - **Machine Learning Module (`ml_model.py`):** Trains a genuine `RandomForestClassifier` on 17 numerical lexical features from `data/phishing_dataset.csv` and outputs an independent probability score.
                - **Why Both Are Shown Separately:** Rule-based heuristics are deterministic and explainable; ML generalizes patterns across combinations of features. Showing both prevents pretending heuristics are AI.
                """
            )


def main() -> None:
    _init_session_state()
    page = _render_sidebar()

    if page == "Dashboard Overview":
        _render_dashboard_overview()
    elif page == "URL Scanner":
        _render_url_scanner()
    elif page == "Scan History":
        _render_scan_history()
    elif page == "ML Insights & Demos":
        _render_ml_and_demos()
    elif page == "Security & Limitations":
        _render_security_and_limitations()


if __name__ == "__main__":
    main()
