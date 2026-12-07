import streamlit as st
import pandas as pd
import plotly.express as px
from scanner.target_validation import validate_target
from scanner.reconnaissance import run_recon
from scanner.zap_scanner import ZapScanner
from scanner.vulnerability_analyzer import normalize_alerts
from scanner.severity_classifier import severity_counts
from database.db_manager import init_db, save_scan, list_scans, get_scan, save_incident, list_incidents, update_incident_stage
from incident_response.log_analyzer import analyze_uploaded_logs, load_sample_logs
from incident_response.incident_manager import create_incident_from_alert
from incident_response.response_workflow import STAGES
from reports.pdf_generator import build_assessment_pdf, build_incident_pdf
from pathlib import Path
import os

st.set_page_config(page_title="Web Security Assessment", page_icon="🛡️", layout="wide")
init_db()

st.markdown("""
<style>
.main {background:#0b1220}
[data-testid="stSidebar"] {background:#111c30}
div[data-testid="stMetric"] {background:#14243b;padding:14px;border-radius:12px;border:1px solid #243b5a}
.stTabs [data-baseweb="tab"] {font-weight:600}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Web Application Vulnerability Scanner")
st.caption("Security Assessment Dashboard · ApexPlanet Internship Task 5")
st.warning("Use only applications you own or are explicitly authorized to test. Active scanning is restricted to local/private targets and requires an explicit confirmation.")

pages = ["Overview", "Target Scanner", "Reconnaissance", "Findings", "Scan History", "Incident Response", "Reports"]
page = st.sidebar.radio("Navigation", pages)
st.sidebar.markdown("---")
st.sidebar.caption("OWASP ZAP API: http://127.0.0.1:8080")
st.sidebar.caption("Local-first assessment tool")

if "latest_scan" not in st.session_state:
    st.session_state.latest_scan = None
if "latest_recon" not in st.session_state:
    st.session_state.latest_recon = None
if "latest_incident" not in st.session_state:
    st.session_state.latest_incident = None

def show_findings(df):
    if df is None or df.empty:
        st.info("No findings available yet. Run a scan or load assessment data.")
        return
    display_cols = [c for c in ["name","risk","url","confidence","description","solution","cweid"] if c in df.columns]
    st.dataframe(df[display_cols], use_container_width=True, hide_index=True)
    counts = severity_counts(df)
    c1,c2,c3,c4 = st.columns(4)
    for col, key in zip([c1,c2,c3,c4], ["Critical","High","Medium","Low"]):
        col.metric(key, counts.get(key,0))

if page == "Overview":
    scans = list_scans()
    incidents = list_incidents()
    all_findings = []
    for s in scans[:20]:
        d = get_scan(s["id"])
        if d is not None and not d.empty: all_findings.append(d)
    findings = pd.concat(all_findings, ignore_index=True) if all_findings else pd.DataFrame()
    counts = severity_counts(findings)
    a,b,c,d = st.columns(4)
    a.metric("Total scans", len(scans))
    b.metric("Total findings", len(findings))
    c.metric("High / Critical", counts.get("High",0)+counts.get("Critical",0))
    d.metric("Incidents", len(incidents))
    st.subheader("Security posture")
    if not findings.empty:
        chart = pd.DataFrame({"Severity":list(counts.keys()),"Findings":list(counts.values())})
        st.plotly_chart(px.pie(chart, names="Severity", values="Findings", hole=.45, title="Finding severity distribution"), use_container_width=True)
    else:
        st.info("Your dashboard will populate with real results after the first assessment.")
    st.subheader("Getting started")
    st.markdown("1. Start OWASP ZAP and enable its local API.\n2. Open **Target Scanner** and enter an authorized local target.\n3. Run reconnaissance and passive scanning; active scanning is optional and restricted.\n4. Review findings, analyze sample logs, and generate PDF reports.")

elif page == "Target Scanner":
    st.subheader("Start a security assessment")
    target = st.text_input("Target URL", "http://127.0.0.1/")
    c1,c2 = st.columns(2)
    zap_url = c1.text_input("ZAP API URL", os.getenv("ZAP_API_URL","http://127.0.0.1:8080"))
    api_key = c2.text_input("ZAP API key (optional)", os.getenv("ZAP_API_KEY",""), type="password")
    active = st.checkbox("Enable active scan (intrusive; local/private target only)", value=False)
    confirm = st.checkbox("I own this target or have explicit written authorization.")
    if st.button("Validate target and run assessment", type="primary"):
        if not confirm:
            st.error("Please confirm authorization before testing.")
        else:
            ok, message, normalized = validate_target(target)
            if not ok:
                st.error(message)
            else:
                with st.spinner("Checking target and communicating with OWASP ZAP..."):
                    recon = run_recon(normalized)
                    scanner = ZapScanner(zap_url, api_key)
                    result = scanner.scan(normalized, active=active)
                if result["error"]:
                    st.warning("ZAP scan was not completed: " + result["error"])
                    alerts = []
                else:
                    alerts = normalize_alerts(result.get("alerts", []))
                df = pd.DataFrame(alerts)
                scan_id = save_scan(normalized, result["status"], recon, df)
                st.session_state.latest_scan = {"id":scan_id,"target":normalized,"recon":recon,"findings":df,"status":result["status"],"error":result["error"]}
                st.success(f"Assessment saved (Scan #{scan_id}). Status: {result['status']}")
                st.json({"target":normalized,"http_status":recon.get("status_code"),"pages_discovered":len(result.get("urls",[])),"zap_status":result["status"],"alerts":len(df)})
                show_findings(df)
    st.caption("The built-in reconnaissance/header check runs without ZAP. Vulnerability alerts are sourced from ZAP, not fabricated.")

elif page == "Reconnaissance":
    st.subheader("Reconnaissance and security headers")
    target = st.text_input("Authorized target URL", "http://127.0.0.1/")
    if st.button("Run reconnaissance"):
        ok,msg,url = validate_target(target)
        if not ok: st.error(msg)
        else:
            with st.spinner("Inspecting target..."):
                result = run_recon(url)
            st.session_state.latest_recon = result
            st.success("Reconnaissance completed.")
    r = st.session_state.latest_recon
    if r:
        st.write("**Target:**",r["url"],"| **HTTP status:**",r.get("status_code"))
        st.write("**Page title:**",r.get("title") or "Not detected")
        st.write("**Server header:**",r.get("server") or "Not disclosed")
        st.write("**Resolved address:**",r.get("ip") or "Unavailable")
        st.subheader("HTTP security headers")
        st.dataframe(pd.DataFrame(r["headers"]), use_container_width=True, hide_index=True)
        st.caption("Header observations are preliminary checks, not proof of exploitability.")

elif page == "Findings":
    st.subheader("Vulnerability findings")
    if st.session_state.latest_scan:
        s = st.session_state.latest_scan
        st.write(f"Latest assessment: **{s['target']}** · {s['status']}")
        show_findings(s["findings"])
    else:
        scans = list_scans()
        if scans:
            chosen = st.selectbox("Select saved scan", [x["id"] for x in scans], format_func=lambda x: next((f"#{z['id']} · {z['target']} · {z['created_at']}" for z in scans if z["id"]==x),str(x)))
            show_findings(get_scan(chosen))
        else: st.info("No saved scan results yet.")

elif page == "Scan History":
    st.subheader("Assessment history")
    scans = list_scans()
    if scans: st.dataframe(pd.DataFrame(scans), use_container_width=True, hide_index=True)
    else: st.info("No scans stored yet.")

elif page == "Incident Response":
    st.subheader("Incident response simulation")
    st.markdown("Upload a CSV/log file or use the included training sample. The sample data is fictional and for defensive training.")
    uploaded = st.file_uploader("Upload security logs", type=["csv","log","txt"])
    if st.button("Analyze uploaded/sample logs"):
        try:
            logs = analyze_uploaded_logs(uploaded) if uploaded else load_sample_logs()
            st.session_state.log_analysis = logs
            st.success(f"Analyzed {len(logs['events'])} events; {len(logs['alerts'])} suspicious events flagged.")
        except Exception as e: st.error(f"Could not analyze logs: {e}")
    if "log_analysis" in st.session_state:
        analysis = st.session_state.log_analysis
        st.dataframe(pd.DataFrame(analysis["events"]), use_container_width=True, hide_index=True)
        st.subheader("Generated alerts")
        if analysis["alerts"]:
            st.dataframe(pd.DataFrame(analysis["alerts"]), use_container_width=True, hide_index=True)
            if st.button("Create incident from detected alerts"):
                inc = create_incident_from_alert(analysis["alerts"])
                iid = save_incident(inc)
                st.session_state.latest_incident = iid
                st.success(f"Incident INC-{iid:04d} created.")
        else: st.info("No predefined suspicious patterns were detected.")
    st.divider()
    st.subheader("Response workflow")
    incidents = list_incidents()
    if incidents:
        ids = [i["id"] for i in incidents]
        iid = st.selectbox("Incident", ids, format_func=lambda x: f"INC-{x:04d} · {next((i['incident_type'] for i in incidents if i['id']==x),'Incident')}")
        current = next(i for i in incidents if i["id"]==iid)
        st.write("**Type:**",current["incident_type"],"| **Severity:**",current["severity"],"| **Current stage:**",current["stage"])
        stage = st.selectbox("Update response stage", STAGES, index=STAGES.index(current["stage"]) if current["stage"] in STAGES else 0)
        notes = st.text_area("Action notes", "Training simulation: document analyst action and verification.")
        if st.button("Save response stage"):
            update_incident_stage(iid,stage,notes)
            st.success("Incident workflow updated.")
            st.rerun()
        if st.button("Generate incident PDF"):
            p = build_incident_pdf(current, notes)
            st.download_button("Download incident report",p,file_name=f"incident_{iid}.pdf",mime="application/pdf")
    else: st.info("Analyze logs and create an incident to track the six response stages.")

elif page == "Reports":
    st.subheader("Generate security assessment report")
    scans = list_scans()
    if not scans: st.info("Run an assessment first to generate a report.")
    else:
        ids = [x["id"] for x in scans]
        sid = st.selectbox("Assessment",ids,format_func=lambda x: next(f"#{z['id']} · {z['target']} · {z['created_at']}" for z in scans if z["id"]==x))
        scan = next(x for x in scans if x["id"]==sid)
        df = get_scan(sid)
        recon = scan.get("recon",{})
        pdf = build_assessment_pdf(scan,df,recon)
        st.download_button("⬇️ Download PDF assessment report",pdf,file_name=f"security_assessment_{sid}.pdf",mime="application/pdf",type="primary")
        st.caption("Reports reflect saved assessment data. They do not imply that remediation has been verified.")
