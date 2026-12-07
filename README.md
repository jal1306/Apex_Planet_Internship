# Web Application Vulnerability Scanner & Security Assessment Dashboard

A Python/Streamlit capstone for ApexPlanet Cybersecurity Internship Task 5. It combines authorized local web assessment, OWASP ZAP alert review, reconnaissance, SQLite history, incident-response log simulation and PDF reports.

## Features
- Local/private target URL validation (loopback, private and link-local only).
- HTTP reconnaissance and security-header observations.
- OWASP ZAP Spider, passive scan wait, optional active scan and alert retrieval.
- Finding normalization, severity counts and dashboard charts.
- SQLite persistence for scans, incidents and response actions.
- CSV/log upload and sample suspicious-pattern analysis.
- Six-stage incident workflow: Detection, Analysis, Containment, Eradication, Recovery, Lessons Learned.
- PDF assessment and incident reports.

## Requirements
- Python 3.11 recommended.
- OWASP ZAP installed and running locally for ZAP scanning.
- A local intentionally vulnerable app such as DVWA for safe practice.
- Use only systems you own or have written permission to assess.

## Windows setup
```powershell
py -3.11 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
copy .env.example .env
streamlit run app.py
```

## OWASP ZAP setup
1. Start ZAP Desktop.
2. Keep the API bound to localhost.
3. Configure an API key in ZAP and put it in `.env` or enter it in the dashboard.
4. Default API URL: `http://127.0.0.1:8080`.
5. Open Target Scanner, confirm authorization, and run a spider/passive assessment.
6. Active scan is optional and intrusive; use only a disposable local lab and explicitly enable it.

The app currently uses the ZAP JSON API directly via HTTP requests. The API key should never be committed to GitHub.

## Usage
```bash
streamlit run app.py
```
Navigate using the sidebar. Incident Response works independently of ZAP using the included training CSV.

## Safety and limitations
- Target validation deliberately blocks public internet targets. DNS resolution is checked before allowing hostnames.
- Active scans may submit test payloads and change application state. Do not use on production.
- Header checks are observations, not proof of vulnerability.
- Pattern-based log detection is a training heuristic and can produce false positives/negatives.
- Incident containment/eradication/recovery are simulated; no firewall or production changes are performed.
- A scan is not a certification or guarantee that an application is secure.
- Verify every finding manually and retest fixes before claiming remediation.

## Project structure
```text
app.py
scanner/                 target validation, reconnaissance, ZAP integration, finding analysis
incident_response/       log analyzer, incident creation and response workflow
database/                SQLite persistence
reports/                 ReportLab PDF generation
sample_data/             sample logs for defensive training
requirements.txt
```

## Troubleshooting
- **ZAP unavailable:** confirm ZAP is running, API enabled, API URL correct and API key matches.
- **Target unreachable:** start the local test application and verify its URL in a browser.
- **PDF issue:** reinstall `reportlab` from requirements.
- **Import error:** activate the virtual environment and run `pip install -r requirements.txt`.

## Suggested demonstration
1. Start local DVWA and ZAP.
2. Run a scan with active scan disabled first.
3. Review the actual ZAP findings.
4. Analyze the included sample incident logs.
5. Create an incident and progress through response stages.
6. Export an assessment PDF and incident report.

Do not invent scan counts or claim a test passed until you have run it.
