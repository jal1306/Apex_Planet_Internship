import pandas as pd, re
from pathlib import Path
PATTERNS=[("SQL injection indicators",r"(\bunion\b.*\bselect\b|select.+from|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|--\s*$)", "High"),
("Cross-site scripting indicators",r"(<script|javascript:|onerror\s*=)", "Medium"),
("Path traversal indicators",r"(\.\./|\.\.\\\\)", "Medium")]
def _analyze(df):
    events=[]; alerts=[]
    for _,row in df.fillna("").iterrows():
        record={str(k):str(v) for k,v in row.to_dict().items()}
        raw=" ".join(record.values())
        events.append(record)
        for label,pattern,severity in PATTERNS:
            if re.search(pattern,raw,re.I):
                alerts.append({"pattern":label,"severity":severity,"event":raw[:500],"source_ip":record.get("ip",record.get("source_ip","Unknown"))})
                break
    return {"events":events,"alerts":alerts}
def analyze_uploaded_logs(uploaded):
    if uploaded is None: raise ValueError("No file uploaded")
    if uploaded.name.lower().endswith(".csv"):
        df=pd.read_csv(uploaded)
    else:
        lines=uploaded.getvalue().decode("utf-8",errors="replace").splitlines()
        df=pd.DataFrame({"log_line":lines})
    if len(df)>10000: df=df.head(10000)
    return _analyze(df)
def load_sample_logs():
    p=Path(__file__).resolve().parents[1]/"sample_data"/"sample_incident_logs.csv"
    return _analyze(pd.read_csv(p))
