def severity_counts(df):
    keys=["Critical","High","Medium","Low","Informational"]
    if df is None or df.empty: return {k:0 for k in keys}
    vals=df["risk"].astype(str).str.title().value_counts().to_dict() if "risk" in df else {}
    return {k:int(vals.get(k,0)) for k in keys}
