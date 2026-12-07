import requests, socket
from urllib.parse import urlparse
SECURITY_HEADERS = {
 "Content-Security-Policy":"Helps restrict content sources and reduce some injection impact.",
 "Strict-Transport-Security":"Instructs browsers to use HTTPS for future requests.",
 "X-Content-Type-Options":"Prevents MIME type sniffing when set to nosniff.",
 "X-Frame-Options":"Provides legacy clickjacking protection.",
 "Referrer-Policy":"Controls referrer information sent by browsers.",
 "Permissions-Policy":"Controls access to selected browser features."
}
def run_recon(url):
    result={"url":url,"status_code":None,"title":"","server":"","ip":"","headers":[],"error":None}
    try:
        p=urlparse(url)
        try: result["ip"]=socket.gethostbyname(p.hostname)
        except Exception: pass
        r=requests.get(url,timeout=10,allow_redirects=True,headers={"User-Agent":"Task5-Defensive-Assessment/1.0"})
        result["status_code"]=r.status_code
        result["server"]=r.headers.get("Server","")
        import re
        m=re.search(r"<title[^>]*>(.*?)</title>",r.text,re.I|re.S)
        result["title"]=re.sub(r"\s+"," ",m.group(1)).strip() if m else ""
        for h,desc in SECURITY_HEADERS.items():
            value=r.headers.get(h)
            result["headers"].append({"header":h,"status":"Present" if value else "Missing","observed_value":value or "","purpose":desc})
    except Exception as e: result["error"]=str(e)
    return result
