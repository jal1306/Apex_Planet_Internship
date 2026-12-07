from urllib.parse import urlparse
import ipaddress, socket

def validate_target(raw):
    if not raw or not raw.strip(): return False,"Enter a target URL.",None
    raw=raw.strip()
    if "://" not in raw: raw="http://"+raw
    try:
        p=urlparse(raw)
        if p.scheme not in ("http","https") or not p.hostname: return False,"Only valid HTTP/HTTPS URLs are accepted.",None
        if p.username or p.password: return False,"URLs containing credentials are not accepted.",None
        host=p.hostname.lower()
        if host in ("localhost",): return True,"Local target accepted.",raw
        try: ip=ipaddress.ip_address(host)
        except ValueError:
            try: ip=ipaddress.ip_address(socket.gethostbyname(host))
            except Exception: return False,"Hostname could not be resolved. Use a local/private test target.",None
        else: pass
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            return False,"For safety, this build only permits loopback/private/link-local targets.",None
        return True,"Private/local target accepted.",raw
    except Exception as e: return False,f"Invalid URL: {e}",None
