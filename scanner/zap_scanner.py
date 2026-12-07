import time, requests
class ZapScanner:
    def __init__(self, api_url="http://127.0.0.1:8080", api_key=""):
        self.base=api_url.rstrip("/")+"/JSON"
        self.key=api_key
    def _get(self, component, action, params=None):
        p={"apikey":self.key}
        p.update(params or {})
        r=requests.get(f"{self.base}/{component}/{action}/",params=p,timeout=15)
        r.raise_for_status()
        data=r.json()
        if "code" in data and "message" in data: raise RuntimeError(data["message"])
        return data
    def scan(self,target,active=False):
        try:
            self._get("core","version")
            self._get("spider","scan",{"url":target})
            for _ in range(120):
                status=int(self._get("spider","status").get("status",0))
                if status>=100: break
                time.sleep(1)
            # Passive scanning is performed as spidered traffic is processed.
            for _ in range(90):
                ps=int(self._get("pscan","recordsToScan").get(" recordsToScan",0))
                if ps<=0: break
                time.sleep(1)
            if active:
                self._get("ascan","scan",{"url":target,"recurse":"true","inScopeOnly":"true"})
                for _ in range(180):
                    status=int(self._get("ascan","status").get("status",0))
                    if status>=100: break
                    time.sleep(1)
            alerts=self._get("core","alerts",{"baseurl":target,"start":"0","count":"1000"}).get("alerts",[])
            urls=self._get("spider","results").get("results",[])
            return {"status":"Completed","alerts":alerts,"urls":urls,"error":None}
        except Exception as e:
            return {"status":"Unavailable / Failed","alerts":[],"urls":[],"error":str(e)}
