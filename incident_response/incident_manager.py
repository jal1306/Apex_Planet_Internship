from datetime import datetime, timezone
def create_incident_from_alert(alerts):
    return {"incident_type":alerts[0]["pattern"] if alerts else "Suspicious activity","severity":max((a["severity"] for a in alerts),key=lambda x:{"Low":1,"Medium":2,"High":3,"Critical":4}.get(x,0)) if alerts else "Low","stage":"Detection","details":{"created_utc":datetime.now(timezone.utc).isoformat(),"alert_count":len(alerts),"alerts":alerts,"simulation":True}}
