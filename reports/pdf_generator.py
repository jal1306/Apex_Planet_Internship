from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
def _pdf(story):
    b=BytesIO(); doc=SimpleDocTemplate(b,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=16*mm,bottomMargin=16*mm); doc.build(story); return b.getvalue()
def build_assessment_pdf(scan,df,recon):
    s=getSampleStyleSheet(); story=[Paragraph("Web Application Vulnerability Assessment",s["Title"]),Paragraph("ApexPlanet Cybersecurity Internship · Task 5",s["Normal"]),Spacer(1,12)]
    for label,val in [("Target",scan.get("target","")),("Assessment date",scan.get("created_at","")),("Scan status",scan.get("status","")),("HTTP status",recon.get("status_code","Not available")),("Page title",recon.get("title",""))]:
        story.append(Paragraph(f"<b>{label}:</b> {str(val)}",s["BodyText"]))
    story += [Spacer(1,10),Paragraph("Executive summary",s["Heading2"]),Paragraph(f"Total findings recorded: {len(df)}. Results are based on the saved scanner output. Findings require analyst validation.",s["BodyText"]),Spacer(1,10),Paragraph("Findings",s["Heading2"])]
    data=[["Name","Risk","Affected URL"]]
    if df is not None and not df.empty:
        for _,r in df.iterrows(): data.append([str(r.get("name",""))[:80],str(r.get("risk","")),str(r.get("url",""))[:100]])
    else: data.append(["No findings recorded","",""])
    t=Table(data,colWidths=[65*mm,25*mm,85*mm],repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17365D")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),("VALIGN",(0,0),(-1,-1),"TOP"),("FONTSIZE",(0,0),(-1,-1),7),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.whitesmoke])]))
    story += [t,Spacer(1,12),Paragraph("Remediation guidance",s["Heading2"])]
    if df is not None and not df.empty:
        for _,r in df.iterrows(): story.append(Paragraph(f"<b>{r.get('name','Finding')}:</b> {r.get('solution','Validate and remediate.')}",s["BodyText"]))
    story += [Spacer(1,12),Paragraph("Limitations",s["Heading2"]),Paragraph("Automated scanners can produce false positives and cannot identify every vulnerability. Active scanning can affect application availability. Only authorized targets should be tested. Remediation must be retested before being marked verified.",s["BodyText"])]
    return _pdf(story)
def build_incident_pdf(incident,notes=""):
    s=getSampleStyleSheet(); story=[Paragraph("Incident Response Simulation Report",s["Title"]),Spacer(1,10)]
    for k in ["id","incident_type","severity","stage","created_at"]:
        if k in incident: story.append(Paragraph(f"<b>{k.replace('_',' ').title()}:</b> {incident[k]}",s["BodyText"]))
    story += [Spacer(1,10),Paragraph("Analyst action notes",s["Heading2"]),Paragraph(notes or "No additional notes supplied.",s["BodyText"]),Spacer(1,10),Paragraph("Simulation notice",s["Heading2"]),Paragraph("This report documents a training simulation. Containment and recovery actions are not executed against production infrastructure.",s["BodyText"])]
    return _pdf(story)
