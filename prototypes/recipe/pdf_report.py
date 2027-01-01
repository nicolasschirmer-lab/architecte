"""Optional PDF adapter; ReportLab must be available in approved runtime."""
from xml.sax.saxutils import escape

def render_pdf(pv, destination):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.pagesizes import A4
    styles=getSampleStyleSheet()
    story=[Paragraph("PV de recette provisoire",styles["Title"]),
           Paragraph("Qualification indépendante non vérifiée — NO-GO",styles["Heading2"])]
    for key in ("project","commit","campaign","execution_status","generated_at"):
        story.append(Paragraph(escape(key+": "+str(pv[key])),styles["BodyText"]))
        story.append(Spacer(1,6))
    story.append(Paragraph("Preuves déclarées",styles["Heading2"]))
    for artifact in pv.get("artifacts",[]):
        story.append(Paragraph(escape(artifact["path"]+" — "+artifact["sha256"]),styles["BodyText"]))
    SimpleDocTemplate(destination,pagesize=A4).build(story)
