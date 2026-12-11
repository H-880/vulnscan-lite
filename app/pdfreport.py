"""PDF report generator (reportlab)."""
import io
from xml.sax.saxutils import escape
from reportlab.graphics.shapes import Drawing, String, Wedge
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DISCLAIMER = "Only scan websites you own. This tool performs passive analysis only."
COLORS = {"pass": colors.HexColor("#1a7f37"), "fail": colors.HexColor("#c62828"), "unknown": colors.HexColor("#8a6d00")}


def _gauge(score, grade):
    d = Drawing(180, 100)
    d.add(Wedge(90, 15, 80, 0, 180, radius1=55, fillColor=colors.HexColor("#dddddd"), strokeColor=None))
    if score:
        col = COLORS["pass"] if score >= 80 else COLORS["unknown"] if score >= 60 else COLORS["fail"]
        d.add(Wedge(90, 15, 80, 180 - 180 * score / 100, 180, radius1=55, fillColor=col, strokeColor=None))
    d.add(String(90, 22, grade, textAnchor="middle", fontSize=24, fontName="Helvetica-Bold"))
    d.add(String(90, 2, "N/A" if score is None else f"{score}/100", textAnchor="middle", fontSize=10))
    return d


def build_pdf(report, scan_id=None):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=15 * mm, title="VulnScan Lite report", author="VulnScan Lite")
    ss = getSampleStyleSheet()
    small = ss["BodyText"].clone("small", fontSize=8, leading=10)
    P = lambda t, st=None: Paragraph(escape(str(t)), st or small)  # everything escaped: evidence is attacker-controlled
    story = [Paragraph("VulnScan Lite - Security Health Report", ss["Title"]),
             Paragraph(f"<b>{escape(DISCLAIMER)}</b>", small), Spacer(1, 6),
             P(f"Target: {report['target']['url']}", ss["BodyText"]),
             P(f"Observed: {report['observed_at'] or 'n/a (not recorded)'}   |   Processed: {report['processed_at']}", small),
             P(f"Scoring scheme: {report['scoring_scheme']}   |   Coverage: {round(report['coverage'] * 100)}% "
               f"(score is computed only from checks that could be evaluated)", small),
             Spacer(1, 6), _gauge(report["score"], report["grade"]), Spacer(1, 8)]
    c = report["counts"]
    story.append(P(f"Passed: {c['pass']}   Failed: {c['fail']}   Unknown (not evaluated, never counted as pass): {c['unknown']}", small))
    story.append(Spacer(1, 6))
    rows = [[P("Check"), P("Status"), P("Evidence")]]
    style = [("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
             ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, f in enumerate(report["findings"], start=1):
        rows.append([P(f["check_id"]), P(f["status"].upper()), P(f["evidence"])])
        style.append(("TEXTCOLOR", (1, i), (1, i), COLORS[f["status"]]))
    t = Table(rows, colWidths=[35 * mm, 20 * mm, 125 * mm], repeatRows=1)
    t.setStyle(TableStyle(style))
    story += [t, Spacer(1, 10), Paragraph("How to fix", ss["Heading2"])]
    todo = [f for f in report["findings"] if f["status"] != "pass" and f["remediation"]]
    for f in todo:
        story.append(P(f"{f['check_id']} ({f['status']})", ss["BodyText"]))
        story.append(Paragraph(escape(f["remediation"]).replace("\n", "<br/>"), small))
        story.append(Spacer(1, 4))
    if not todo:
        story.append(P("Nothing to fix among the evaluated checks."))
    doc.build(story)
    return buf.getvalue()
