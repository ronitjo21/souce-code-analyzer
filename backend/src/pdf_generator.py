"""Deterministic, evidence-led PDF export. Downloading never runs the LLM."""
import json
import textwrap
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from reportlab import rl_config
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Preformatted, KeepTogether

INK = colors.HexColor("#18181c")
RED = colors.HexColor("#c91f3d")
GREY = colors.HexColor("#686872")
LINE = colors.HexColor("#e1e1e7")
PALE = colors.HexColor("#f4f4f6")


def _fonts():
    import reportlab
    folder = Path(reportlab.__file__).parent / "fonts"
    for name, filename in [("SourceSans", "Vera.ttf"), ("SourceBold", "VeraBd.ttf"), ("SourceMono", "Vera.ttf")]:
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, str(folder / filename)))


def _severity(finding):
    severity = str(finding.get("extra", {}).get("severity", "")).lower()
    if severity in {"critical", "error", "high"}:
        return "High"
    if severity in {"warning", "medium"}:
        return "Medium"
    if severity in {"info", "low", "inventory", "experiment"}:
        return "Low"
    return "Unclassified"


def generate_vulnerability_pdf(project_id: str, report_json_path: str, output_pdf_path: str):
    _fonts()
    data = json.loads(Path(report_json_path).read_text(encoding="utf-8"))
    findings = data.get("results", [])
    scan = data.get("scan", {"status": "unknown", "engine": "Semgrep"})
    rank = {"High": 0, "Medium": 1, "Low": 2, "Unclassified": 3}
    findings = sorted(findings, key=lambda finding: rank[_severity(finding)])
    styles = {
        "label": ParagraphStyle("Label", fontName="SourceBold", fontSize=8, leading=12, textColor=GREY, spaceAfter=8),
        "title": ParagraphStyle("Title", fontName="SourceSans", fontSize=32, leading=39, textColor=INK, spaceAfter=18),
        "heading": ParagraphStyle("Heading", fontName="SourceBold", fontSize=15, leading=21, textColor=INK, spaceBefore=18, spaceAfter=10),
        "body": ParagraphStyle("Body", fontName="SourceSans", fontSize=9, leading=15, textColor=GREY, spaceAfter=9, splitLongWords=True),
        "small": ParagraphStyle("Small", fontName="SourceSans", fontSize=7.5, leading=12, textColor=GREY, splitLongWords=True),
        "strong": ParagraphStyle("Strong", fontName="SourceBold", fontSize=9, leading=15, textColor=INK, splitLongWords=True),
        "code": ParagraphStyle("Code", fontName="SourceMono", fontSize=7.5, leading=11.5, textColor=INK, backColor=PALE, borderPadding=10, spaceBefore=5, spaceAfter=14),
    }
    def para(value, style="body"):
        return Paragraph(escape(str(value)).replace("\n", "<br/>"), styles[style])
    def metadata(rows):
        table = Table([[para(label, "small"), para(value, "strong")] for label, value in rows], colWidths=[110, 400], hAlign="LEFT")
        table.setStyle(TableStyle([("VALIGN", (0,0), (-1,-1), "TOP"), ("LEFTPADDING", (0,0),(-1,-1),0), ("RIGHTPADDING", (0,0),(-1,-1),10), ("TOPPADDING", (0,0),(-1,-1),8), ("BOTTOMPADDING",(0,0),(-1,-1),8), ("LINEBELOW",(0,0),(-1,-1),.5,LINE)]))
        return table
    status = {"complete":"Complete", "partial":"Partial coverage", "failed":"Latest scan failed", "outdated":"Verification required", "not_started":"Not scanned", "unknown":"Completion not recorded"}.get(scan.get("status"), "Completion not recorded")
    generated = datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%d %b %Y, %H:%M IST")
    story = [Spacer(1,18), para("SOURCE / SECURITY REVIEW", "label"), para("Follow the evidence.", "title"), para("Static-analysis findings and source excerpts for maintainer review."), Spacer(1,17), metadata([("Repository ID",project_id),("Scan status",status),("Scanner",f"{scan.get('engine','Semgrep')} {scan.get('version') or '(version not recorded)'}"),("Files scanned",scan.get("files_scanned", "Not recorded")),("Scan finished",scan.get("finished_at", "Not recorded")),("Exported",generated)]), Spacer(1,22)]
    summary=[]
    for label,value in [("Active matches",len(findings)),("High priority",sum(_severity(f)=="High" for f in findings)),("Medium priority",sum(_severity(f)=="Medium" for f in findings)),("Low / unclassified",sum(_severity(f) in {"Low","Unclassified"} for f in findings))]:
        summary.append([para(label,"small"),Paragraph(str(value),ParagraphStyle("Metric",fontName="SourceSans",fontSize=24,leading=30,textColor=RED if label=="High priority" else INK))])
    table=Table([[Table([[cell[0]],[cell[1]]],colWidths=[127.5],style=[("BACKGROUND",(0,0),(-1,-1),PALE),("TOPPADDING",(0,0),(-1,-1),12),("BOTTOMPADDING",(0,0),(-1,-1),12),("LEFTPADDING",(0,0),(-1,-1),10)]) for cell in summary]],colWidths=[127.5]*4)
    table.setStyle(TableStyle([("LEFTPADDING",(0,0),(-1,-1),0),("RIGHTPADDING",(0,0),(-1,-1),0),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story += [table, para("How to read this report", "heading"), para("Scanner matches are potential issues, not confirmed exploits. Severity is the scanner's classification, not an independently verified CVSS assessment. Review reachability, environment, and impact against the source. An empty result does not prove that a repository is secure.")]
    if scan.get("status") != "complete":
        story += [para("Coverage needs attention", "heading"),para(scan.get("message") or "The scanner did not record complete coverage. Inspect the diagnostics in this report before relying on the results.")]
    story += [para("Evidence and interpretation", "heading"),para("This export contains recorded scanner evidence. It does not regenerate AI explanations, invent proof-of-concept results, or claim that suggested changes have been tested. AI interpretations, when requested in the app, remain separate from the source evidence.")]
    if not findings:
        story += [para("No active matches in this report", "heading"),para("Check the scan status and coverage diagnostics above. This statement only describes the recorded scanner output.")]
    for index,finding in enumerate(findings,1):
        extra=finding.get("extra",{})
        rule=finding.get("check_id","Unknown rule")
        file=finding.get("path","Unknown file")
        start=(finding.get("start") or {}).get("line","?")
        end=(finding.get("end") or {}).get("line",start)
        meta=extra.get("metadata") or {}
        cwe=meta.get("cwe") or "Not supplied by the scanner"
        if isinstance(cwe,list):cwe=", ".join(map(str,cwe))
        story += [PageBreak(),Spacer(1,12),para(f"FINDING {index} / {_severity(finding).upper()} SCANNER SEVERITY", "label"),para(extra.get("message") or rule,"heading"),metadata([("Location",f"{file}:{start}"+(f"-{end}" if end!=start else "")),("Rule",rule),("Evidence status","Unverified static match"),("Scanner confidence",meta.get("confidence","Not supplied")),("CWE",cwe),("CVSS","Not independently assessed"),("Change status","Applied; requires verification scan" if finding.get("review_status")=="fix_applied_pending_rescan" else "No verified remediation recorded")]),para("Source excerpt","heading")]
        code=extra.get("lines") or "The scanner did not supply a source excerpt. Inspect the affected file."
        wrapped="\n".join("\n".join(textwrap.wrap(line, width=100, replace_whitespace=False, drop_whitespace=False) or [""]) for line in str(code).splitlines())
        story += [Preformatted(wrapped,styles["code"]),para("Review steps","heading"),para("Inspect the surrounding function and callers. Establish whether the relevant input is attacker-controlled and whether the flagged operation is reachable. Check existing guards and tests. Review any proposed change as a complete file and run a new scan and relevant tests before merging."),para("What is not verified","heading"),para("This pattern match does not verify credential validity, runtime exploitability, production exposure, or successful remediation. No proof of concept has been executed by this report.")]
    diagnostics=data.get("errors",[])
    if diagnostics:
        story += [PageBreak(),para("SCAN COVERAGE", "label"),para("Scanner diagnostics", "title"),para("The following records describe scanner limitations or errors. A parser warning does not independently establish that the source fails its own compiler.")]
        from . import config
        base=Path(config.REPOS_DIR)/project_id
        for entry in diagnostics:
            message=str(entry.get("message","Scanner diagnostic"))
            for prefix in (str(base)+"/",str(base.resolve())+"/"):
                message=message.replace(prefix,"")
            story += [para(entry.get("path", "Source parser diagnostic"),"heading"),para(message)]
    if data.get("suppressed"):
        story += [Spacer(1,15),para("Suppressed matches", "heading"),para(f"The scanner pipeline suppressed {len(data['suppressed'])} additional match(es) using heuristic filters. Suppression can be incorrect; review these records in the app.")]
    def decorate(canvas,doc):
        canvas.saveState();width,height=A4
        canvas.setFillColor(INK);canvas.setFont("SourceBold",12);canvas.drawString(42,height-31,"Source")
        canvas.setFillColor(RED);canvas.circle(87,height-28,2,fill=1,stroke=0)
        canvas.setStrokeColor(LINE);canvas.line(42,height-42,width-42,height-42)
        canvas.setFont("SourceSans",7);canvas.setFillColor(GREY);canvas.drawString(42,26,"STATIC ANALYSIS / REVIEW REQUIRED");canvas.drawRightString(width-42,26,f"Page {doc.page}")
        canvas.restoreState()
    Path(output_pdf_path).parent.mkdir(parents=True,exist_ok=True)
    document=SimpleDocTemplate(output_pdf_path,pagesize=A4,rightMargin=42,leftMargin=42,topMargin=61,bottomMargin=45,title=f"Source Security Review - {project_id}",author="Source Code Analyzer")
    document.build(story,onFirstPage=decorate,onLaterPages=decorate)
