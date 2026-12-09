#!/usr/bin/env python3
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image as RLImage,
    PageTemplate,
    PageBreak,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parents[1]
CAPTURES = ROOT / "deliverables" / "burp" / "captures"
PDF_DIR = ROOT / "output" / "pdf"
PDF_PATH = PDF_DIR / "ShopSafe_Vulnerability_Assessment_Report.pdf"

PDF_DIR.mkdir(parents=True, exist_ok=True)

NAVY = "#0B1220"
CYAN = "#32D6C5"
MUTED = "#A7B6C9"
WHITE = "#F5F8FC"
CAPTURE_FILES = [
    ("01_baseline_security_headers.png", "Baseline session request and defensive response headers."),
    ("02_rbac_denied.png", "A customer session is denied access to the administrator users endpoint."),
    ("03_csrf_and_origin.png", "Missing-CSRF-token and foreign-Origin cart writes are denied."),
    ("04_price_authority.png", "A tampered cart price is ignored; the cart uses the catalogue price."),
    ("05_sqli_handling.png", "SQL injection input is handled as ordinary search data."),
    ("06_malformed_json_fixed.png", "Malformed JSON receives the fixed HTTP 400 response."),
    ("07_signin_rate_limit.png", "The ninth failed sign-in attempt is throttled."),
]
captures = [CAPTURES / filename for filename, _ in CAPTURE_FILES]
for capture in captures:
    if not capture.is_file():
        raise FileNotFoundError(f"Required Burp evidence summary is missing: {capture}")

for capture in captures:
    with Image.open(capture) as image:
        image = image.convert("RGB")
        draw = ImageDraw.Draw(image)
        label_font = ImageFont.truetype(r"C:\Windows\Fonts\segoeuib.ttf", 23)
        draw.rectangle((75, 62, 670, 106), fill="#121D30")
        draw.text((85, 70), f"BURP TRACE SUMMARY {capture.name[:2]}", font=label_font, fill="#32D6C5")
        draw.rectangle((0, 865, image.width, image.height), fill="#0B1220")
        font = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 14)
        draw.text(
            (48, 875),
            "Rendered summary of sanitized Burp HTTP trace; not a direct Burp UI screenshot.",
            font=font,
            fill="#A7B6C9",
        )
        image.save(capture, format="PNG")


styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="TitleWhite", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=30, leading=34, textColor=colors.HexColor(WHITE), alignment=TA_LEFT, spaceAfter=10))
styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontName="Helvetica", fontSize=13, leading=19, textColor=colors.HexColor(MUTED)))
styles.add(ParagraphStyle(name="H1x", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=colors.HexColor("#12233D"), spaceBefore=4, spaceAfter=10))
styles.add(ParagraphStyle(name="H2x", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=colors.HexColor("#167A72"), spaceBefore=8, spaceAfter=5))
styles.add(ParagraphStyle(name="Bodyx", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.4, leading=13.5, textColor=colors.HexColor("#26354A"), spaceAfter=7))
styles.add(ParagraphStyle(name="Smallx", parent=styles["BodyText"], fontName="Helvetica", fontSize=7.8, leading=10.5, textColor=colors.HexColor("#43546B")))
styles.add(ParagraphStyle(name="Callout", parent=styles["BodyText"], fontName="Helvetica-Bold", fontSize=11, leading=15, textColor=colors.HexColor("#0E5E57"), backColor=colors.HexColor("#E6F8F5"), borderPadding=8, spaceAfter=10))


def header_footer(canvas, doc):
    canvas.saveState()
    page = canvas.getPageNumber()
    canvas.setFillColor(colors.HexColor("#12233D"))
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawString(18 * mm, 286 * mm, "SHOPSAFE  /  SECURITY ASSESSMENT")
    canvas.setFillColor(colors.HexColor("#708096"))
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(192 * mm, 12 * mm, f"6 December 2026  |  {page}")
    canvas.setStrokeColor(colors.HexColor("#D7E0EA"))
    canvas.line(18 * mm, 281 * mm, 192 * mm, 281 * mm)
    canvas.restoreState()


def cover_page(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(colors.HexColor(NAVY))
    canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor(CYAN))
    canvas.roundRect(18 * mm, 250 * mm, 55 * mm, 9 * mm, 4.5 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor(NAVY))
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawCentredString(45.5 * mm, 253 * mm, "SECURITY IN SOFTWARE ENGINEERING")
    canvas.setFillColor(colors.HexColor("#243A59"))
    canvas.circle(172 * mm, 238 * mm, 45 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor(CYAN))
    canvas.circle(172 * mm, 238 * mm, 28 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor(NAVY))
    canvas.setFont("Helvetica-Bold", 20)
    canvas.drawCentredString(172 * mm, 234 * mm, "SS")
    canvas.restoreState()


doc = BaseDocTemplate(str(PDF_PATH), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=19 * mm, bottomMargin=18 * mm, title="ShopSafe Vulnerability Assessment Report", author="ShopSafe Security Assessment")
normal_frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
cover_frame = Frame(18 * mm, 28 * mm, 174 * mm, 205 * mm, id="cover")
doc.addPageTemplates([
    PageTemplate(id="cover", frames=[cover_frame], onPage=cover_page),
    PageTemplate(id="normal", frames=[normal_frame], onPage=header_footer),
])

story = [
    Spacer(1, 17 * mm),
    Paragraph("ShopSafe", styles["TitleWhite"]),
    Paragraph("Vulnerability Assessment<br/>and Burp Testing Report", styles["TitleWhite"]),
    Spacer(1, 10 * mm),
    Paragraph("A security-focused ecommerce demonstration with server-authoritative controls, no real payments, and no card collection.", styles["CoverSub"]),
    Spacer(1, 34 * mm),
    Table([
        [Paragraph("PRIMARY TOOL", styles["Smallx"]), Paragraph("Burp Suite Community Edition 2026.3.3", styles["CoverSub"])],
        [Paragraph("AUTHORIZED TARGET", styles["Smallx"]), Paragraph("http://localhost:4173", styles["CoverSub"])],
        [Paragraph("DATE", styles["Smallx"]), Paragraph("6 December 2026", styles["CoverSub"])],
    ], colWidths=[38 * mm, 118 * mm], style=TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(CYAN)),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.HexColor("#334A68")),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ])),
    PageBreak(),
]
doc.handle_nextPageTemplate("normal")

story += [
    Paragraph("Executive summary", styles["H1x"]),
    Paragraph("Burp Proxy and manually constructed requests confirmed that ShopSafe enforces its important controls on the Express server. Customer traffic could not access administrator data; missing CSRF tokens and foreign origins were blocked; client-supplied prices were ignored; SQL injection input remained data; malformed JSON is now a controlled 400 response; and repeated sign-in failures were throttled.", styles["Bodyx"]),
    Paragraph("No exploitable SQL injection, CSRF, RBAC bypass, IDOR, price-tampering, payment-callback forgery, stored XSS, or logout-session reuse was confirmed in the authorized local scope.", styles["Callout"]),
    Paragraph("Remediation completed", styles["H2x"]),
    Table([
        ["Item", "Before", "After"],
        ["Dependency advisory", "cross-spawn 7.0.6; npm Critical advisory", "7.1.2; npm audit reports 0 vulnerabilities"],
        ["Malformed JSON", "HTTP 500", "HTTP 400 plus regression test"],
    ], colWidths=[36 * mm, 62 * mm, 70 * mm], repeatRows=1, style=TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12233D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 11),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCD7E3")),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F4F7FA")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ])),
    Spacer(1, 5 * mm),
    Paragraph("Scope and method", styles["H2x"]),
    Paragraph("Authorized localhost testing covered authentication, authorization, sessions, CSRF, Origin validation, input handling, cart and checkout integrity, rate limiting, security headers, dependency health, payment callbacks, and audit integrity. Real payment processing, destructive load tests, third-party systems, and public infrastructure were out of scope.", styles["Bodyx"]),
    Paragraph("Burp Community has no automated Scanner. The assessment therefore used its proxy listener and manual request modification, supported by the project's integration tests. Every submitted HTTP transcript is sanitized: live session cookies, CSRF values, and test passwords are redacted.", styles["Bodyx"]),
    PageBreak(),
    Paragraph("Findings and risk treatment", styles["H1x"]),
]

findings = [
    ["ID", "Finding", "Severity", "Status"],
    ["VA-01", "Vulnerable transitive cross-spawn 7.0.6", "Medium project risk / npm Critical", "Fixed"],
    ["VA-02", "Malformed JSON returned HTTP 500", "Low", "Fixed"],
    ["VA-03", "Local HTTP; cookies are not Secure", "Medium if public", "Accepted locally"],
    ["VA-04", "Live SQLite database not encrypted at rest", "Medium", "Known limitation"],
    ["VA-05", "Local-only alerts and backups", "Low", "Known limitation"],
    ["VA-06", "CSP disabled in development mode", "Informational", "Production control exists"],
]
story.append(Table(findings, colWidths=[17 * mm, 78 * mm, 44 * mm, 31 * mm], repeatRows=1, style=TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12233D")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
    ("FONTSIZE", (0, 0), (-1, -1), 7.4),
    ("LEADING", (0, 0), (-1, -1), 10),
    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCD7E3")),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7FA")]),
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ("TOPPADDING", (0, 0), (-1, -1), 6),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
])))
story += [
    Spacer(1, 5 * mm),
    Paragraph("Risk interpretation", styles["H2x"]),
    Paragraph("The package advisory is Critical in npm's ecosystem rating, but ShopSafe does not expose a confirmed path that passes attacker-controlled command arguments to cross-spawn. It was remediated immediately because dependency hygiene is a required defense-in-depth control. The deployment limitations become material only if the local demo is exposed publicly without HTTPS, managed storage, external alerting, and off-site backups.", styles["Bodyx"]),
    Paragraph("Final verification", styles["H2x"]),
]
verification = [
    ["Check", "Result"],
    ["Burp manual cases", "8 of 8 passed after remediation"],
    ["Automated tests", "7 of 7 passed"],
    ["Sites tests", "4 of 4 passed"],
    ["Production dependency audit", "0 known vulnerabilities"],
    ["Build", "Passed; Sites bundle prepared"],
    ["Evidence secret scan", "No live cookie, CSRF, or password values"],
]
story.append(Table(verification, colWidths=[65 * mm, 105 * mm], repeatRows=1, style=TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#167A72")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTSIZE", (0, 0), (-1, -1), 8),
    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCD7E3")),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7FA")]),
    ("TOPPADDING", (0, 0), (-1, -1), 6),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
])))

for index, (capture, caption) in enumerate(CAPTURE_FILES, start=1):
    story += [
        PageBreak(),
        Paragraph(f"Burp trace summary {index:02d}", styles["H1x"]),
        RLImage(str(CAPTURES / capture), width=170 * mm, height=220 * mm, kind="proportional"),
        Spacer(1, 5 * mm),
        Paragraph(caption + " This image is a rendered summary from sanitized request/response traces, not a direct Burp interface screenshot.", styles["Bodyx"]),
    ]

story += [
    PageBreak(),
    Paragraph("Control coverage beyond Burp", styles["H1x"]),
    Paragraph("The automated security suite covers security properties that are difficult to demonstrate reliably in a short proxy walkthrough: concurrent inventory reservation, cross-user order access, HMAC callback validation and replay, logout reuse, session rotation after a password change, administrator MFA gating, stored markup treatment, and audit-chain tampering.", styles["Bodyx"]),
    Paragraph("Conclusion", styles["H2x"]),
    Paragraph("ShopSafe is ready for a local security-engineering demonstration. Its strongest property is that enforcement is server-authoritative: identity, role, CSRF state, prices, stock, payment state, and audit evidence are not trusted merely because the browser submitted them. This is not production certification. Public deployment still requires HTTPS, managed encrypted storage, external monitoring, off-site backups, a real hosted payment-provider test environment, and a dedicated production review.", styles["Callout"]),
    Paragraph("Submission contents", styles["H2x"]),
    Paragraph("The repository includes this PDF, its Markdown source, seven evidence captures, sanitized HTTP transcripts, request bodies used for replay, a Burp screenshot/live-demo guide, the dependency lockfile fix, the invalid-body handling fix, and the new regression assertion.", styles["Bodyx"]),
]

doc.build(story)
print(PDF_PATH)
for capture in captures:
    print(capture)
