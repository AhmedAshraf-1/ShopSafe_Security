#!/usr/bin/env python3
from pathlib import Path
from textwrap import wrap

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
EVIDENCE = ROOT / "deliverables" / "burp" / "evidence"
CAPTURES = ROOT / "deliverables" / "burp" / "captures"
PDF_DIR = ROOT / "output" / "pdf"
PDF_PATH = PDF_DIR / "ShopSafe_Vulnerability_Assessment_Report.pdf"

CAPTURES.mkdir(parents=True, exist_ok=True)
PDF_DIR.mkdir(parents=True, exist_ok=True)

NAVY = "#0B1220"
PANEL = "#121D30"
CYAN = "#32D6C5"
MUTED = "#A7B6C9"
WHITE = "#F5F8FC"
ORANGE = "#FFB45C"
GREEN = "#6DE0A2"
RED = "#FF7B87"


def load(name):
    path = EVIDENCE / name
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else "Missing evidence: " + name


def useful_lines(text, limit=32):
    keep = []
    for line in text.splitlines():
        if any(token in line for token in (
            "GET ", "POST ", "HTTP/1.1", "Origin:", "X-CSRF-Token:",
            "Content-Type:", "Set-Cookie:", "Strict-Transport-Security:",
            "X-Frame-Options:", "X-Content-Type-Options:", "Cache-Control:",
            "Send data", "Recv data", "0000:", "0040:", "0080:",
        )):
            keep.append(line)
    return keep[:limit]


def body_lines(name):
    value = load(name).strip()
    return ["RESPONSE BODY", *wrap(value, width=102)]


def render_capture(filename, eyebrow, title, subtitle, sections, result, result_color=GREEN):
    width, height = 1600, 900
    image = Image.new("RGB", (width, height), NAVY)
    draw = ImageDraw.Draw(image)
    sans = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 25)
    sans_bold = ImageFont.truetype(r"C:\Windows\Fonts\segoeuib.ttf", 44)
    small_bold = ImageFont.truetype(r"C:\Windows\Fonts\segoeuib.ttf", 23)
    mono = ImageFont.truetype(r"C:\Windows\Fonts\consola.ttf", 20)

    draw.rounded_rectangle((45, 35, 1555, 865), radius=26, fill=PANEL, outline="#263956", width=2)
    draw.text((85, 70), eyebrow.upper(), font=small_bold, fill=CYAN)
    draw.text((85, 110), title, font=sans_bold, fill=WHITE)
    draw.text((85, 175), subtitle, font=sans, fill=MUTED)
    draw.rounded_rectangle((1260, 75, 1510, 145), radius=18, fill=result_color)
    bbox = draw.textbbox((0, 0), result, font=small_bold)
    draw.text((1385 - (bbox[2] - bbox[0]) / 2, 98), result, font=small_bold, fill=NAVY)

    y = 235
    for label, lines in sections:
        draw.text((85, y), label.upper(), font=small_bold, fill=ORANGE)
        y += 38
        for raw in lines:
            for line in wrap(raw, width=116, replace_whitespace=False, drop_whitespace=False) or [""]:
                if y > 815:
                    break
                color = GREEN if any(x in line for x in (" 200 ", " 201 ", " 400 ", " 401 ", " 403 ", " 429 ")) else WHITE
                draw.text((105, y), line, font=mono, fill=color)
                y += 25
            if y > 815:
                break
        y += 16
        if y > 815:
            break

    path = CAPTURES / filename
    image.save(path, quality=95)
    return path


captures = []
captures.append(render_capture(
    "01_baseline_security_headers.png",
    "Burp Proxy evidence 01",
    "Baseline and defensive headers",
    "GET /api/session routed through 127.0.0.1:8080",
    [("Sanitized HTTP transcript", useful_lines(load("01-session.trace.txt"), 24))],
    "PASS",
))
captures.append(render_capture(
    "02_rbac_denied.png",
    "Burp Proxy evidence 02",
    "Customer blocked from administrator API",
    "Server-side role enforcement returned HTTP 403",
    [("Request and response", useful_lines(load("03-customer-admin-denied.trace.txt"), 20)),
     ("Response", body_lines("03-customer-admin-denied.body.txt"))],
    "403 BLOCKED",
))
captures.append(render_capture(
    "03_csrf_and_origin.png",
    "Burp Proxy evidence 03",
    "CSRF token and exact-Origin enforcement",
    "Two independent write-request defenses rejected modified traffic",
    [("Missing CSRF token", useful_lines(load("04-csrf-missing.trace.txt"), 14) + body_lines("04-csrf-missing.body.txt")),
     ("Foreign Origin", useful_lines(load("05-foreign-origin.trace.txt"), 14) + body_lines("05-foreign-origin.body.txt"))],
    "2 x 403",
))
captures.append(render_capture(
    "04_price_authority.png",
    "Burp Proxy evidence 04",
    "Browser price tampering did not change the cart",
    "Request supplied priceCents: 1; server returned authoritative priceCents: 4900",
    [("Tampered add request", useful_lines(load("06-price-tamper-add.trace.txt"), 18)),
     ("Authoritative cart", body_lines("07-cart-authoritative.body.txt"))],
    "PASS",
))
captures.append(render_capture(
    "05_sqli_handling.png",
    "Burp Proxy evidence 05",
    "SQL injection payload treated as search data",
    "GET /api/products?q=' OR 1=1 -- returned HTTP 200 without bypass or SQL error",
    [("Request and response", useful_lines(load("08-sqli-search.trace.txt"), 24)),
     ("Response", body_lines("08-sqli-search.body.txt"))],
    "NO BYPASS",
))
captures.append(render_capture(
    "06_malformed_json_fixed.png",
    "Burp Proxy evidence 06",
    "Malformed JSON now returns a controlled client error",
    "Previously HTTP 500; remediated and regression-tested as HTTP 400",
    [("Retest transcript", useful_lines(load("10-malformed-json-fixed.trace.txt"), 24)),
     ("Response", body_lines("10-malformed-json-fixed.body.txt"))],
    "FIXED 400",
))
captures.append(render_capture(
    "07_signin_rate_limit.png",
    "Burp Proxy evidence 07",
    "Repeated failed sign-ins are throttled",
    "Attempts 1-8 returned 401; attempt 9 returned HTTP 429",
    [("Ninth request", useful_lines(load("11-rate-limit-09.trace.txt"), 24)),
     ("Response", body_lines("11-rate-limit-09.body.txt"))],
    "429 THROTTLED",
))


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


doc = BaseDocTemplate(str(PDF_PATH), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=19 * mm, bottomMargin=18 * mm, title="ShopSafe Vulnerability Assessment Report", author="Ahmed Ashraf Awad")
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
        [Paragraph("STUDENT", styles["Smallx"]), Paragraph("Ahmed Ashraf Awad", styles["CoverSub"])],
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

for index, capture in enumerate(captures, start=1):
    story += [PageBreak(), Paragraph(f"Evidence {index:02d}", styles["H1x"]), RLImage(str(capture), width=174 * mm, height=97.9 * mm)]
    captions = [
        "The baseline request confirms that traffic traversed the Burp listener and records the local response headers.",
        "A customer session received HTTP 403 from the administrator endpoint. The browser cannot grant itself a role.",
        "Both the missing token and foreign Origin variants were denied before a cart mutation occurred.",
        "The modified request supplied one cent, but the authoritative cart used the catalogue price of 4,900 cents.",
        "The injection string reached the search endpoint as data and produced no SQL error or authentication bypass.",
        "The retest confirms the implemented fix: malformed JSON is a client error, not an internal server error.",
        "The ninth failed sign-in was throttled with HTTP 429, demonstrating both IP and account-level abuse resistance.",
    ]
    story += [Spacer(1, 5 * mm), Paragraph(captions[index - 1], styles["Bodyx"])]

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
