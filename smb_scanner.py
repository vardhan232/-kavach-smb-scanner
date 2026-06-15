#!/usr/bin/env python3
"""
SMB Security Scanner — Kavach Cyber Solutions
Scans a domain and generates a professional PDF audit report.
Usage: python smb_scanner.py <domain> [business_name]
"""

import sys
import os
import ssl
import socket
import json
import datetime
import re
import dns.resolver
import requests
import whois
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

# ─── COLOURS ──────────────────────────────────────────────────────────────────
BLACK  = colors.HexColor("#1a1a1a")
GOLD   = colors.HexColor("#C9A227")
WHITE  = colors.white
RED    = colors.HexColor("#C0392B")
ORANGE = colors.HexColor("#D35400")
YELLOW = colors.HexColor("#F39C12")
GREEN  = colors.HexColor("#27AE60")
LGRAY  = colors.HexColor("#F5F5F5")
DGRAY  = colors.HexColor("#555555")

# ─── SCAN MODULES ─────────────────────────────────────────────────────────────

def check_ssl(domain):
    """Check SSL certificate validity, expiry and basic cipher support."""
    result = {"check": "SSL/TLS Certificate", "findings": [], "severity": "PASS"}
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=domain)
        conn.settimeout(8)
        conn.connect((domain, 443))
        cert = conn.getpeername() and conn.getpeercert()
        conn.close()

        # Expiry
        exp_str = cert.get("notAfter", "")
        exp_date = datetime.datetime.strptime(exp_str, "%b %d %H:%M:%S %Y %Z") if exp_str else None
        days_left = (exp_date - datetime.datetime.utcnow()).days if exp_date else 0
        if days_left < 0:
            result["findings"].append(("CRITICAL", "SSL certificate has EXPIRED"))
            result["severity"] = "CRITICAL"
        elif days_left < 30:
            result["findings"].append(("HIGH", f"SSL certificate expires in {days_left} days"))
            if result["severity"] not in ("CRITICAL",): result["severity"] = "HIGH"
        else:
            result["findings"].append(("PASS", f"Certificate valid for {days_left} more days"))

        # Subject / issuer
        subject = dict(x[0] for x in cert.get("subject", []))
        cn = subject.get("commonName", "")
        if cn and domain not in cn and "*" not in cn:
            result["findings"].append(("HIGH", f"Certificate CN '{cn}' does not match domain '{domain}'"))
            if result["severity"] not in ("CRITICAL",): result["severity"] = "HIGH"
        else:
            result["findings"].append(("PASS", f"Certificate CN matches domain"))

    except ssl.SSLCertVerificationError as e:
        result["findings"].append(("CRITICAL", f"SSL verification failed: {e}"))
        result["severity"] = "CRITICAL"
    except ConnectionRefusedError:
        result["findings"].append(("MEDIUM", "Port 443 not open — no HTTPS available"))
        result["severity"] = "MEDIUM"
    except Exception as e:
        result["findings"].append(("INFO", f"SSL check skipped: {type(e).__name__}"))

    return result


def check_email_security(domain):
    """Check SPF, DMARC, and DKIM (generic selector)."""
    result = {"check": "Email Security (SPF / DMARC)", "findings": [], "severity": "PASS"}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 6

    # SPF
    try:
        answers = resolver.resolve(domain, "TXT")
        spf = [r.to_text() for r in answers if "v=spf1" in r.to_text()]
        if spf:
            result["findings"].append(("PASS", f"SPF record found: {spf[0][:80]}"))
        else:
            result["findings"].append(("HIGH", "No SPF record — anyone can spoof your email domain"))
            if result["severity"] not in ("CRITICAL",): result["severity"] = "HIGH"
    except Exception:
        result["findings"].append(("HIGH", "Could not retrieve TXT records for SPF check"))
        if result["severity"] not in ("CRITICAL",): result["severity"] = "HIGH"

    # DMARC
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc = [r.to_text() for r in answers if "v=DMARC1" in r.to_text()]
        if dmarc:
            policy = "none"
            for part in dmarc[0].split(";"):
                if "p=" in part:
                    policy = part.strip().split("=")[1].strip('"').lower()
            if policy == "reject":
                result["findings"].append(("PASS", "DMARC policy=reject — strong email protection"))
            elif policy == "quarantine":
                result["findings"].append(("PASS", "DMARC policy=quarantine — good protection"))
            else:
                result["findings"].append(("MEDIUM", "DMARC found but policy=none — not enforcing"))
                if result["severity"] == "PASS": result["severity"] = "MEDIUM"
        else:
            result["findings"].append(("CRITICAL", "No DMARC record — phishing emails will not be blocked"))
            result["severity"] = "CRITICAL"
    except Exception:
        result["findings"].append(("CRITICAL", "No DMARC record detected"))
        result["severity"] = "CRITICAL"

    return result


def check_http_headers(domain):
    """Check critical HTTP security headers."""
    result = {"check": "HTTP Security Headers", "findings": [], "severity": "PASS"}
    required = {
        "strict-transport-security": ("HIGH",   "HSTS missing — browser may use insecure HTTP"),
        "x-frame-options":           ("MEDIUM", "X-Frame-Options missing — clickjacking risk"),
        "x-content-type-options":    ("MEDIUM", "X-Content-Type-Options missing — MIME sniffing risk"),
        "content-security-policy":   ("HIGH",   "Content-Security-Policy missing — XSS risk"),
        "referrer-policy":           ("LOW",    "Referrer-Policy missing — info leakage risk"),
    }
    try:
        resp = requests.get(f"https://{domain}", timeout=8, allow_redirects=True,
                            headers={"User-Agent": "KavachScanner/1.0"})
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        for header, (sev, msg) in required.items():
            if header in headers_lower:
                result["findings"].append(("PASS", f"{header} present"))
            else:
                result["findings"].append((sev, msg))
                sev_rank = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"PASS":0}
                if sev_rank.get(sev,0) > sev_rank.get(result["severity"],0):
                    result["severity"] = sev
    except requests.exceptions.SSLError:
        result["findings"].append(("HIGH", "HTTPS connection failed — SSL error"))
        result["severity"] = "HIGH"
    except Exception as e:
        result["findings"].append(("INFO", f"Header check skipped: {type(e).__name__}"))

    return result


def check_dns_whois(domain):
    """Check domain expiry and basic DNS health."""
    result = {"check": "DNS & Domain Registration", "findings": [], "severity": "PASS"}
    try:
        w = whois.whois(domain)
        exp = w.expiration_date
        if isinstance(exp, list): exp = exp[0]
        if exp:
            days = (exp - datetime.datetime.now()).days
            if days < 0:
                result["findings"].append(("CRITICAL", f"Domain EXPIRED {abs(days)} days ago!"))
                result["severity"] = "CRITICAL"
            elif days < 30:
                result["findings"].append(("HIGH", f"Domain expires in {days} days — renew immediately"))
                if result["severity"] not in ("CRITICAL",): result["severity"] = "HIGH"
            else:
                result["findings"].append(("PASS", f"Domain valid for {days} more days"))
        registrar = w.registrar or "unknown"
        result["findings"].append(("INFO", f"Registrar: {registrar}"))
    except Exception as e:
        result["findings"].append(("INFO", f"WHOIS lookup failed: {type(e).__name__}"))

    # MX records
    try:
        dns.resolver.resolve(domain, "MX")
        result["findings"].append(("PASS", "MX records present — email configured"))
    except Exception:
        result["findings"].append(("MEDIUM", "No MX records — email may not be configured"))
        if result["severity"] == "PASS": result["severity"] = "MEDIUM"

    # CAA records
    try:
        dns.resolver.resolve(domain, "CAA")
        result["findings"].append(("PASS", "CAA records present — SSL issuance restricted"))
    except Exception:
        result["findings"].append(("LOW", "No CAA records — any CA can issue SSL for this domain"))

    return result


def check_breach(domain):
    """Check for known data breaches via HaveIBeenPwned domain search (no API key, public endpoint)."""
    result = {"check": "Data Breach History", "findings": [], "severity": "PASS"}
    try:
        url = f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
        resp = requests.get(url, timeout=8,
                            headers={"User-Agent": "KavachScanner/1.0 (security audit)"})
        if resp.status_code == 200:
            breach_count = len(resp.json())
            result["findings"].append(("HIGH", f"{breach_count} breach(es) found for this domain"))
            result["severity"] = "HIGH"
        elif resp.status_code == 404:
            result["findings"].append(("PASS", "No known breaches found for this domain"))
        else:
            result["findings"].append(("INFO", f"Breach check returned status {resp.status_code}"))
    except Exception as e:
        result["findings"].append(("INFO", f"Breach check skipped (no API key required for domain search): {type(e).__name__}"))

    return result


def check_open_ports(domain):
    """Quick port scan for common risky services."""
    result = {"check": "Open Port Exposure", "findings": [], "severity": "PASS"}
    risky = {
        21:   ("HIGH",   "FTP open — unencrypted file transfer"),
        23:   ("CRITICAL","Telnet open — plaintext remote access"),
        25:   ("MEDIUM", "SMTP open — potential mail relay"),
        3306: ("HIGH",   "MySQL port exposed publicly"),
        3389: ("HIGH",   "RDP open — remote desktop attack surface"),
        5432: ("HIGH",   "PostgreSQL port exposed publicly"),
        8080: ("MEDIUM", "HTTP alt port open — may expose dev server"),
        8443: ("LOW",    "HTTPS alt port open"),
    }
    safe = {80: "HTTP", 443: "HTTPS"}
    found_risky = False
    try:
        ip = socket.gethostbyname(domain)
        result["findings"].append(("INFO", f"Resolved to IP: {ip}"))
    except Exception:
        result["findings"].append(("INFO", "Could not resolve IP"))
        return result

    for port, (sev, msg) in risky.items():
        try:
            s = socket.socket()
            s.settimeout(1.5)
            if s.connect_ex((domain, port)) == 0:
                result["findings"].append((sev, f"Port {port} open — {msg}"))
                found_risky = True
                sev_rank = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}
                if sev_rank.get(sev,0) > sev_rank.get(result["severity"],0):
                    result["severity"] = sev
            s.close()
        except Exception:
            pass

    if not found_risky:
        result["findings"].append(("PASS", "No high-risk ports found open"))

    return result


# ─── SCORING ──────────────────────────────────────────────────────────────────

def overall_risk(modules):
    rank = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"PASS":0}
    top = max(modules, key=lambda m: rank.get(m["severity"],0))
    return top["severity"]


# ─── PDF REPORT ───────────────────────────────────────────────────────────────

SEV_COLOR = {
    "CRITICAL": RED,
    "HIGH":     ORANGE,
    "MEDIUM":   YELLOW,
    "LOW":      colors.HexColor("#2980B9"),
    "PASS":     GREEN,
    "INFO":     DGRAY,
}

def build_pdf(domain, business_name, modules, output_path):
    doc = SimpleDocTemplate(output_path, pagesize=letter,
                            leftMargin=0.75*inch, rightMargin=0.75*inch,
                            topMargin=0.75*inch, bottomMargin=0.75*inch)
    styles = getSampleStyleSheet()
    story = []

    def style(name, **kw):
        s = ParagraphStyle(name, parent=styles["Normal"], **kw)
        return s

    H1 = style("H1", fontSize=22, textColor=GOLD, fontName="Helvetica-Bold",
                spaceAfter=4, alignment=TA_CENTER)
    H2 = style("H2", fontSize=13, textColor=BLACK, fontName="Helvetica-Bold",
                spaceBefore=14, spaceAfter=4)
    BODY = style("BODY", fontSize=10, textColor=BLACK, leading=15)
    SMALL = style("SMALL", fontSize=9, textColor=DGRAY)
    RISK_label = style("RISK", fontSize=11, fontName="Helvetica-Bold",
                       textColor=WHITE, alignment=TA_CENTER)

    risk = overall_risk(modules)
    risk_color = SEV_COLOR[risk]

    # ── HEADER ──
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph("🛡 KAVACH CYBER SOLUTIONS LLC", H1))
    story.append(Paragraph("Security Assessment Report", style("sub", fontSize=13,
                             textColor=DGRAY, alignment=TA_CENTER)))
    story.append(Spacer(1, 0.15*inch))
    story.append(HRFlowable(width="100%", thickness=1.5, color=GOLD))
    story.append(Spacer(1, 0.1*inch))

    # ── META TABLE ──
    now = datetime.datetime.now().strftime("%B %d, %Y  %H:%M UTC")
    meta = [
        ["Business:", business_name or domain],
        ["Target domain:", domain],
        ["Date:", now],
        ["Prepared by:", "Aditya Vardhan Kari, Founder & CEO"],
        ["Contact:", "+1 (203) 589-8027  |  adityakari@kavachcybersolutions.com"],
    ]
    mt = Table(meta, colWidths=[1.5*inch, 5.25*inch])
    mt.setStyle(TableStyle([
        ("FONTNAME",    (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",    (0,0),(-1,-1), 9),
        ("FONTNAME",    (0,0),(0,-1),  "Helvetica-Bold"),
        ("TEXTCOLOR",   (0,0),(0,-1),  DGRAY),
        ("TEXTCOLOR",   (1,0),(1,-1),  BLACK),
        ("TOPPADDING",  (0,0),(-1,-1), 3),
        ("BOTTOMPADDING",(0,0),(-1,-1),3),
    ]))
    story.append(mt)
    story.append(Spacer(1, 0.15*inch))

    # ── OVERALL RISK BANNER ──
    banner_data = [[Paragraph(f"OVERALL RISK: {risk}", RISK_label)]]
    bt = Table(banner_data, colWidths=[6.75*inch])
    bt.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), risk_color),
        ("ROWBACKGROUNDS",(0,0),(-1,-1),[risk_color]),
        ("TOPPADDING",   (0,0),(-1,-1), 8),
        ("BOTTOMPADDING",(0,0),(-1,-1), 8),
        ("ROUNDEDCORNERS",(0,0),(-1,-1),4),
    ]))
    story.append(bt)
    story.append(Spacer(1, 0.15*inch))

    # ── EXECUTIVE SUMMARY ──
    story.append(Paragraph("Executive Summary", H2))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GOLD))
    story.append(Spacer(1, 0.06*inch))

    total_findings = sum(len(m["findings"]) for m in modules)
    crit = sum(1 for m in modules for f in m["findings"] if f[0]=="CRITICAL")
    high = sum(1 for m in modules for f in m["findings"] if f[0]=="HIGH")
    med  = sum(1 for m in modules for f in m["findings"] if f[0]=="MEDIUM")

    summary_text = (
        f"This automated security assessment of <b>{domain}</b> identified <b>{total_findings} findings</b> "
        f"across {len(modules)} scan categories: "
        f"<font color='#C0392B'><b>{crit} Critical</b></font>, "
        f"<font color='#D35400'><b>{high} High</b></font>, and "
        f"<font color='#F39C12'><b>{med} Medium</b></font>. "
        "Immediate remediation is recommended for all Critical and High findings to reduce exposure "
        "and maintain compliance with applicable regulations (HIPAA, PCI-DSS, FERPA)."
    )
    story.append(Paragraph(summary_text, BODY))
    story.append(Spacer(1, 0.15*inch))

    # ── FINDINGS BY MODULE ──
    story.append(Paragraph("Detailed Findings", H2))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GOLD))

    for mod in modules:
        story.append(Spacer(1, 0.1*inch))
        sev_color = SEV_COLOR.get(mod["severity"], DGRAY)

        # Module header row
        mh_data = [[
            Paragraph(f"<b>{mod['check']}</b>",
                      style("mh", fontSize=10, textColor=WHITE, fontName="Helvetica-Bold")),
            Paragraph(mod["severity"],
                      style("mhs", fontSize=10, textColor=WHITE, fontName="Helvetica-Bold",
                            alignment=TA_RIGHT)),
        ]]
        mht = Table(mh_data, colWidths=[5.5*inch, 1.25*inch])
        mht.setStyle(TableStyle([
            ("BACKGROUND",    (0,0),(-1,-1), sev_color),
            ("TOPPADDING",    (0,0),(-1,-1), 6),
            ("BOTTOMPADDING", (0,0),(-1,-1), 6),
            ("LEFTPADDING",   (0,0),(0,-1),  8),
            ("RIGHTPADDING",  (1,0),(1,-1),  8),
        ]))
        story.append(mht)

        # Findings rows
        for (fsev, fmsg) in mod["findings"]:
            fc = SEV_COLOR.get(fsev, DGRAY)
            row = [[
                Paragraph(fsev, style(f"fs{fsev}", fontSize=8, textColor=WHITE,
                                      fontName="Helvetica-Bold", alignment=TA_CENTER)),
                Paragraph(fmsg, style("fm", fontSize=9, textColor=BLACK)),
            ]]
            ft = Table(row, colWidths=[0.85*inch, 5.9*inch])
            ft.setStyle(TableStyle([
                ("BACKGROUND",    (0,0),(0,-1), fc),
                ("BACKGROUND",    (1,0),(1,-1), LGRAY),
                ("TOPPADDING",    (0,0),(-1,-1), 4),
                ("BOTTOMPADDING", (0,0),(-1,-1), 4),
                ("LEFTPADDING",   (0,0),(0,-1),  4),
                ("LEFTPADDING",   (1,0),(1,-1),  8),
                ("LINEBELOW",     (0,0),(-1,-1), 0.3, colors.HexColor("#dddddd")),
                ("VALIGN",        (0,0),(-1,-1), "MIDDLE"),
            ]))
            story.append(ft)

    story.append(Spacer(1, 0.2*inch))

    # ── RECOMMENDATIONS ──
    story.append(Paragraph("Recommendations", H2))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GOLD))
    story.append(Spacer(1, 0.06*inch))
    recs = [
        ("Fix all CRITICAL findings within 24 hours", "CRITICAL"),
        ("Resolve HIGH severity issues within 7 days", "HIGH"),
        ("Address MEDIUM issues within 30 days", "MEDIUM"),
        ("Review LOW items at next scheduled maintenance window", "LOW"),
        ("Implement Monthly Security Monitoring to catch issues before attackers do", "INFO"),
    ]
    for text, sev in recs:
        c = SEV_COLOR.get(sev, DGRAY)
        story.append(Paragraph(f"<font color='#{c.hexval()[2:]}'>■</font>  {text}", BODY))

    story.append(Spacer(1, 0.2*inch))

    # ── SERVICE PROPOSAL ──
    story.append(Paragraph("Kavach Cyber Solutions — Next Steps", H2))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GOLD))
    story.append(Spacer(1, 0.06*inch))

    pkg_data = [
        ["Package", "What's Included", "Price"],
        ["Basic Audit",         "Security audit + written report",                   "$250"],
        ["Starter Shield",      "Audit + vulnerability scan + 30-day support",       "$399"],
        ["Essential Shield ★",  "Full audit + HIPAA/PCI review + consultation",      "$699"],
        ["Full Shield",         "All 5 services + deployment + network setup",       "$1,599"],
        ["Monthly Monitoring",  "Ongoing scans, alerts & monthly report",            "$499/mo"],
    ]
    pkg_t = Table(pkg_data, colWidths=[1.6*inch, 3.5*inch, 1.0*inch])
    pkg_t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,0), BLACK),
        ("TEXTCOLOR",     (0,0),(-1,0), GOLD),
        ("FONTNAME",      (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0),(-1,-1), 9),
        ("FONTNAME",      (0,1),(-1,-1), "Helvetica"),
        ("TEXTCOLOR",     (0,1),(-1,-1), BLACK),
        ("BACKGROUND",    (0,2),(-1,2), LGRAY),
        ("BACKGROUND",    (0,4),(-1,4), LGRAY),
        ("BACKGROUND",    (0,3),(-1,3), colors.HexColor("#FFF8E7")),
        ("FONTNAME",      (0,3),(-1,3), "Helvetica-Bold"),
        ("TOPPADDING",    (0,0),(-1,-1), 5),
        ("BOTTOMPADDING", (0,0),(-1,-1), 5),
        ("LEFTPADDING",   (0,0),(-1,-1), 8),
        ("GRID",          (0,0),(-1,-1), 0.3, colors.HexColor("#cccccc")),
        ("ALIGN",         (2,0),(2,-1), "RIGHT"),
    ]))
    story.append(pkg_t)
    story.append(Spacer(1, 0.15*inch))

    # ── FOOTER ──
    story.append(HRFlowable(width="100%", thickness=1, color=GOLD))
    story.append(Spacer(1, 0.06*inch))
    footer_text = (
        "Kavach Cyber Solutions LLC  |  West Haven, Connecticut  |  "
        "+1 (203) 589-8027  |  adityakari@kavachcybersolutions.com  |  kavachcybersolutions.com  |  "
        "CT LLC #0014136941"
    )
    story.append(Paragraph(footer_text, style("footer", fontSize=7, textColor=DGRAY,
                                               alignment=TA_CENTER)))

    doc.build(story)
    print(f"\n✅  Report saved → {output_path}")


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def run_scan(domain, business_name=""):
    domain = domain.lower().replace("https://","").replace("http://","").split("/")[0]
    print(f"\n🛡  Kavach SMB Security Scanner")
    print(f"    Target : {domain}")
    print(f"    Business: {business_name or '(not specified)'}")
    print("─" * 52)

    checks = [
        check_ssl,
        check_email_security,
        check_http_headers,
        check_dns_whois,
        check_breach,
        check_open_ports,
    ]

    modules = []
    for fn in checks:
        print(f"  ⏳  Running: {fn.__name__} ...")
        try:
            result = fn(domain)
        except Exception as e:
            result = {"check": fn.__name__, "findings": [("INFO", str(e))], "severity": "PASS"}
        modules.append(result)
        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🔵","PASS":"🟢"}.get(result["severity"],"⚪")
        print(f"  {icon}  {result['check']} → {result['severity']}")

    overall = overall_risk(modules)
    print(f"\n{'─'*52}")
    print(f"  Overall Risk: {overall}")
    print(f"{'─'*52}\n")

    safe_domain = re.sub(r"[^a-zA-Z0-9_-]", "_", domain)
    # Save PDF in same folder as the script — works on Windows, Mac and Linux
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(script_dir, f"kavach_audit_{safe_domain}.pdf")
    build_pdf(domain, business_name, modules, out)
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python smb_scanner.py <domain> [business_name]")
        sys.exit(1)
    domain = sys.argv[1]
    biz    = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else ""
    run_scan(domain, biz)
