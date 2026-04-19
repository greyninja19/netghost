"""
NetGhost | PDF Report Generator
Generates professional passive reconnaissance reports.
"""

import os
import json
from datetime import datetime

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                    Table, TableStyle, HRFlowable, PageBreak)
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    RL = True
except ImportError:
    RL = False

REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")

def generate_pdf(result: dict) -> str:
    if not RL:
        raise RuntimeError("reportlab not installed. Run: pip install reportlab")

    os.makedirs(REPORTS_DIR, exist_ok=True)
    target = result.get("meta", {}).get("target", "unknown")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"netghost_{target}_{ts}.pdf")

    # Colors
    VOID   = colors.HexColor("#06080F")
    DEEP   = colors.HexColor("#0B1120")
    PANEL  = colors.HexColor("#101825")
    ACCENT = colors.HexColor("#00C896")
    CYAN   = colors.HexColor("#00AAFF")
    RED    = colors.HexColor("#FF3B3B")
    ORANGE = colors.HexColor("#FF8C00")
    GOLD   = colors.HexColor("#FFD700")
    WHITE  = colors.HexColor("#E8F4FF")
    MUTED  = colors.HexColor("#7090A8")
    BORDER = colors.HexColor("#1E3040")

    RISK_C = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": GOLD, "LOW": ACCENT}

    doc = SimpleDocTemplate(path, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm, topMargin=14*mm, bottomMargin=14*mm)

    def st(name, **kw): return ParagraphStyle(name, **kw)

    S = {
        "title":   st("T",  fontSize=30, textColor=ACCENT, fontName="Helvetica-Bold", alignment=TA_CENTER, spaceAfter=4),
        "sub":     st("S",  fontSize=11, textColor=CYAN,   fontName="Helvetica",      alignment=TA_CENTER),
        "section": st("SC", fontSize=13, textColor=ACCENT, fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=5),
        "body":    st("B",  fontSize=8,  textColor=WHITE,  fontName="Helvetica",      spaceAfter=3, leading=13),
        "label":   st("L",  fontSize=8,  textColor=CYAN,   fontName="Helvetica-Bold"),
        "mono":    st("M",  fontSize=7,  textColor=ACCENT, fontName="Courier",        leading=11),
        "warn":    st("W",  fontSize=9,  textColor=RED,    fontName="Helvetica-Bold", alignment=TA_CENTER),
        "muted":   st("MU", fontSize=7,  textColor=MUTED,  fontName="Helvetica",      alignment=TA_CENTER),
    }

    nb = colors.HexColor("#FFFFFF")
    noBorder = {"top": nb, "bottom": nb, "left": nb, "right": nb}

    def nborders():
        from reportlab.platypus import TableStyle
        return TableStyle([
            ("LINEABOVE",   (0,0),(-1,-1), 0, nb),
            ("LINEBELOW",   (0,0),(-1,-1), 0, nb),
            ("LINEBEFORE",  (0,0),(-1,-1), 0, nb),
            ("LINEAFTER",   (0,0),(-1,-1), 0, nb),
        ])

    def kv(k, v, vc=WHITE):
        t = Table([[Paragraph(k, S["label"]), Paragraph(str(v)[:120], S["body"])]], colWidths=[45*mm, 115*mm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,-1), DEEP),
            ("LINEBELOW", (0,0), (-1,0), 0.3, BORDER),
            ("PADDING", (0,0), (-1,-1), 4),
        ]))
        return t

    E = []

    meta   = result.get("meta", {})
    exp    = result.get("exposure_score", {})
    ct     = result.get("ct_mining", {})
    dns    = result.get("dns", {})
    whois  = result.get("whois", {})
    geo    = result.get("ip_intel", {}).get("geo", {})
    asn    = result.get("asn", {})
    shodan = result.get("shodan", {})
    wb     = result.get("wayback", {})
    tech   = result.get("tech", {})
    subs   = result.get("subdomain_resolution", {})
    tl     = result.get("timeline", [])

    # Cover
    E.append(Spacer(1, 15*mm))
    E.append(Paragraph("NETGHOST", S["title"]))
    E.append(Paragraph("Passive Network Reconnaissance Report", S["sub"]))
    E.append(Spacer(1, 5*mm))
    E.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    E.append(Spacer(1, 5*mm))

    risk_level = exp.get("level", "N/A")
    risk_color = RISK_C.get(risk_level, MUTED)

    cover_data = [
        ["TARGET DOMAIN", meta.get("target", "N/A")],
        ["PRIMARY IP", result.get("resolution", {}).get("primary_ip", "N/A")],
        ["SCAN DATE", (meta.get("scan_start") or "N/A")[:19].replace("T", " ")],
        ["SCAN TYPE", "100% PASSIVE — No active probing"],
        ["CLASSIFICATION", "CONFIDENTIAL — AUTHORIZED USE ONLY"],
    ]
    ct_table = Table(cover_data, colWidths=[50*mm, 110*mm])
    ct_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0),(0,-1), PANEL),
        ("BACKGROUND",  (1,0),(1,-1), DEEP),
        ("TEXTCOLOR",   (0,0),(0,-1), CYAN),
        ("TEXTCOLOR",   (1,0),(1,-1), WHITE),
        ("FONTNAME",    (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",    (0,0),(-1,-1), 8),
        ("GRID",        (0,0),(-1,-1), 0.4, BORDER),
        ("PADDING",     (0,0),(-1,-1), 6),
        ("BACKGROUND",  (1,4),(1,4), colors.HexColor("#2A0000")),
        ("TEXTCOLOR",   (1,4),(1,4), RED),
        ("FONTNAME",    (1,4),(1,4), "Helvetica-Bold"),
    ]))
    E.append(ct_table)
    E.append(Spacer(1, 6*mm))

    risk_tbl = Table([[f"EXPOSURE LEVEL: {risk_level}", f"SCORE: {exp.get('score', 0)}/100"]],
                     colWidths=[85*mm, 75*mm])
    risk_tbl.setStyle(TableStyle([
        ("BACKGROUND",  (0,0),(-1,-1), risk_color),
        ("TEXTCOLOR",   (0,0),(-1,-1), colors.HexColor("#000000")),
        ("FONTNAME",    (0,0),(-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",    (0,0),(-1,-1), 13),
        ("ALIGN",       (0,0),(-1,-1), "CENTER"),
        ("PADDING",     (0,0),(-1,-1), 10),
    ]))
    E.append(risk_tbl)
    E.append(PageBreak())

    # ── Executive Summary ──
    E.append(Paragraph("01. EXECUTIVE SUMMARY", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))

    breakdown = exp.get("breakdown", [])
    summary = (
        f"NetGhost passive reconnaissance of <b>{meta.get('target')}</b> identified "
        f"<b>{len(ct.get('subdomains',[]))} unique subdomains</b> via certificate transparency, "
        f"<b>{len(dns.get('misconfigurations',[]))} DNS misconfiguration(s)</b>, "
        f"<b>{len(tech.get('missing_security_headers',[]))} missing security headers</b>, and "
        f"<b>{len(wb.get('interesting_urls',[]))} historically exposed sensitive URL(s)</b>. "
        f"Overall attack surface exposure is rated <b>{risk_level}</b> ({exp.get('score',0)}/100)."
    )
    E.append(Paragraph(summary, S["body"]))
    E.append(Spacer(1, 3*mm))
    if breakdown:
        E.append(Paragraph("Risk Breakdown:", S["label"]))
        for b in breakdown:
            E.append(Paragraph(f"  ▸  {b}", S["body"]))
    E.append(Spacer(1, 3*mm))
    recs = exp.get("recommendations", [])
    if recs:
        E.append(Paragraph("Top Recommendations:", S["label"]))
        for r in recs[:6]:
            E.append(Paragraph(f"  ✦  {r}", S["body"]))

    E.append(Spacer(1, 5*mm))

    # ── Infrastructure ──
    E.append(Paragraph("02. INFRASTRUCTURE INTELLIGENCE", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))

    infra_data = [["FIELD", "VALUE"],
        ["Country", f"{geo.get('country','N/A')} ({geo.get('countryCode','')})"],
        ["City / Region", f"{geo.get('city','N/A')} / {geo.get('regionName','N/A')}"],
        ["ISP", geo.get("isp","N/A")], ["Organization", geo.get("org","N/A")],
        ["AS Number", geo.get("as","N/A")], ["ASN Name", asn.get("as_name","N/A")],
        ["BGP Prefix", asn.get("prefix","N/A")], ["Registry", asn.get("registry","N/A")],
        ["Proxy/VPN", str(geo.get("proxy",False))], ["Hosting/DC", str(geo.get("hosting",False))],
        ["Domain Age", f"{whois.get('domain_age_days','N/A')} days" if whois.get('domain_age_days') else "N/A"],
        ["Registrar", whois.get("registrar","N/A")],
        ["Privacy Protected", str(whois.get("privacy_protected","N/A"))],
        ["Expires In", f"{whois.get('expiry_days_remaining','N/A')} days" if whois.get('expiry_days_remaining') else "N/A"],
    ]
    it = Table(infra_data, colWidths=[55*mm, 105*mm])
    it.setStyle(TableStyle([
        ("BACKGROUND",  (0,0),(-1,0), colors.HexColor("#002A1A")),
        ("TEXTCOLOR",   (0,0),(-1,0), ACCENT), ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
        ("BACKGROUND",  (0,1),(0,-1), PANEL), ("TEXTCOLOR",(0,1),(0,-1), CYAN),
        ("BACKGROUND",  (1,1),(1,-1), DEEP),  ("TEXTCOLOR",(1,1),(1,-1), WHITE),
        ("FONTSIZE",    (0,0),(-1,-1), 8), ("GRID",(0,0),(-1,-1),0.4,BORDER),
        ("PADDING",     (0,0),(-1,-1), 5),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[DEEP, colors.HexColor("#0D1520")]),
    ]))
    E.append(it)
    E.append(Spacer(1, 5*mm))

    # ── CT Subdomains ──
    E.append(Paragraph("03. CERTIFICATE TRANSPARENCY — SUBDOMAINS", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))
    subs_list = ct.get("subdomains", [])
    E.append(Paragraph(f"Total certificates indexed: {ct.get('total_certs',0)} | Unique subdomains discovered: {len(subs_list)}", S["body"]))
    E.append(Spacer(1, 2*mm))
    if subs_list:
        cols = 3
        rows = [subs_list[i:i+cols] for i in range(0, min(len(subs_list),90), cols)]
        sub_table = Table([[Paragraph(s[:40], S["mono"]) for s in row] + [Paragraph("",S["mono"])]*(cols-len(row)) for row in rows],
                          colWidths=[55*mm]*cols)
        sub_table.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,-1), DEEP),
            ("GRID",(0,0),(-1,-1),0.3,BORDER), ("PADDING",(0,0),(-1,-1),3),
        ]))
        E.append(sub_table)

    E.append(PageBreak())

    # ── DNS ──
    E.append(Paragraph("04. DNS SECURITY ANALYSIS", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))
    E.append(Paragraph(f"DNS Security Score: {dns.get('security_score',100)}/100 | Misconfigurations: {len(dns.get('misconfigurations',[]))}", S["body"]))
    E.append(Spacer(1, 2*mm))

    misconfigs = dns.get("misconfigurations", [])
    if misconfigs:
        mc_data = [["SEVERITY", "TYPE", "RECOMMENDATION"]]
        for m in misconfigs:
            mc_data.append([m.get("severity","N/A"), m.get("type","N/A"), m.get("recommendation","N/A")[:80]])
        mct = Table(mc_data, colWidths=[22*mm, 55*mm, 83*mm])
        sev_map = {"CRITICAL": colors.HexColor("#3A0000"), "HIGH": colors.HexColor("#2A1500"),
                   "MEDIUM": colors.HexColor("#2A2500"), "LOW": PANEL}
        mct.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#2A0000")),("TEXTCOLOR",(0,0),(-1,0),RED),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
            ("FONTSIZE",(0,0),(-1,-1),7.5),("GRID",(0,0),(-1,-1),0.4,BORDER),("PADDING",(0,0),(-1,-1),5),
        ]))
        E.append(mct)

    E.append(Spacer(1, 4*mm))

    # Email security
    email = dns.get("email_security", {})
    E.append(Paragraph("Email Security Configuration:", S["label"]))
    for k, v in [("SPF", email.get("spf","N/A")), ("DMARC", email.get("dmarc","N/A"))]:
        status = "MISSING" if v in ("MISSING", "NOT FOUND", None) else "PRESENT"
        col = ACCENT if status == "PRESENT" else RED
        E.append(Paragraph(f"  {k}: <font color='{'#00C896' if status=='PRESENT' else '#FF3B3B'}'>{status}</font> — {str(v)[:100]}", S["body"]))

    E.append(Spacer(1, 5*mm))

    # ── Wayback ──
    E.append(Paragraph("05. HISTORICAL EXPOSURE (WAYBACK MACHINE)", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))
    E.append(Paragraph(f"Total snapshots archived: {wb.get('total_snapshots',0)} | First seen: {wb.get('first_snapshot','N/A')} | Last seen: {wb.get('last_snapshot','N/A')}", S["body"]))
    E.append(Paragraph(f"Years active: {', '.join(wb.get('years_active',[]))}", S["body"]))
    E.append(Spacer(1, 2*mm))

    interesting = wb.get("interesting_urls", [])
    if interesting:
        E.append(Paragraph(f"Historically Exposed Sensitive URLs ({len(interesting)}):", S["label"]))
        ui_data = [["URL", "PATTERN", "STATUS", "SNAPSHOT"]]
        for u in interesting[:20]:
            ui_data.append([u.get("url","")[:70], u.get("pattern",""), u.get("status","N/A"), u.get("snapshot","N/A")])
        ut = Table(ui_data, colWidths=[85*mm, 28*mm, 20*mm, 27*mm])
        ut.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#2A0000")),("TEXTCOLOR",(0,0),(-1,0),ORANGE),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),7),
            ("GRID",(0,0),(-1,-1),0.3,BORDER),("PADDING",(0,0),(-1,-1),4),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[DEEP,colors.HexColor("#0D1520")]),
        ]))
        E.append(ut)

    E.append(PageBreak())

    # ── Tech ──
    E.append(Paragraph("06. TECHNOLOGY & SECURITY HEADERS", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 3*mm))
    E.append(Paragraph(f"Web Server: {tech.get('server','N/A')} | Missing Security Headers: {len(tech.get('missing_security_headers',[]))}", S["body"]))
    E.append(Spacer(1, 2*mm))
    missing_h = tech.get("missing_security_headers", [])
    if missing_h:
        hd = [["HEADER", "SECURITY IMPACT"]]
        for h in missing_h:
            hd.append([h.get("header",""), h.get("impact","")[:90]])
        ht = Table(hd, colWidths=[65*mm, 95*mm])
        ht.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#002A1A")),("TEXTCOLOR",(0,0),(-1,0),ACCENT),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),7.5),
            ("GRID",(0,0),(-1,-1),0.3,BORDER),("PADDING",(0,0),(-1,-1),4),
        ]))
        E.append(ht)

    E.append(Spacer(1, 5*mm))

    # ── Scan timeline ──
    E.append(Paragraph("07. SCAN ACTIVITY LOG", S["section"]))
    E.append(HRFlowable(width="100%", thickness=0.5, color=CYAN))
    E.append(Spacer(1, 2*mm))
    for entry in tl:
        E.append(Paragraph(f"<font color='#00C896'>[{entry['time']}]</font>  {entry['event']}", S["body"]))

    E.append(Spacer(1, 8*mm))
    E.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    E.append(Spacer(1, 3*mm))
    E.append(Paragraph("GENERATED BY NETGHOST v1.0  ·  PASSIVE RECONNAISSANCE ONLY  ·  AUTHORIZED USE ONLY", S["warn"]))
    E.append(Paragraph(f"Report: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}", S["muted"]))

    doc.build(E)
    return path
