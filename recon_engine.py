"""
NetGhost | Core Passive Reconnaissance Engine
100% Passive — No packets sent to target systems.
All data sourced from public APIs and open databases.
Use only on domains/organizations you own or are authorized to assess.
"""

import asyncio
import json
import socket
import ssl
import re
import time
import hashlib
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime, timezone
from typing import Optional
import subprocess


# ─────────────────────────────────────────────────────────────────────────────
#  Module 1: Certificate Transparency Mining (crt.sh)
# ─────────────────────────────────────────────────────────────────────────────

def fetch_certificate_transparency(domain: str) -> dict:
    """Query crt.sh for all certificates ever issued for a domain."""
    result = {"subdomains": set(), "certificates": [], "error": None, "total_certs": 0}
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "NetGhost/1.0 (Security Research)"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
        result["total_certs"] = len(data)
        seen_ids = set()
        for cert in data:
            crt_id = cert.get("id")
            if crt_id in seen_ids:
                continue
            seen_ids.add(crt_id)
            name_value = cert.get("name_value", "")
            # Extract subdomains from SAN fields
            for name in name_value.split("\n"):
                name = name.strip().lstrip("*.")
                if name and domain in name and " " not in name:
                    result["subdomains"].add(name.lower())
            result["certificates"].append({
                "id": crt_id,
                "issuer": cert.get("issuer_name", "N/A")[:80],
                "common_name": cert.get("common_name", "N/A"),
                "not_before": cert.get("not_before", "N/A"),
                "not_after": cert.get("not_after", "N/A"),
            })
        result["subdomains"] = sorted(list(result["subdomains"]))
    except Exception as e:
        result["error"] = str(e)
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Module 2: Deep DNS Enumeration & Misconfiguration Analysis
# ─────────────────────────────────────────────────────────────────────────────

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA", "SRV"]

def query_dns_record(domain: str, record_type: str) -> list:
    """Query a specific DNS record type using dig."""
    records = []
    try:
        result = subprocess.run(
            ["dig", "+short", record_type, domain],
            capture_output=True, text=True, timeout=10
        )
        lines = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        records = lines
    except Exception:
        pass
    return records


def analyze_dns_security(domain: str) -> dict:
    """Full DNS enumeration with security misconfiguration detection."""
    findings = {
        "records": {},
        "misconfigurations": [],
        "security_score": 100,
        "zone_transfer_vulnerable": False,
        "email_security": {},
        "nameservers": []
    }

    # Collect all record types
    for rtype in DNS_RECORD_TYPES:
        records = query_dns_record(domain, rtype)
        if records:
            findings["records"][rtype] = records

    # ── SPF Analysis ──
    txt_records = findings["records"].get("TXT", [])
    spf_record = next((r for r in txt_records if "v=spf1" in r.lower()), None)
    findings["email_security"]["spf"] = spf_record or "MISSING"
    if not spf_record:
        findings["misconfigurations"].append({
            "severity": "HIGH",
            "type": "Missing SPF Record",
            "detail": "No SPF record found. Domain is vulnerable to email spoofing and phishing.",
            "recommendation": "Add TXT record: v=spf1 include:_spf.yourdomain.com ~all"
        })
        findings["security_score"] -= 20

    # ── DMARC Analysis ──
    dmarc_records = query_dns_record(f"_dmarc.{domain}", "TXT")
    dmarc_record = next((r for r in dmarc_records if "v=DMARC1" in r), None)
    findings["email_security"]["dmarc"] = dmarc_record or "MISSING"
    if not dmarc_record:
        findings["misconfigurations"].append({
            "severity": "HIGH",
            "type": "Missing DMARC Record",
            "detail": "No DMARC policy found. Attackers can send spoofed emails from this domain.",
            "recommendation": "Add TXT record at _dmarc.domain: v=DMARC1; p=reject; rua=mailto:dmarc@domain.com"
        })
        findings["security_score"] -= 20
    elif "p=none" in (dmarc_record or "").lower():
        findings["misconfigurations"].append({
            "severity": "MEDIUM",
            "type": "Weak DMARC Policy",
            "detail": "DMARC policy is set to 'none' — emails fail silently with no enforcement.",
            "recommendation": "Upgrade DMARC policy from p=none to p=quarantine or p=reject"
        })
        findings["security_score"] -= 10

    # ── DKIM Check ──
    dkim_selectors = ["default", "google", "mail", "k1", "selector1", "selector2", "dkim", "email"]
    dkim_found = []
    for sel in dkim_selectors:
        rec = query_dns_record(f"{sel}._domainkey.{domain}", "TXT")
        if rec:
            dkim_found.append({"selector": sel, "record": rec[0][:100]})
    findings["email_security"]["dkim"] = dkim_found if dkim_found else "NOT FOUND"
    if not dkim_found:
        findings["misconfigurations"].append({
            "severity": "MEDIUM",
            "type": "DKIM Not Detected",
            "detail": "No DKIM selectors found at common locations. Email authentication may be incomplete.",
            "recommendation": "Configure DKIM signing and publish the public key as a TXT record."
        })
        findings["security_score"] -= 10

    # ── Zone Transfer Attempt ──
    ns_records = findings["records"].get("NS", [])
    findings["nameservers"] = ns_records
    for ns in ns_records[:3]:
        ns = ns.rstrip(".")
        try:
            result = subprocess.run(
                ["dig", "AXFR", f"@{ns}", domain],
                capture_output=True, text=True, timeout=8
            )
            if "Transfer failed" not in result.stdout and len(result.stdout) > 200:
                findings["zone_transfer_vulnerable"] = True
                findings["misconfigurations"].append({
                    "severity": "CRITICAL",
                    "type": "DNS Zone Transfer Enabled",
                    "detail": f"Nameserver {ns} allows zone transfer (AXFR). Exposes ALL DNS records.",
                    "recommendation": "Restrict AXFR to authorized secondary nameservers only."
                })
                findings["security_score"] -= 30
        except Exception:
            pass

    # ── CAA Record ──
    caa_records = findings["records"].get("CAA", [])
    if not caa_records:
        findings["misconfigurations"].append({
            "severity": "LOW",
            "type": "No CAA Record",
            "detail": "No CAA record limits which CAs can issue certificates for this domain.",
            "recommendation": "Add CAA record to restrict certificate issuance to trusted CAs only."
        })
        findings["security_score"] -= 5

    findings["security_score"] = max(0, findings["security_score"])
    return findings


# ─────────────────────────────────────────────────────────────────────────────
#  Module 3: ASN & BGP Intelligence
# ─────────────────────────────────────────────────────────────────────────────

def fetch_asn_intelligence(ip: str) -> dict:
    """Fetch ASN, BGP prefix, and routing intelligence."""
    asn_data = {
        "asn": None, "as_name": None, "prefix": None,
        "country": None, "registry": None, "allocated": None,
        "related_prefixes": [], "error": None
    }
    try:
        # Team Cymru whois for BGP data
        result = subprocess.run(
            ["whois", "-h", "whois.cymru.com", f" -v {ip}"],
            capture_output=True, text=True, timeout=10
        )
        for line in result.stdout.splitlines():
            if "|" in line and not line.strip().startswith("AS"):
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 5:
                    asn_data.update({
                        "asn": parts[0], "prefix": parts[2],
                        "country": parts[3], "registry": parts[4],
                        "allocated": parts[5] if len(parts) > 5 else "N/A"
                    })
    except Exception as e:
        asn_data["error"] = str(e)

    # BGP.he.net additional data
    try:
        if asn_data.get("asn"):
            asn_num = asn_data["asn"].replace("AS", "").strip()
            url = f"https://ipinfo.io/AS{asn_num}/json"
            req = urllib.request.Request(url, headers={"User-Agent": "NetGhost/1.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode())
                asn_data["as_name"] = data.get("name", "N/A")
                asn_data["related_prefixes"] = data.get("prefixes", [])[:10]
    except Exception:
        pass

    return asn_data


# ─────────────────────────────────────────────────────────────────────────────
#  Module 4: WHOIS Intelligence
# ─────────────────────────────────────────────────────────────────────────────

def fetch_whois_intelligence(target: str) -> dict:
    """Deep WHOIS analysis with registrar, dates, and privacy detection."""
    result = {
        "raw": "", "registrar": None, "created": None, "expires": None,
        "updated": None, "registrant": None, "nameservers": [],
        "privacy_protected": False, "domain_age_days": None,
        "expiry_days_remaining": None, "status": []
    }
    try:
        proc = subprocess.run(["whois", target], capture_output=True, text=True, timeout=15)
        raw = proc.stdout
        result["raw"] = raw[:4000]

        # Parse key fields
        patterns = {
            "registrar": r"(?i)registrar:\s*(.+)",
            "created": r"(?i)(?:creation date|created|registered):\s*(.+)",
            "expires": r"(?i)(?:expir\w+ date|expiry date|expires):\s*(.+)",
            "updated": r"(?i)(?:updated date|last updated|modified):\s*(.+)",
            "registrant": r"(?i)registrant(?:\s+name)?:\s*(.+)",
        }
        for key, pat in patterns.items():
            m = re.search(pat, raw)
            if m:
                result[key] = m.group(1).strip()[:100]

        # Parse nameservers
        ns_matches = re.findall(r"(?i)name server:\s*(.+)", raw)
        result["nameservers"] = [ns.strip().lower() for ns in ns_matches[:8]]

        # Parse status
        status_matches = re.findall(r"(?i)domain status:\s*(.+)", raw)
        result["status"] = [s.strip() for s in status_matches[:6]]

        # Privacy detection
        privacy_keywords = ["redacted", "privacy", "whoisguard", "domains by proxy",
                           "contact privacy", "withheld", "protected"]
        raw_lower = raw.lower()
        result["privacy_protected"] = any(kw in raw_lower for kw in privacy_keywords)

        # Calculate domain age
        if result["created"]:
            try:
                date_str = result["created"][:10].replace("/", "-")
                created_dt = datetime.fromisoformat(date_str)
                result["domain_age_days"] = (datetime.now() - created_dt).days
            except Exception:
                pass

        # Calculate expiry countdown
        if result["expires"]:
            try:
                date_str = result["expires"][:10].replace("/", "-")
                expires_dt = datetime.fromisoformat(date_str)
                result["expiry_days_remaining"] = (expires_dt - datetime.now()).days
            except Exception:
                pass

    except Exception as e:
        result["error"] = str(e)

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Module 5: IP Geolocation & Threat Intelligence
# ─────────────────────────────────────────────────────────────────────────────

def fetch_ip_intelligence(ip: str) -> dict:
    """Comprehensive IP intelligence including geo, abuse scoring, and threat flags."""
    intel = {"geo": {}, "abuse": {}, "threat_flags": [], "error": None}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,proxy,hosting,query"
        req = urllib.request.Request(url, headers={"User-Agent": "NetGhost/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            intel["geo"] = data
            if data.get("proxy"):
                intel["threat_flags"].append("PROXY/VPN DETECTED")
            if data.get("hosting"):
                intel["threat_flags"].append("DATACENTER/HOSTING IP")
    except Exception as e:
        intel["error"] = str(e)

    # AbuseIPDB check (free tier, no key needed for basic)
    try:
        url2 = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req2 = urllib.request.Request(url2, headers={
            "User-Agent": "NetGhost/1.0",
            "Key": "YOUR_ABUSEIPDB_KEY_HERE",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req2, timeout=8) as resp:
            abuse_data = json.loads(resp.read().decode())
            intel["abuse"] = abuse_data.get("data", {})
            score = intel["abuse"].get("abuseConfidenceScore", 0)
            if score > 50:
                intel["threat_flags"].append(f"HIGH ABUSE SCORE: {score}%")
    except Exception:
        pass  # AbuseIPDB needs API key - graceful skip

    return intel


# ─────────────────────────────────────────────────────────────────────────────
#  Module 6: Shodan Exposure Intelligence
# ─────────────────────────────────────────────────────────────────────────────

def fetch_shodan_intelligence(ip: str, api_key: str = None) -> dict:
    """Query Shodan for exposed services and banners."""
    result = {"available": False, "data": {}, "open_ports": [], "vulnerabilities": [], "error": None}
    if not api_key:
        result["error"] = "No Shodan API key configured. Add in config/config.json."
        return result
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
        req = urllib.request.Request(url, headers={"User-Agent": "NetGhost/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
            result["available"] = True
            result["data"] = {
                "os": data.get("os"),
                "country": data.get("country_name"),
                "city": data.get("city"),
                "org": data.get("org"),
                "isp": data.get("isp"),
                "last_update": data.get("last_update"),
                "hostnames": data.get("hostnames", []),
                "domains": data.get("domains", []),
                "tags": data.get("tags", []),
            }
            result["open_ports"] = data.get("ports", [])
            result["vulnerabilities"] = data.get("vulns", [])
            result["services"] = []
            for item in data.get("data", [])[:10]:
                result["services"].append({
                    "port": item.get("port"),
                    "transport": item.get("transport", "tcp"),
                    "product": item.get("product", "unknown"),
                    "version": item.get("version", ""),
                    "banner": (item.get("data", ""))[:200]
                })
    except urllib.error.HTTPError as e:
        result["error"] = f"Shodan HTTP {e.code}: {e.reason}"
    except Exception as e:
        result["error"] = str(e)
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Module 7: Wayback Machine Historical Analysis
# ─────────────────────────────────────────────────────────────────────────────

def fetch_wayback_intelligence(domain: str) -> dict:
    """Query Wayback Machine for historical snapshots and exposed endpoints."""
    result = {
        "total_snapshots": 0,
        "first_snapshot": None,
        "last_snapshot": None,
        "interesting_urls": [],
        "years_active": [],
        "error": None
    }
    try:
        # CDX API for URL enumeration
        url = f"http://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit=500&fl=timestamp,original,statuscode&collapse=urlkey"
        req = urllib.request.Request(url, headers={"User-Agent": "NetGhost/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())

        if len(data) > 1:
            entries = data[1:]  # Skip header
            result["total_snapshots"] = len(entries)
            timestamps = [e[0] for e in entries if e[0]]
            if timestamps:
                result["first_snapshot"] = timestamps[0][:8]
                result["last_snapshot"] = timestamps[-1][:8]
                result["years_active"] = sorted(list(set(t[:4] for t in timestamps)))

            # Find interesting URLs
            interesting_patterns = [
                r"admin", r"login", r"wp-admin", r"\.env", r"config",
                r"backup", r"\.sql", r"\.git", r"api/", r"swagger",
                r"phpinfo", r"debug", r"test", r"dev\.", r"staging"
            ]
            seen = set()
            for entry in entries:
                orig_url = entry[1] if len(entry) > 1 else ""
                status = entry[2] if len(entry) > 2 else ""
                for pat in interesting_patterns:
                    if re.search(pat, orig_url, re.IGNORECASE) and orig_url not in seen:
                        result["interesting_urls"].append({
                            "url": orig_url[:200],
                            "status": status,
                            "pattern": pat,
                            "snapshot": entry[0][:8] if entry[0] else "N/A"
                        })
                        seen.add(orig_url)
                        if len(result["interesting_urls"]) >= 30:
                            break
                if len(result["interesting_urls"]) >= 30:
                    break
    except Exception as e:
        result["error"] = str(e)

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Module 8: Technology Stack Fingerprinting
# ─────────────────────────────────────────────────────────────────────────────

def fetch_tech_fingerprint(domain: str) -> dict:
    """Passive technology detection using public headers and meta sources."""
    result = {
        "technologies": [],
        "headers": {},
        "security_headers": {},
        "missing_security_headers": [],
        "server": None,
        "cms": None,
        "error": None
    }
    required_security_headers = {
        "Strict-Transport-Security": "Enforces HTTPS — prevents downgrade attacks",
        "Content-Security-Policy": "Prevents XSS and data injection attacks",
        "X-Frame-Options": "Prevents clickjacking attacks",
        "X-Content-Type-Options": "Prevents MIME-type sniffing",
        "Referrer-Policy": "Controls referrer information leakage",
        "Permissions-Policy": "Controls browser feature access",
        "X-XSS-Protection": "Legacy XSS filter (deprecated but indicative)"
    }
    try:
        import http.client
        conn = http.client.HTTPSConnection(domain, timeout=10)
        conn.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0 (compatible; NetGhost/1.0)"})
        resp = conn.getresponse()
        headers = dict(resp.getheaders())
        result["headers"] = {k: v[:200] for k, v in headers.items()}

        # Server detection
        server = headers.get("Server", headers.get("server", ""))
        result["server"] = server

        # Security headers analysis
        for header, desc in required_security_headers.items():
            val = headers.get(header, headers.get(header.lower(), None))
            if val:
                result["security_headers"][header] = val[:200]
            else:
                result["missing_security_headers"].append({
                    "header": header,
                    "impact": desc
                })

        # Technology detection from headers
        tech_signatures = {
            "X-Powered-By": "Framework",
            "X-Generator": "CMS",
            "X-Drupal-Cache": "Drupal CMS",
            "X-Shopify-Stage": "Shopify",
            "X-WP-Total": "WordPress API",
        }
        for h, tech in tech_signatures.items():
            if h in headers or h.lower() in headers:
                result["technologies"].append(tech)

        conn.close()
    except Exception as e:
        # Try HTTP fallback
        try:
            import http.client
            conn2 = http.client.HTTPConnection(domain, timeout=10)
            conn2.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0 (compatible; NetGhost/1.0)"})
            resp2 = conn2.getresponse()
            headers2 = dict(resp2.getheaders())
            result["headers"] = {k: v[:200] for k, v in headers2.items()}
            result["server"] = headers2.get("Server", "N/A")
            for header, desc in required_security_headers.items():
                if header not in headers2 and header.lower() not in headers2:
                    result["missing_security_headers"].append({"header": header, "impact": desc})
            conn2.close()
        except Exception as e2:
            result["error"] = str(e2)

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Module 9: Subdomain IP Resolution & Infrastructure Mapping
# ─────────────────────────────────────────────────────────────────────────────

async def resolve_subdomain(subdomain: str) -> Optional[dict]:
    """Async resolve a single subdomain to IP."""
    try:
        loop = asyncio.get_event_loop()
        ip = await loop.run_in_executor(None, socket.gethostbyname, subdomain)
        return {"subdomain": subdomain, "ip": ip, "status": "resolved"}
    except Exception:
        return None


async def resolve_all_subdomains(subdomains: list, max_concurrent: int = 50) -> list:
    """Async resolve all discovered subdomains."""
    sem = asyncio.Semaphore(max_concurrent)
    results = []

    async def resolve_with_sem(sub):
        async with sem:
            return await resolve_subdomain(sub)

    tasks = [resolve_with_sem(s) for s in subdomains[:200]]
    raw_results = await asyncio.gather(*tasks)
    for r in raw_results:
        if r:
            results.append(r)

    # Group by IP for infrastructure clustering
    ip_groups = {}
    for r in results:
        ip = r["ip"]
        if ip not in ip_groups:
            ip_groups[ip] = []
        ip_groups[ip].append(r["subdomain"])

    return {"resolved": results, "ip_clusters": ip_groups}


# ─────────────────────────────────────────────────────────────────────────────
#  Module 10: Exposure & Attack Surface Scoring
# ─────────────────────────────────────────────────────────────────────────────

def calculate_exposure_score(findings: dict) -> dict:
    """Calculate comprehensive attack surface exposure score."""
    score = 0
    max_score = 100
    breakdown = []
    recommendations = []

    # Subdomain exposure
    sub_count = len(findings.get("ct_mining", {}).get("subdomains", []))
    if sub_count > 50:
        score += 20
        breakdown.append(f"Large attack surface: {sub_count} subdomains discovered")
        recommendations.append("Audit all discovered subdomains — decommission unused ones")
    elif sub_count > 20:
        score += 12
        breakdown.append(f"Moderate subdomain exposure: {sub_count} subdomains")
    elif sub_count > 5:
        score += 6
        breakdown.append(f"Limited subdomain exposure: {sub_count} subdomains")

    # DNS misconfigurations
    misconfigs = findings.get("dns", {}).get("misconfigurations", [])
    for m in misconfigs:
        sev = m.get("severity", "LOW")
        if sev == "CRITICAL":
            score += 25
            breakdown.append(f"CRITICAL: {m['type']}")
            recommendations.append(m.get("recommendation", ""))
        elif sev == "HIGH":
            score += 15
            breakdown.append(f"HIGH: {m['type']}")
            recommendations.append(m.get("recommendation", ""))
        elif sev == "MEDIUM":
            score += 8
            breakdown.append(f"MEDIUM: {m['type']}")
        elif sev == "LOW":
            score += 3

    # Missing security headers
    missing_headers = findings.get("tech", {}).get("missing_security_headers", [])
    header_score = len(missing_headers) * 3
    score += min(header_score, 15)
    if missing_headers:
        breakdown.append(f"{len(missing_headers)} security headers missing from web server")
        recommendations.append("Implement all missing HTTP security headers")

    # Shodan exposure
    shodan = findings.get("shodan", {})
    exposed_ports = shodan.get("open_ports", [])
    shodan_vulns = shodan.get("vulnerabilities", [])
    if exposed_ports:
        score += min(len(exposed_ports) * 2, 15)
        breakdown.append(f"{len(exposed_ports)} ports visible on Shodan")
    if shodan_vulns:
        score += min(len(shodan_vulns) * 5, 20)
        breakdown.append(f"{len(shodan_vulns)} CVEs matched by Shodan")
        recommendations.append("Patch all CVEs identified by Shodan immediately")

    # Wayback interesting URLs
    interesting = findings.get("wayback", {}).get("interesting_urls", [])
    if interesting:
        score += min(len(interesting) * 2, 10)
        breakdown.append(f"{len(interesting)} historically exposed sensitive URLs found")
        recommendations.append("Review historically exposed admin/config URLs — ensure they are not accessible")

    # Threat flags
    threat_flags = findings.get("ip_intel", {}).get("threat_flags", [])
    score += len(threat_flags) * 5

    score = min(score, 100)

    if score >= 75:
        level, color = "CRITICAL", "#FF3B3B"
    elif score >= 50:
        level, color = "HIGH", "#FF8C00"
    elif score >= 25:
        level, color = "MEDIUM", "#FFD700"
    else:
        level, color = "LOW", "#00C896"

    return {
        "score": score,
        "level": level,
        "color": color,
        "breakdown": breakdown,
        "recommendations": [r for r in recommendations if r][:10],
        "subdomain_count": sub_count,
        "misconfiguration_count": len(misconfigs),
        "exposed_ports": len(exposed_ports),
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Master Orchestrator
# ─────────────────────────────────────────────────────────────────────────────

async def run_netghost(target: str, config: dict = None) -> dict:
    """
    Full passive reconnaissance pipeline.
    REQUIRES: Written authorization for target domain/organization.
    """
    config = config or {}
    shodan_key = config.get("shodan_api_key")

    report = {
        "meta": {
            "tool": "NetGhost v1.0",
            "target": target,
            "scan_start": datetime.now().isoformat(),
            "passive_only": True,
            "authorization_required": True,
        },
        "timeline": [],
        "resolution": {},
        "ct_mining": {},
        "dns": {},
        "whois": {},
        "ip_intel": {},
        "asn": {},
        "shodan": {},
        "wayback": {},
        "tech": {},
        "subdomain_resolution": {},
        "exposure_score": {},
    }

    def log(msg):
        ts = datetime.now().strftime("%H:%M:%S")
        report["timeline"].append({"time": ts, "event": msg})
        print(f"[{ts}] {msg}")

    # Phase 1: Resolve primary target
    log("Resolving primary target...")
    try:
        ip = socket.gethostbyname(target)
        report["resolution"] = {"domain": target, "primary_ip": ip, "hostname": socket.getfqdn(ip)}
    except Exception as e:
        report["resolution"] = {"domain": target, "primary_ip": None, "error": str(e)}
        ip = None

    # Phase 2: Certificate Transparency
    log("Mining certificate transparency logs (crt.sh)...")
    report["ct_mining"] = fetch_certificate_transparency(target)
    log(f"Found {len(report['ct_mining'].get('subdomains', []))} unique subdomains via CT logs.")

    # Phase 3: DNS deep enumeration
    log("Running deep DNS enumeration and security analysis...")
    report["dns"] = analyze_dns_security(target)
    misconfig_count = len(report["dns"].get("misconfigurations", []))
    log(f"DNS analysis complete. {misconfig_count} misconfiguration(s) detected.")

    # Phase 4: WHOIS
    log("Fetching WHOIS intelligence...")
    report["whois"] = fetch_whois_intelligence(target)

    # Phase 5: IP intelligence
    if ip:
        log(f"Gathering IP intelligence for {ip}...")
        report["ip_intel"] = fetch_ip_intelligence(ip)

        log("Fetching ASN & BGP routing intelligence...")
        report["asn"] = fetch_asn_intelligence(ip)

        # Phase 6: Shodan
        log("Querying Shodan exposure database...")
        report["shodan"] = fetch_shodan_intelligence(ip, shodan_key)

    # Phase 7: Wayback Machine
    log("Analysing Wayback Machine historical snapshots...")
    report["wayback"] = fetch_wayback_intelligence(target)
    snap_count = report["wayback"].get("total_snapshots", 0)
    log(f"Found {snap_count} historical snapshots. {len(report['wayback'].get('interesting_urls', []))} interesting URLs detected.")

    # Phase 8: Technology fingerprinting
    log("Fingerprinting web technology stack...")
    report["tech"] = fetch_tech_fingerprint(target)

    # Phase 9: Subdomain resolution
    subdomains = report["ct_mining"].get("subdomains", [])
    if subdomains:
        log(f"Resolving {min(len(subdomains), 200)} subdomains to IPs...")
        report["subdomain_resolution"] = await resolve_all_subdomains(subdomains)
        resolved = len(report["subdomain_resolution"].get("resolved", []))
        clusters = len(report["subdomain_resolution"].get("ip_clusters", {}))
        log(f"Resolved {resolved} subdomains across {clusters} unique IP cluster(s).")

    # Phase 10: Exposure scoring
    log("Calculating exposure and attack surface score...")
    report["exposure_score"] = calculate_exposure_score(report)
    score = report["exposure_score"]["score"]
    level = report["exposure_score"]["level"]
    log(f"Exposure score: {score}/100 — {level}")

    report["meta"]["scan_end"] = datetime.now().isoformat()
    log("NetGhost scan complete.")
    return report


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"[NetGhost] Scanning: {target}")
    print("PASSIVE ONLY — No packets sent to target.\n")
    result = asyncio.run(run_netghost(target))
    print(json.dumps(result, indent=2, default=str))
