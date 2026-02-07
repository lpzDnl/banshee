"""
B.A.N.S.H.E.E. Threat Intelligence Enricher
Automatic IP enrichment using free threat intel APIs.
"""

import os
import json
import logging
import requests
from datetime import datetime, timedelta
from models import get_db

logger = logging.getLogger("banshee.enricher")

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
GREYNOISE_KEY = os.getenv("GREYNOISE_API_KEY", "")
SHODAN_KEY = os.getenv("SHODAN_API_KEY", "")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

CACHE_TTL_HOURS = 24
REQUEST_TIMEOUT = 10


def _get_cached(conn, ip, source):
    """Check enrichment cache."""
    row = conn.execute("""
        SELECT data, fetched_at FROM enrichment_cache
        WHERE ip = ? AND source = ?
    """, (ip, source)).fetchone()

    if row:
        fetched = datetime.fromisoformat(row["fetched_at"])
        if datetime.utcnow() - fetched < timedelta(hours=CACHE_TTL_HOURS):
            return json.loads(row["data"])
    return None


def _set_cache(conn, ip, source, data):
    """Store enrichment result in cache."""
    conn.execute("""
        INSERT OR REPLACE INTO enrichment_cache (ip, source, data, fetched_at)
        VALUES (?, ?, ?, ?)
    """, (ip, source, json.dumps(data), datetime.utcnow().isoformat()))


def enrich_ip_basic(ip):
    """Free geolocation lookup (no API key needed)."""
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,"
            f"regionName,city,lat,lon,isp,org,as,hosting,proxy",
            timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country"),
                    "country_code": data.get("countryCode"),
                    "city": data.get("city"),
                    "region": data.get("regionName"),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                    "isp": data.get("isp"),
                    "org": data.get("org"),
                    "asn": data.get("as"),
                    "is_datacenter": data.get("hosting", False),
                    "is_proxy": data.get("proxy", False),
                }
    except Exception as e:
        logger.warning(f"ip-api lookup failed for {ip}: {e}")
    return None


def enrich_ip_abuseipdb(ip):
    """AbuseIPDB lookup."""
    if not ABUSEIPDB_KEY:
        return None
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "abuse_reports": data.get("totalReports", 0),
                "is_tor": data.get("isTor", False),
                "usage_type": data.get("usageType", ""),
                "domain": data.get("domain", ""),
                "last_reported": data.get("lastReportedAt", ""),
            }
    except Exception as e:
        logger.warning(f"AbuseIPDB lookup failed for {ip}: {e}")
    return None


def enrich_ip_greynoise(ip):
    """GreyNoise community API lookup."""
    if not GREYNOISE_KEY:
        # Try community API (no key needed)
        try:
            resp = requests.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                timeout=REQUEST_TIMEOUT
            )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "classification": data.get("classification", "unknown"),
                    "name": data.get("name", ""),
                    "noise": data.get("noise", False),
                    "riot": data.get("riot", False),
                    "link": data.get("link", ""),
                }
        except Exception as e:
            logger.warning(f"GreyNoise community lookup failed for {ip}: {e}")
        return None

    try:
        resp = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": GREYNOISE_KEY},
            timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            data = resp.json()
            return {
                "classification": data.get("classification", "unknown"),
                "name": data.get("name", ""),
                "noise": data.get("noise", False),
                "riot": data.get("riot", False),
                "tags": data.get("tags", []),
                "link": data.get("link", ""),
            }
    except Exception as e:
        logger.warning(f"GreyNoise lookup failed for {ip}: {e}")
    return None


def enrich_file_virustotal(sha256):
    """VirusTotal file hash lookup."""
    if not VT_KEY:
        return None
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": VT_KEY},
            timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            return {
                "score": f"{malicious}/{total}",
                "malicious": malicious,
                "total_engines": total,
                "type_description": attrs.get("type_description", ""),
                "popular_threat_name": attrs.get("popular_threat_classification", {})
                    .get("suggested_threat_label", ""),
                "tags": attrs.get("tags", []),
            }
    except Exception as e:
        logger.warning(f"VirusTotal lookup failed for {sha256}: {e}")
    return None


def classify_threat(attacker_data, sessions_data):
    """Classify an attacker based on behavior patterns."""
    score = attacker_data.get("abuse_score", 0) or 0
    session_count = attacker_data.get("session_count", 0) or 0
    total_commands = 0
    has_downloads = False
    has_persistence = False
    has_lateral = False

    for s in sessions_data:
        total_commands += s.get("command_count", 0) or 0

    conn = get_db()
    for s in sessions_data:
        sid = s["id"] if isinstance(s, dict) else s[0]
        cats = conn.execute("""
            SELECT DISTINCT category FROM commands WHERE session_id = ?
        """, (sid,)).fetchall()
        for c in cats:
            cat = c["category"] if isinstance(c, dict) else c[0]
            if cat == "download":
                has_downloads = True
            elif cat == "persist":
                has_persistence = True
            elif cat == "lateral":
                has_lateral = True
    conn.close()

    # Classification logic
    if has_downloads and has_persistence:
        return "advanced"
    if has_lateral:
        return "advanced"
    if has_downloads:
        return "targeted"
    if total_commands > 20 and session_count > 3:
        return "targeted"
    if total_commands > 5:
        return "script_kiddie"
    if session_count > 5 and total_commands < 3:
        return "botnet"
    if score > 80:
        return "botnet"
    return "scanner"


def enrich_attacker(ip):
    """Full enrichment pipeline for an attacker IP."""
    conn = get_db()

    # Check if recently enriched
    attacker = conn.execute(
        "SELECT * FROM attackers WHERE ip = ?", (ip,)
    ).fetchone()

    if attacker and attacker["last_enriched"]:
        enriched = datetime.fromisoformat(attacker["last_enriched"])
        if datetime.utcnow() - enriched < timedelta(hours=CACHE_TTL_HOURS):
            conn.close()
            return  # Already enriched recently

    # Basic geolocation
    geo = _get_cached(conn, ip, "ip-api") or enrich_ip_basic(ip)
    if geo:
        _set_cache(conn, ip, "ip-api", geo)
        conn.execute("""
            UPDATE attackers SET
                country = ?, country_code = ?, city = ?, region = ?,
                lat = ?, lon = ?, isp = ?, org = ?, asn = ?,
                is_datacenter = ?, is_proxy = ?
            WHERE ip = ?
        """, (
            geo.get("country"), geo.get("country_code"),
            geo.get("city"), geo.get("region"),
            geo.get("lat"), geo.get("lon"),
            geo.get("isp"), geo.get("org"), geo.get("asn"),
            geo.get("is_datacenter", False), geo.get("is_proxy", False),
            ip
        ))

    # AbuseIPDB
    abuse = _get_cached(conn, ip, "abuseipdb") or enrich_ip_abuseipdb(ip)
    if abuse:
        _set_cache(conn, ip, "abuseipdb", abuse)
        conn.execute("""
            UPDATE attackers SET
                abuse_score = ?, abuse_reports = ?, is_tor = ?
            WHERE ip = ?
        """, (abuse.get("abuse_score"), abuse.get("abuse_reports"),
              abuse.get("is_tor", False), ip))

    # GreyNoise
    gn = _get_cached(conn, ip, "greynoise") or enrich_ip_greynoise(ip)
    if gn:
        _set_cache(conn, ip, "greynoise", gn)
        conn.execute("""
            UPDATE attackers SET
                greynoise_classification = ?, greynoise_name = ?,
                greynoise_tags = ?, is_known_scanner = ?
            WHERE ip = ?
        """, (
            gn.get("classification"), gn.get("name"),
            json.dumps(gn.get("tags", [])),
            gn.get("noise", False), ip
        ))

    # Classify threat
    sessions = conn.execute(
        "SELECT * FROM sessions WHERE src_ip = ?", (ip,)
    ).fetchall()
    threat_class = classify_threat(
        dict(conn.execute("SELECT * FROM attackers WHERE ip = ?", (ip,)).fetchone()),
        [dict(s) for s in sessions]
    )
    conn.execute(
        "UPDATE attackers SET threat_class = ?, last_enriched = ? WHERE ip = ?",
        (threat_class, datetime.utcnow().isoformat(), ip)
    )

    conn.commit()
    conn.close()
    logger.info(f"Enriched {ip}: {geo.get('country') if geo else '?'} | "
                f"abuse={abuse.get('abuse_score') if abuse else '?'} | "
                f"class={threat_class}")


def enrich_all_pending():
    """Enrich all attackers that haven't been enriched recently."""
    conn = get_db()
    pending = conn.execute("""
        SELECT ip FROM attackers
        WHERE last_enriched IS NULL
           OR last_enriched < datetime('now', '-24 hours')
        LIMIT 20
    """).fetchall()
    conn.close()

    enriched = 0
    for row in pending:
        try:
            enrich_attacker(row["ip"])
            enriched += 1
        except Exception as e:
            logger.error(f"Failed to enrich {row['ip']}: {e}")

    return enriched
