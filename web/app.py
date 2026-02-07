"""
B.A.N.S.H.E.E.
Behavioral Analysis Network for Security & Hostile Entity Examination

Main web application — analyst dashboard.
"""

import os
import json
import logging
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request, abort
from dotenv import load_dotenv
from apscheduler.schedulers.background import BackgroundScheduler

from models import init_db, get_db, get_dashboard_stats, get_session_detail, get_attacker_profile
from session_parser import parse_cowrie_log
from enricher import enrich_all_pending, enrich_attacker, enrich_file_virustotal
from telegram_alerts import (
    alert_new_session, alert_login_success,
    alert_suspicious_activity, alert_file_captured, alert_session_ended
)

load_dotenv()

# --- Logging ---
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(name)s %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("banshee")

# --- App ---
app = Flask(__name__)
app.secret_key = os.getenv("BANSHEE_SECRET_KEY", "banshee-dev-key")

COWRIE_LOG_DIR = os.getenv("COWRIE_LOG_DIR", "/data/cowrie-logs")
TTY_LOG_DIR = os.getenv("TTY_LOG_DIR", "/data/tty")
QUARANTINE_DIR = os.getenv("QUARANTINE_DIR", "/data/quarantine")
PORT = int(os.getenv("BANSHEE_PORT", 8444))


# --- Background tasks ---
def scheduled_parse():
    """Parse new Cowrie logs periodically."""
    try:
        processed, errors = parse_cowrie_log(COWRIE_LOG_DIR)
        if processed > 0:
            logger.info(f"Parsed {processed} events ({errors} errors)")
    except Exception as e:
        logger.error(f"Parse error: {e}")


def scheduled_enrich():
    """Enrich pending attacker IPs."""
    try:
        count = enrich_all_pending()
        if count > 0:
            logger.info(f"Enriched {count} attackers")
    except Exception as e:
        logger.error(f"Enrichment error: {e}")


scheduler = BackgroundScheduler()
scheduler.add_job(scheduled_parse, "interval", seconds=15, id="parse")
scheduler.add_job(scheduled_enrich, "interval", minutes=2, id="enrich")


# --- Helpers ---
def format_duration(seconds):
    """Format seconds into human-readable duration."""
    if not seconds:
        return "0s"
    seconds = float(seconds)
    if seconds < 60:
        return f"{int(seconds)}s"
    elif seconds < 3600:
        return f"{int(seconds/60)}m {int(seconds%60)}s"
    else:
        return f"{int(seconds/3600)}h {int((seconds%3600)/60)}m"


def risk_color(score):
    """Return CSS class for risk score."""
    if not score:
        return "low"
    if score >= 70:
        return "critical"
    elif score >= 40:
        return "medium"
    else:
        return "low"


def threat_badge(threat_class):
    """Return display info for threat class."""
    badges = {
        "advanced": {"label": "ADVANCED", "color": "#dc2626"},
        "targeted": {"label": "TARGETED", "color": "#ea580c"},
        "script_kiddie": {"label": "SCRIPT KIDDIE", "color": "#ca8a04"},
        "botnet": {"label": "BOTNET", "color": "#9333ea"},
        "scanner": {"label": "SCANNER", "color": "#6b7280"},
        "unknown": {"label": "UNKNOWN", "color": "#6b7280"},
    }
    return badges.get(threat_class, badges["unknown"])


# Template filters
app.jinja_env.filters["duration"] = format_duration
app.jinja_env.filters["risk_color"] = risk_color
app.jinja_env.globals["threat_badge"] = threat_badge
app.jinja_env.globals["now"] = datetime.utcnow


# ============================================================
# ROUTES
# ============================================================

@app.route("/")
def dashboard():
    """Main dashboard — operations center."""
    conn = get_db()
    stats = get_dashboard_stats(conn)
    conn.close()
    return render_template("dashboard.html", stats=stats)


@app.route("/sessions")
def sessions_list():
    """All sessions — searchable and filterable."""
    conn = get_db()
    page = request.args.get("page", 1, type=int)
    per_page = 50
    offset = (page - 1) * per_page

    # Filters
    ip_filter = request.args.get("ip", "")
    risk_filter = request.args.get("risk", "")
    date_from = request.args.get("from", "")
    date_to = request.args.get("to", "")

    query = """
        SELECT s.*, a.country, a.country_code, a.city, a.isp, a.threat_class
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE 1=1
    """
    params = []

    if ip_filter:
        query += " AND s.src_ip LIKE ?"
        params.append(f"%{ip_filter}%")
    if risk_filter == "high":
        query += " AND s.risk_score >= 70"
    elif risk_filter == "medium":
        query += " AND s.risk_score >= 40 AND s.risk_score < 70"
    elif risk_filter == "low":
        query += " AND s.risk_score < 40"
    if date_from:
        query += " AND s.start_time >= ?"
        params.append(date_from)
    if date_to:
        query += " AND s.start_time <= ?"
        params.append(date_to)

    # Count
    count_query = query.replace(
        "SELECT s.*, a.country, a.country_code, a.city, a.isp, a.threat_class",
        "SELECT COUNT(*) as total"
    )
    total = conn.execute(count_query, params).fetchone()["total"]

    query += " ORDER BY s.start_time DESC LIMIT ? OFFSET ?"
    params.extend([per_page, offset])

    sessions = conn.execute(query, params).fetchall()
    conn.close()

    total_pages = (total + per_page - 1) // per_page

    return render_template("sessions.html",
                           sessions=sessions, page=page,
                           total_pages=total_pages, total=total,
                           ip_filter=ip_filter, risk_filter=risk_filter)


@app.route("/session/<session_id>")
def session_detail(session_id):
    """Individual session detail with replay."""
    conn = get_db()
    data = get_session_detail(conn, session_id)
    conn.close()

    if not data:
        abort(404)

    return render_template("session_detail.html", **data)


@app.route("/attackers")
def attackers_list():
    """All attacker profiles."""
    conn = get_db()
    sort = request.args.get("sort", "last_seen")
    order = request.args.get("order", "desc")

    valid_sorts = ["last_seen", "session_count", "abuse_score", "first_seen"]
    if sort not in valid_sorts:
        sort = "last_seen"

    attackers = conn.execute(f"""
        SELECT * FROM attackers
        ORDER BY {sort} {order}
        LIMIT 200
    """).fetchall()
    conn.close()

    return render_template("attackers.html", attackers=attackers, sort=sort, order=order)


@app.route("/attacker/<ip>")
def attacker_profile(ip):
    """Individual attacker profile."""
    conn = get_db()
    data = get_attacker_profile(conn, ip)
    conn.close()

    if not data:
        abort(404)

    return render_template("attacker_profile.html", **data)


@app.route("/credentials")
def credentials_view():
    """Credential intelligence."""
    conn = get_db()

    top_usernames = conn.execute("""
        SELECT username, COUNT(*) as attempts,
               SUM(CASE WHEN success THEN 1 ELSE 0 END) as successes
        FROM credentials
        GROUP BY username ORDER BY attempts DESC LIMIT 30
    """).fetchall()

    top_passwords = conn.execute("""
        SELECT password, COUNT(*) as attempts,
               SUM(CASE WHEN success THEN 1 ELSE 0 END) as successes
        FROM credentials
        GROUP BY password ORDER BY attempts DESC LIMIT 30
    """).fetchall()

    top_combos = conn.execute("""
        SELECT username, password, COUNT(*) as attempts
        FROM credentials
        GROUP BY username, password ORDER BY attempts DESC LIMIT 30
    """).fetchall()

    recent = conn.execute("""
        SELECT c.*, s.src_ip FROM credentials c
        JOIN sessions s ON c.session_id = s.id
        ORDER BY c.timestamp DESC LIMIT 100
    """).fetchall()

    conn.close()
    return render_template("credentials.html",
                           top_usernames=top_usernames,
                           top_passwords=top_passwords,
                           top_combos=top_combos,
                           recent=recent)


@app.route("/captures")
def captures_view():
    """Captured files / malware lab."""
    conn = get_db()
    captures = conn.execute("""
        SELECT cap.*, s.src_ip, a.country
        FROM captures cap
        JOIN sessions s ON cap.session_id = s.id
        LEFT JOIN attackers a ON s.src_ip = a.ip
        ORDER BY cap.timestamp DESC
        LIMIT 100
    """).fetchall()
    conn.close()
    return render_template("captures.html", captures=captures)


@app.route("/analytics")
def analytics_view():
    """Analytics and trends."""
    conn = get_db()

    # Sessions per day (last 30 days)
    daily = conn.execute("""
        SELECT date(start_time) as day, COUNT(*) as count
        FROM sessions
        WHERE start_time >= datetime('now', '-30 days')
        GROUP BY day ORDER BY day
    """).fetchall()

    # Hourly heatmap
    hourly = conn.execute("""
        SELECT strftime('%w', start_time) as dow,
               strftime('%H', start_time) as hour,
               COUNT(*) as count
        FROM sessions
        GROUP BY dow, hour
    """).fetchall()

    # Top command categories
    categories = conn.execute("""
        SELECT category, COUNT(*) as count
        FROM commands
        GROUP BY category ORDER BY count DESC
    """).fetchall()

    # Attack source countries
    countries = conn.execute("""
        SELECT a.country, a.country_code, COUNT(s.id) as sessions,
               COUNT(DISTINCT s.src_ip) as unique_ips
        FROM sessions s
        JOIN attackers a ON s.src_ip = a.ip
        WHERE a.country IS NOT NULL
        GROUP BY a.country ORDER BY sessions DESC LIMIT 20
    """).fetchall()

    # Top ISPs
    isps = conn.execute("""
        SELECT a.isp, COUNT(s.id) as sessions,
               COUNT(DISTINCT s.src_ip) as unique_ips
        FROM sessions s
        JOIN attackers a ON s.src_ip = a.ip
        WHERE a.isp IS NOT NULL
        GROUP BY a.isp ORDER BY sessions DESC LIMIT 15
    """).fetchall()

    conn.close()
    return render_template("analytics.html",
                           daily=daily, hourly=hourly,
                           categories=categories,
                           countries=countries, isps=isps)


# ============================================================
# API ENDPOINTS
# ============================================================

@app.route("/api/stats")
def api_stats():
    """Quick stats for AJAX updates."""
    conn = get_db()

    active = conn.execute("""
        SELECT COUNT(*) as count FROM sessions
        WHERE end_time IS NULL AND start_time >= datetime('now', '-1 hour')
    """).fetchone()

    total = conn.execute("SELECT COUNT(*) as count FROM sessions").fetchone()
    today = conn.execute("""
        SELECT COUNT(*) as count FROM sessions
        WHERE start_time >= date('now')
    """).fetchone()

    conn.close()
    return jsonify({
        "active_sessions": active["count"],
        "total_sessions": total["count"],
        "today_sessions": today["count"],
        "status": "active",
        "timestamp": datetime.utcnow().isoformat(),
    })


@app.route("/api/live-sessions")
def api_live_sessions():
    """Get currently active sessions."""
    conn = get_db()
    sessions = conn.execute("""
        SELECT s.*, a.country, a.city, a.isp
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.end_time IS NULL
          AND s.start_time >= datetime('now', '-2 hours')
        ORDER BY s.start_time DESC
    """).fetchall()
    conn.close()
    return jsonify([dict(s) for s in sessions])


@app.route("/api/session/<session_id>/commands")
def api_session_commands(session_id):
    """Get commands for a session (for live view)."""
    conn = get_db()
    commands = conn.execute("""
        SELECT * FROM commands WHERE session_id = ?
        ORDER BY timestamp
    """, (session_id,)).fetchall()
    conn.close()
    return jsonify([dict(c) for c in commands])


@app.route("/api/enrich/<ip>", methods=["POST"])
def api_enrich_ip(ip):
    """Manually trigger enrichment for an IP."""
    try:
        enrich_attacker(ip)
        return jsonify({"status": "ok", "ip": ip})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/session/<session_id>/notes", methods=["POST"])
def api_session_notes(session_id):
    """Add analyst notes to a session."""
    conn = get_db()
    notes = request.json.get("notes", "")
    conn.execute(
        "UPDATE sessions SET notes = ? WHERE id = ?",
        (notes, session_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/session/<session_id>/tags", methods=["POST"])
def api_session_tags(session_id):
    """Update tags on a session."""
    conn = get_db()
    tags = request.json.get("tags", [])
    conn.execute(
        "UPDATE sessions SET tags = ? WHERE id = ?",
        (json.dumps(tags), session_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


# ============================================================
# STARTUP
# ============================================================

if __name__ == "__main__":
    logger.info("=" * 50)
    logger.info("B.A.N.S.H.E.E. v0.1")
    logger.info("Behavioral Analysis Network for Security")
    logger.info("& Hostile Entity Examination")
    logger.info("=" * 50)

    # Initialize database
    init_db()
    logger.info("Database initialized")

    # Run initial parse
    scheduled_parse()

    # Start background scheduler
    scheduler.start()
    logger.info("Background scheduler started")
    logger.info(f"Dashboard: http://0.0.0.0:{PORT}")

    app.run(host="0.0.0.0", port=PORT, debug=False)
