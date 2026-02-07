"""
B.A.N.S.H.E.E. Telegram Alerts
Sends real-time notifications for honeypot events.
"""

import os
import logging
import requests
from datetime import datetime
from models import get_db

logger = logging.getLogger("banshee.telegram")

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
API_URL = f"https://api.telegram.org/bot{BOT_TOKEN}"


def send_message(text, parse_mode="HTML"):
    """Send a Telegram message."""
    if not BOT_TOKEN or not CHAT_ID:
        logger.warning("Telegram not configured")
        return False

    try:
        resp = requests.post(
            f"{API_URL}/sendMessage",
            json={
                "chat_id": CHAT_ID,
                "text": text,
                "parse_mode": parse_mode,
                "disable_web_page_preview": True,
            },
            timeout=10
        )
        if resp.status_code == 200:
            return True
        else:
            logger.error(f"Telegram send failed: {resp.status_code} {resp.text}")
            return False
    except Exception as e:
        logger.error(f"Telegram send error: {e}")
        return False


def alert_new_session(session_id):
    """Alert when an attacker starts a session."""
    conn = get_db()
    session = conn.execute("""
        SELECT s.*, a.country, a.city, a.isp, a.abuse_score
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.id = ?
    """, (session_id,)).fetchone()
    conn.close()

    if not session:
        return

    country = session["country"] or "Unknown"
    city = session["city"] or ""
    isp = session["isp"] or "Unknown ISP"
    abuse = session["abuse_score"]
    abuse_str = f" | Abuse: {abuse}%" if abuse else ""

    location = f"{city}, {country}" if city else country

    text = (
        f"🔴 <b>BANSHEE — New Intruder</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"IP: <code>{session['src_ip']}</code>\n"
        f"Location: {location}\n"
        f"ISP: {isp}{abuse_str}\n"
        f"SSH Client: <code>{session['ssh_version'] or 'unknown'}</code>\n"
        f"Session: <code>{session_id[:12]}</code>"
    )
    send_message(text)


def alert_login_success(session_id, username, password):
    """Alert when an attacker successfully logs in."""
    conn = get_db()
    session = conn.execute("""
        SELECT s.*, a.country, a.city
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.id = ?
    """, (session_id,)).fetchone()
    conn.close()

    if not session:
        return

    country = session["country"] or "Unknown"
    city = session["city"] or ""
    location = f"{city}, {country}" if city else country

    text = (
        f"🟡 <b>BANSHEE — Intruder Logged In</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"IP: <code>{session['src_ip']}</code> ({location})\n"
        f"Credentials: <code>{username}:{password}</code>\n"
        f"Session: <code>{session_id[:12]}</code>\n\n"
        f"⚡ Attacker now has shell access"
    )
    send_message(text)


def alert_suspicious_activity(session_id, command, category):
    """Alert on suspicious commands."""
    conn = get_db()
    session = conn.execute("""
        SELECT s.src_ip, a.country FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.id = ?
    """, (session_id,)).fetchone()
    conn.close()

    if not session:
        return

    emoji_map = {
        "download": "📥",
        "persist": "🔒",
        "lateral": "↔️",
        "exfil": "📤",
        "crypto": "⛏️",
        "destructive": "💣",
    }
    emoji = emoji_map.get(category, "⚠️")

    text = (
        f"{emoji} <b>BANSHEE — Suspicious Activity</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"IP: <code>{session['src_ip']}</code> ({session['country'] or '?'})\n"
        f"Category: <b>{category.upper()}</b>\n"
        f"Command: <code>{command[:200]}</code>\n"
        f"Session: <code>{session_id[:12]}</code>"
    )
    send_message(text)


def alert_file_captured(session_id, filename, sha256, source_url):
    """Alert when a file is captured."""
    text = (
        f"📦 <b>BANSHEE — File Captured</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"File: <code>{filename}</code>\n"
        f"SHA256: <code>{sha256[:16]}...</code>\n"
        f"Source: <code>{source_url or 'local upload'}</code>\n"
        f"Session: <code>{session_id[:12]}</code>"
    )
    send_message(text)


def alert_session_ended(session_id):
    """Summary alert when a session ends."""
    conn = get_db()
    session = conn.execute("""
        SELECT s.*, a.country, a.city, a.threat_class
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.id = ?
    """, (session_id,)).fetchone()
    conn.close()

    if not session:
        return

    duration = session["duration_seconds"] or 0
    if duration < 60:
        dur_str = f"{int(duration)}s"
    elif duration < 3600:
        dur_str = f"{int(duration/60)}m {int(duration%60)}s"
    else:
        dur_str = f"{int(duration/3600)}h {int((duration%3600)/60)}m"

    risk = session["risk_score"] or 0
    if risk >= 70:
        risk_emoji = "🔴"
    elif risk >= 40:
        risk_emoji = "🟡"
    else:
        risk_emoji = "🟢"

    country = session["country"] or "Unknown"
    threat = session["threat_class"] or "unknown"

    text = (
        f"🟢 <b>BANSHEE — Session Ended</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"IP: <code>{session['src_ip']}</code> ({country})\n"
        f"Duration: {dur_str}\n"
        f"Commands: {session['command_count'] or 0}\n"
        f"Files captured: {session['files_downloaded'] or 0}\n"
        f"{risk_emoji} Risk: {risk}/100 | Class: {threat}\n"
        f"Session: <code>{session_id[:12]}</code>"
    )
    send_message(text)
