"""
B.A.N.S.H.E.E. Database Models
Behavioral Analysis Network for Security & Hostile Entity Examination
"""

import sqlite3
import os
import json
from datetime import datetime

DB_PATH = os.getenv("BANSHEE_DB", "/data/banshee.db")


def get_db():
    """Get a database connection with row factory."""
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """Initialize database schema."""
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            start_time DATETIME,
            end_time DATETIME,
            duration_seconds REAL,
            src_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            ssh_version TEXT,
            ssh_hassh TEXT,
            login_success BOOLEAN DEFAULT 0,
            login_user TEXT,
            login_pass TEXT,
            command_count INTEGER DEFAULT 0,
            tty_log TEXT,
            tty_size TEXT,
            files_downloaded INTEGER DEFAULT 0,
            risk_score INTEGER DEFAULT 0,
            tags TEXT DEFAULT '[]',
            notes TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS attackers (
            ip TEXT PRIMARY KEY,
            first_seen DATETIME,
            last_seen DATETIME,
            session_count INTEGER DEFAULT 0,
            total_commands INTEGER DEFAULT 0,
            country TEXT,
            country_code TEXT,
            city TEXT,
            region TEXT,
            lat REAL,
            lon REAL,
            asn TEXT,
            isp TEXT,
            org TEXT,
            abuse_score INTEGER,
            abuse_reports INTEGER,
            greynoise_classification TEXT,
            greynoise_name TEXT,
            greynoise_tags TEXT,
            is_tor BOOLEAN DEFAULT 0,
            is_vpn BOOLEAN DEFAULT 0,
            is_proxy BOOLEAN DEFAULT 0,
            is_datacenter BOOLEAN DEFAULT 0,
            is_known_scanner BOOLEAN DEFAULT 0,
            threat_class TEXT DEFAULT 'unknown',
            last_enriched DATETIME
        );

        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            timestamp DATETIME,
            username TEXT,
            password TEXT,
            success BOOLEAN DEFAULT 0,
            FOREIGN KEY (session_id) REFERENCES sessions(id)
        );

        CREATE TABLE IF NOT EXISTS commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            timestamp DATETIME,
            input TEXT,
            output TEXT,
            category TEXT DEFAULT 'unknown',
            is_suspicious BOOLEAN DEFAULT 0,
            FOREIGN KEY (session_id) REFERENCES sessions(id)
        );

        CREATE TABLE IF NOT EXISTS captures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            timestamp DATETIME,
            filename TEXT,
            filepath TEXT,
            sha256 TEXT,
            filesize INTEGER,
            filetype TEXT,
            source_url TEXT,
            vt_detections TEXT,
            vt_score TEXT,
            FOREIGN KEY (session_id) REFERENCES sessions(id)
        );

        CREATE TABLE IF NOT EXISTS enrichment_cache (
            ip TEXT,
            source TEXT,
            data TEXT,
            fetched_at DATETIME,
            PRIMARY KEY (ip, source)
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME,
            level TEXT,
            title TEXT,
            message TEXT,
            session_id TEXT,
            sent_telegram BOOLEAN DEFAULT 0
        );

        -- Indexes for performance
        CREATE INDEX IF NOT EXISTS idx_sessions_src_ip ON sessions(src_ip);
        CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON sessions(start_time);
        CREATE INDEX IF NOT EXISTS idx_commands_session_id ON commands(session_id);
        CREATE INDEX IF NOT EXISTS idx_credentials_session_id ON credentials(session_id);
        CREATE INDEX IF NOT EXISTS idx_credentials_username ON credentials(username);
        CREATE INDEX IF NOT EXISTS idx_captures_session_id ON captures(session_id);
        CREATE INDEX IF NOT EXISTS idx_captures_sha256 ON captures(sha256);
        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
    """)
    conn.commit()
    conn.close()


# --- Query helpers ---

def get_dashboard_stats(conn):
    """Get overview stats for the dashboard."""
    stats = {}

    row = conn.execute("SELECT COUNT(*) as total FROM sessions").fetchone()
    stats["total_sessions"] = row["total"]

    row = conn.execute("SELECT COUNT(DISTINCT src_ip) as total FROM sessions").fetchone()
    stats["unique_attackers"] = row["total"]

    row = conn.execute("SELECT COUNT(*) as total FROM commands").fetchone()
    stats["total_commands"] = row["total"]

    row = conn.execute("SELECT COUNT(*) as total FROM captures").fetchone()
    stats["total_captures"] = row["total"]

    row = conn.execute("SELECT COUNT(*) as total FROM credentials").fetchone()
    stats["total_cred_attempts"] = row["total"]

    row = conn.execute("""
        SELECT COUNT(*) as total FROM sessions
        WHERE start_time >= datetime('now', '-24 hours')
    """).fetchone()
    stats["sessions_24h"] = row["total"]

    row = conn.execute("""
        SELECT COUNT(*) as total FROM sessions
        WHERE start_time >= datetime('now', '-7 days')
    """).fetchone()
    stats["sessions_7d"] = row["total"]

    row = conn.execute("""
        SELECT AVG(duration_seconds) as avg_dur FROM sessions
        WHERE duration_seconds > 0
    """).fetchone()
    stats["avg_duration"] = round(row["avg_dur"] or 0, 1)

    row = conn.execute("""
        SELECT AVG(command_count) as avg_cmd FROM sessions
        WHERE command_count > 0
    """).fetchone()
    stats["avg_commands"] = round(row["avg_cmd"] or 0, 1)

    # Top attacker countries
    stats["top_countries"] = conn.execute("""
        SELECT a.country, a.country_code, COUNT(s.id) as sessions
        FROM sessions s
        JOIN attackers a ON s.src_ip = a.ip
        WHERE a.country IS NOT NULL
        GROUP BY a.country
        ORDER BY sessions DESC
        LIMIT 10
    """).fetchall()

    # Recent sessions
    stats["recent_sessions"] = conn.execute("""
        SELECT s.*, a.country, a.country_code, a.city, a.isp, a.threat_class
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        ORDER BY s.start_time DESC
        LIMIT 15
    """).fetchall()

    # Top targeted usernames
    stats["top_usernames"] = conn.execute("""
        SELECT username, COUNT(*) as attempts,
               SUM(CASE WHEN success THEN 1 ELSE 0 END) as successes
        FROM credentials
        GROUP BY username
        ORDER BY attempts DESC
        LIMIT 10
    """).fetchall()

    # Hourly distribution (last 7 days)
    stats["hourly_distribution"] = conn.execute("""
        SELECT strftime('%H', start_time) as hour, COUNT(*) as count
        FROM sessions
        WHERE start_time >= datetime('now', '-7 days')
        GROUP BY hour
        ORDER BY hour
    """).fetchall()

    return stats


def get_session_detail(conn, session_id):
    """Get full session detail with commands and captures."""
    session = conn.execute("""
        SELECT s.*, a.country, a.country_code, a.city, a.isp, a.org,
               a.asn, a.abuse_score, a.greynoise_classification,
               a.threat_class, a.is_tor, a.is_vpn, a.is_proxy, a.is_datacenter
        FROM sessions s
        LEFT JOIN attackers a ON s.src_ip = a.ip
        WHERE s.id = ?
    """, (session_id,)).fetchone()

    if not session:
        return None

    commands = conn.execute("""
        SELECT * FROM commands
        WHERE session_id = ?
        ORDER BY timestamp
    """, (session_id,)).fetchall()

    credentials = conn.execute("""
        SELECT * FROM credentials
        WHERE session_id = ?
        ORDER BY timestamp
    """, (session_id,)).fetchall()

    captures = conn.execute("""
        SELECT * FROM captures
        WHERE session_id = ?
        ORDER BY timestamp
    """, (session_id,)).fetchall()

    return {
        "session": session,
        "commands": commands,
        "credentials": credentials,
        "captures": captures,
    }


def get_attacker_profile(conn, ip):
    """Get full attacker profile with all sessions."""
    attacker = conn.execute(
        "SELECT * FROM attackers WHERE ip = ?", (ip,)
    ).fetchone()

    if not attacker:
        return None

    sessions = conn.execute("""
        SELECT * FROM sessions
        WHERE src_ip = ?
        ORDER BY start_time DESC
    """, (ip,)).fetchall()

    all_commands = conn.execute("""
        SELECT c.* FROM commands c
        JOIN sessions s ON c.session_id = s.id
        WHERE s.src_ip = ?
        ORDER BY c.timestamp DESC
    """, (ip,)).fetchall()

    all_creds = conn.execute("""
        SELECT cr.* FROM credentials cr
        JOIN sessions s ON cr.session_id = s.id
        WHERE s.src_ip = ?
        ORDER BY cr.timestamp DESC
    """, (ip,)).fetchall()

    all_captures = conn.execute("""
        SELECT cap.* FROM captures cap
        JOIN sessions s ON cap.session_id = s.id
        WHERE s.src_ip = ?
        ORDER BY cap.timestamp DESC
    """, (ip,)).fetchall()

    # Command frequency analysis
    cmd_freq = conn.execute("""
        SELECT input, COUNT(*) as count
        FROM commands c
        JOIN sessions s ON c.session_id = s.id
        WHERE s.src_ip = ?
        GROUP BY input
        ORDER BY count DESC
        LIMIT 20
    """, (ip,)).fetchall()

    return {
        "attacker": attacker,
        "sessions": sessions,
        "commands": all_commands,
        "credentials": all_creds,
        "captures": all_captures,
        "command_frequency": cmd_freq,
    }
