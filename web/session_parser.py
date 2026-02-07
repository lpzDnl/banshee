"""
B.A.N.S.H.E.E. Session Parser
Ingests Cowrie JSON logs into the BANSHEE database.
"""

import json
import os
import hashlib
import logging
from datetime import datetime
from models import get_db

logger = logging.getLogger("banshee.parser")

# Command categories for automatic classification
COMMAND_CATEGORIES = {
    "recon": [
        "whoami", "id", "uname", "hostname", "ifconfig", "ip addr",
        "cat /etc/passwd", "cat /etc/shadow", "cat /etc/hosts",
        "ls", "pwd", "env", "printenv", "set", "w", "who",
        "netstat", "ss", "ps", "top", "df", "mount", "lsblk",
        "cat /proc/cpuinfo", "cat /proc/meminfo", "lscpu",
        "iptables -L", "ufw status", "systemctl list-units",
        "crontab -l", "find /", "locate", "which", "whereis",
    ],
    "download": [
        "wget", "curl", "tftp", "ftp", "scp", "fetch",
        "python -c", "python3 -c", "perl -e", "ruby -e",
        "apt-get install", "yum install", "pip install",
    ],
    "persist": [
        "crontab", "chmod +x", "chattr", "useradd", "adduser",
        "passwd", "ssh-keygen", "authorized_keys",
        "systemctl enable", "service", "/etc/init.d",
        "rc.local", ".bashrc", ".profile",
    ],
    "lateral": [
        "ssh ", "scp ", "rsync", "ping", "nmap", "nc ",
        "netcat", "telnet", "psexec", "wmic",
        "mysql", "psql", "redis-cli", "mongo",
    ],
    "exfil": [
        "tar ", "zip ", "gzip", "base64", "xxd",
        "cat /etc/shadow", "cat /root/.ssh",
        "/dev/tcp/", "nc -e",
    ],
    "crypto": [
        "xmrig", "minerd", "cpuminer", "stratum",
        "nicehash", "nanopool", "pool.",
        "miner", "mining",
    ],
    "destructive": [
        "rm -rf", "dd if=", "mkfs", "fdisk",
        "shred", "wipe", "> /dev/sda",
        ":(){ :|:& };:", "fork bomb",
    ],
}

SUSPICIOUS_INDICATORS = [
    "wget", "curl", "chmod +x", "/tmp/", "/dev/shm",
    "base64", "eval", "exec", "python -c", "perl -e",
    "nc -e", "/dev/tcp", "xmrig", "miner",
    "rm -rf", "dd if=", "nohup", "disown",
    ".ssh/authorized_keys", "crontab -",
]


def categorize_command(cmd):
    """Classify a command into a tactical category."""
    cmd_lower = cmd.lower().strip()
    for category, patterns in COMMAND_CATEGORIES.items():
        for pattern in patterns:
            if pattern in cmd_lower:
                return category
    return "unknown"


def is_suspicious(cmd):
    """Check if a command contains suspicious indicators."""
    cmd_lower = cmd.lower()
    return any(ind in cmd_lower for ind in SUSPICIOUS_INDICATORS)


def calculate_risk_score(session_data):
    """Calculate a 0-100 risk score for a session."""
    score = 0

    # Base: got authenticated
    if session_data.get("login_success"):
        score += 10

    # Commands executed
    cmd_count = int(session_data.get("command_count", 0) or 0)
    if cmd_count > 0:
        score += min(cmd_count * 2, 20)

    # Duration (longer = more deliberate)
    duration = float(session_data.get("duration_seconds", 0) or 0)
    if duration > 60:
        score += 10
    if duration > 300:
        score += 10

    # Suspicious commands
    suspicious_count = int(session_data.get("suspicious_commands", 0) or 0)
    score += min(suspicious_count * 10, 30)

    # Files downloaded
    files = session_data.get("files_downloaded", 0)
    score += min(files * 15, 30)

    # Categories present
    categories = session_data.get("categories", set())
    if "download" in categories:
        score += 15
    if "persist" in categories:
        score += 15
    if "lateral" in categories:
        score += 10
    if "exfil" in categories:
        score += 15
    if "crypto" in categories:
        score += 20
    if "destructive" in categories:
        score += 10

    return min(score, 100)


def parse_cowrie_log(log_dir):
    """Parse all Cowrie JSON log files and ingest into database."""
    conn = get_db()
    processed = 0
    errors = 0

    # Track session data for risk scoring
    session_tracker = {}

    log_file = os.path.join(log_dir, "cowrie.json")
    if not os.path.exists(log_file):
        logger.info("No cowrie.json found yet")
        return 0, 0

    # Read position file to avoid re-processing
    pos_file = os.path.join(log_dir, ".banshee_pos")
    last_pos = 0
    if os.path.exists(pos_file):
        with open(pos_file) as f:
            try:
                last_pos = int(f.read().strip())
            except ValueError:
                last_pos = 0

    with open(log_file) as f:
        f.seek(last_pos)

        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                errors += 1
                continue

            event_id = event.get("eventid", "")
            session_id = event.get("session", "")
            timestamp = event.get("timestamp", "")
            src_ip = event.get("src_ip", "")

            # --- Session open ---
            if event_id == "cowrie.session.connect":
                conn.execute("""
                    INSERT OR IGNORE INTO sessions
                    (id, start_time, src_ip, src_port, dst_port, ssh_version)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    session_id, timestamp, src_ip,
                    event.get("src_port"), event.get("dst_port"), ""
                ))
                session_tracker[session_id] = {
                    "login_success": False,
                    "command_count": 0,
                    "suspicious_commands": 0,
                    "files_downloaded": 0,
                    "categories": set(),
                    "duration_seconds": 0,
                }
                processed += 1

            # --- Client version ---
            elif event_id == "cowrie.client.version":
                conn.execute("""
                    UPDATE sessions SET ssh_version = ? WHERE id = ?
                """, (event.get("version", ""), session_id))

            # --- HASSH fingerprint ---
            elif event_id == "cowrie.client.kex":
                hassh = event.get("hassh", "")
                conn.execute("""
                    UPDATE sessions SET ssh_hassh = ? WHERE id = ?
                """, (hassh, session_id))

            # --- Login attempt ---
            elif event_id in ("cowrie.login.success", "cowrie.login.failed"):
                success = event_id == "cowrie.login.success"
                username = event.get("username", "")
                password = event.get("password", "")

                conn.execute("""
                    INSERT INTO credentials
                    (session_id, timestamp, username, password, success)
                    VALUES (?, ?, ?, ?, ?)
                """, (session_id, timestamp, username, password, success))

                if success:
                    conn.execute("""
                        UPDATE sessions
                        SET login_success = 1, login_user = ?, login_pass = ?
                        WHERE id = ?
                    """, (username, password, session_id))
                    if session_id in session_tracker:
                        session_tracker[session_id]["login_success"] = True

                processed += 1

            # --- Command input ---
            elif event_id == "cowrie.command.input":
                cmd_input = event.get("input", "")
                category = categorize_command(cmd_input)
                suspicious = is_suspicious(cmd_input)

                conn.execute("""
                    INSERT INTO commands
                    (session_id, timestamp, input, category, is_suspicious)
                    VALUES (?, ?, ?, ?, ?)
                """, (session_id, timestamp, cmd_input, category, suspicious))

                conn.execute("""
                    UPDATE sessions
                    SET command_count = command_count + 1
                    WHERE id = ?
                """, (session_id,))

                if session_id in session_tracker:
                    session_tracker[session_id]["command_count"] += 1
                    session_tracker[session_id]["categories"].add(category)
                    if suspicious:
                        session_tracker[session_id]["suspicious_commands"] += 1

                processed += 1

            # --- File download ---
            elif event_id in ("cowrie.session.file_download",
                              "cowrie.session.file_upload"):
                filepath = event.get("destfile", event.get("filename", ""))
                source_url = event.get("url", "")
                sha = event.get("shasum", "")
                filesize = event.get("outfile_size", 0)

                conn.execute("""
                    INSERT INTO captures
                    (session_id, timestamp, filename, filepath,
                     sha256, filesize, source_url)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    session_id, timestamp,
                    os.path.basename(filepath), filepath,
                    sha, filesize, source_url
                ))

                conn.execute("""
                    UPDATE sessions
                    SET files_downloaded = files_downloaded + 1
                    WHERE id = ?
                """, (session_id,))

                if session_id in session_tracker:
                    session_tracker[session_id]["files_downloaded"] += 1

                processed += 1

            # --- Session close ---
            elif event_id == "cowrie.session.closed":
                duration = event.get("duration", 0)

                # Calculate risk score
                risk = 0
                if session_id in session_tracker:
                    session_tracker[session_id]["duration_seconds"] = duration
                    risk = calculate_risk_score(session_tracker[session_id])
                    del session_tracker[session_id]

                conn.execute("""
                    UPDATE sessions
                    SET end_time = ?, duration_seconds = ?, risk_score = ?
                    WHERE id = ?
                """, (timestamp, duration, risk, session_id))

                # Update attacker record
                conn.execute("""
                    INSERT INTO attackers (ip, first_seen, last_seen, session_count)
                    VALUES (?, ?, ?, 1)
                    ON CONFLICT(ip) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        session_count = session_count + 1
                """, (src_ip, timestamp, timestamp))

                processed += 1

            # --- TTY log ---
            elif event_id == "cowrie.log.closed":
                tty_log = event.get("ttylog", "")
                tty_size = event.get("size", 0)
                conn.execute("""
                    UPDATE sessions SET tty_log = ?, tty_size = ? WHERE id = ?
                """, (tty_log, str(tty_size), session_id))

        # Save position
        new_pos = f.tell()
        with open(pos_file, "w") as pf:
            pf.write(str(new_pos))

    conn.commit()
    conn.close()
    return processed, errors
