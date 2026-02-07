# 👻 B.A.N.S.H.E.E.

**Behavioral Analysis Network for SSH Honeypot & Engagement Evaluation**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/Platform-Docker-blue.svg)](https://www.docker.com/)
[![Cowrie](https://img.shields.io/badge/Honeypot-Cowrie-red.svg)](https://github.com/cowrie/cowrie)
[![Python](https://img.shields.io/badge/Python-3.11-green.svg)](https://www.python.org/)

A Dockerized SSH honeypot with an analyst dashboard for monitoring, profiling, and cataloging attacker behavior in real time.

```
┌──────────────────────────────────────────────────────────┐
│                    INTERNET                               │
│                       │                                   │
│              Port 22 (Honeypot)                           │
│                       │                                   │
│              ┌────────▼────────┐                          │
│              │  Cowrie (SSH)   │  ← Fake Debian 12 shell  │
│              │  Anti-fingerprint│  ← OpenSSH 9.2 banner   │
│              └────────┬────────┘                          │
│                       │ JSON logs                         │
│              ┌────────▼────────┐                          │
│              │  BANSHEE Web    │  ← Flask dashboard       │
│              │  Parser/Enricher│  ← Threat intel APIs     │
│              └────────┬────────┘                          │
│                       │                                   │
│              WireGuard only (port 8444)                   │
│                       │                                   │
│                   Analyst                                 │
└──────────────────────────────────────────────────────────┘
```

## Features

**Honeypot (Cowrie)**
- Anti-fingerprinting: Spoofed as `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2`
- Realistic fake filesystem with honeytokens (AWS credentials, SSH keys, database configs)
- Credential capture with configurable username/password acceptance
- Command logging with TTY session recording
- File download quarantine

**Dashboard**
- Real-time operations center with session monitoring
- Attacker profiling with behavioral classification
- Credential intelligence (top usernames, passwords, combos)
- Command categorization (recon, download, persistence, lateral movement, exfiltration, crypto mining, destructive)
- Risk scoring (0–100) per session
- Session replay with command timeline
- Analyst notes and tagging per session/attacker

**Threat Intelligence**
- Automatic IP enrichment via free APIs (AbuseIPDB, GreyNoise, VirusTotal, ip-api.com)
- 24-hour enrichment cache
- Attacker classification: advanced, targeted, script kiddie, botnet, scanner
- Geographic and ISP tracking

**Alerts**
- Telegram notifications for new sessions, successful logins, suspicious commands, file captures, and session summaries

## Quick Start

```bash
# Clone
git clone https://github.com/lpzDnl/banshee.git
cd banshee

# Configure
cp .env.example .env
# Edit .env — add Telegram bot token/chat ID and API keys

# Generate secret key
SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
sed -i "s/CHANGE_ME/${SECRET}/" .env

# Create data directories
mkdir -p data/{cowrie-logs,tty,quarantine}
chmod -R 777 data/

# Build and launch
docker compose build
docker compose up -d

# Verify
docker compose ps
docker compose logs cowrie 2>&1 | tail -5
# Should show: "Ready to accept SSH connections"
```

## Firewall Configuration

BANSHEE expects:
- **Port 22** open to the public internet (honeypot)
- **Port 8444** restricted to your VPN/management network (dashboard)
- **Your real SSH** on a non-standard port (e.g., 2222)

Example nftables rules:
```bash
# Allow honeypot from internet
nft add rule inet filter input tcp dport 22 accept

# Dashboard — VPN only
nft add rule inet filter input ip saddr 10.8.0.0/24 tcp dport 8444 accept
```

If running Docker with nftables, you'll need forward rules allowing traffic from your public interface to the Docker bridge network for the honeypot port, and from your VPN interface for the dashboard. Docker's NAT handles the port mapping, but nftables forward policy must explicitly permit the traffic.

## Dashboard Views

| View | Description |
|------|-------------|
| **Operations** | Live stats, recent sessions, geographic distribution, hourly activity |
| **Sessions** | Filterable session list with risk levels, IP, duration, command counts |
| **Session Detail** | Full command log with categories, credentials used, TTY replay, analyst notes |
| **Attackers** | Attacker profiles with session history, abuse scores, behavioral classification |
| **Credentials** | Intelligence view of targeted usernames, passwords, and combos |
| **Captures** | Malware lab with quarantined files and VirusTotal scores |
| **Analytics** | Daily trends, command categories, geographic distribution, top ISPs |

## Deception Strategy

The honeypot presents itself as a lightly-secured Debian 12 server:

- **Hostname:** `srv-internal-01` (suggests internal infrastructure)
- **SSH Banner:** `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2`
- **Fake Users:** root, admin, deploy, ubuntu, www-data
- **Accepted Passwords:** root/root, admin/admin, ubuntu/ubuntu, and more
- **Fake Filesystem:** `/etc/passwd`, `/etc/shadow`, `.bash_history` with realistic content
- **Honeytokens:** Fake AWS credentials, SSH private keys, database configs in `/opt/app/.env`
- **Command Outputs:** Realistic `df`, `free`, `uname` responses

## Resource Requirements

Designed for small VPS instances (1 vCPU, 2GB RAM):

| Container | Memory Limit | CPU Limit |
|-----------|-------------|-----------|
| Cowrie    | 256 MB      | 0.5 cores |
| Web       | 128 MB      | 0.5 cores |

Typical usage: ~90MB combined idle, ~150MB under moderate load.

## Project Structure

```
banshee/
├── docker-compose.yml
├── .env.example
├── cowrie/
│   ├── Dockerfile
│   ├── cowrie.cfg
│   ├── userdb.txt
│   ├── honeyfs/
│   │   ├── etc/{passwd,shadow,issue.net}
│   │   ├── home/admin/.ssh/id_ed25519
│   │   ├── opt/app/.env
│   │   ├── opt/app/config/database.yml
│   │   └── root/.bash_history
│   └── txtcmds/{bin/df,usr/bin/free}
├── web/
│   ├── Dockerfile
│   ├── app.py
│   ├── models.py
│   ├── session_parser.py
│   ├── enricher.py
│   ├── telegram_alerts.py
│   ├── static/css/style.css
│   └── templates/ (9 views)
└── scripts/
    └── deploy.sh
```

## Threat Intel Sources (Free Tiers)

| Source | Data | Rate Limit |
|--------|------|-----------|
| [ip-api.com](http://ip-api.com) | Geolocation, ISP, ASN | 45/min |
| [AbuseIPDB](https://www.abuseipdb.com) | Abuse confidence score | 1000/day |
| [GreyNoise](https://www.greynoise.io) | Scanner classification | 100/day |
| [VirusTotal](https://www.virustotal.com) | File analysis | 500/day |

## Security Model

- Cowrie runs as non-root user inside container
- Containers have `no-new-privileges` and dropped capabilities
- Memory and CPU limits prevent resource exhaustion
- Dashboard accessible only via VPN (firewall-enforced)
- SQLite with WAL mode and busy timeout for concurrent access
- No secrets in the repository

## License

MIT License

## Acknowledgments

- [Cowrie](https://github.com/cowrie/cowrie) — Medium/high interaction SSH honeypot
- [Flask](https://flask.palletsprojects.com/) — Web framework
- [IBM Plex](https://www.ibm.com/plex/) — Typography
