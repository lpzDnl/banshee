#!/bin/bash
# B.A.N.S.H.E.E. Deployment Script
# Run on VPS as root

set -e

echo "================================================"
echo " B.A.N.S.H.E.E. Deployment"
echo " Behavioral Analysis Network for Security"
echo " & Hostile Entity Examination"
echo "================================================"
echo ""

INSTALL_DIR="/opt/banshee"
WG_SUBNET="10.8.0.0/24"  # Adjust to your WireGuard subnet

# --- Step 1: Install Docker ---
echo "[1/6] Installing Docker..."
if ! command -v docker &> /dev/null; then
    curl -fsSL https://get.docker.com | sh
    systemctl enable docker
    systemctl start docker
    echo "  Docker installed ✓"
else
    echo "  Docker already installed ✓"
fi

# Verify docker compose
if ! docker compose version &> /dev/null; then
    echo "  ERROR: docker compose not available"
    exit 1
fi
echo "  Docker Compose available ✓"

# --- Step 2: Add swap (safety net) ---
echo "[2/6] Configuring swap..."
if [ ! -f /swapfile ]; then
    fallocate -l 1G /swapfile
    chmod 600 /swapfile
    mkswap /swapfile
    swapon /swapfile
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo "  1GB swap created ✓"
else
    echo "  Swap already exists ✓"
fi

# --- Step 3: Create directory structure ---
echo "[3/6] Setting up BANSHEE..."
mkdir -p ${INSTALL_DIR}/data/{cowrie-logs,tty,quarantine}

# Copy files (assumes banshee project is in current directory)
if [ -d "./banshee" ]; then
    cp -r ./banshee/* ${INSTALL_DIR}/
elif [ -f "./docker-compose.yml" ]; then
    cp -r ./* ${INSTALL_DIR}/
else
    echo "  ERROR: BANSHEE files not found in current directory"
    echo "  Please run from the directory containing the BANSHEE project"
    exit 1
fi

# Generate secret key
SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
sed -i "s/CHANGE_ME_ON_DEPLOY/${SECRET}/" ${INSTALL_DIR}/.env

echo "  Files deployed to ${INSTALL_DIR} ✓"

# --- Step 4: Firewall rules ---
echo "[4/6] Configuring firewall..."

# Allow port 22 for Cowrie (honeypot)
iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT

# Dashboard only via WireGuard
iptables -C INPUT -p tcp --dport 8444 -s ${WG_SUBNET} -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 8444 -s ${WG_SUBNET} -j ACCEPT

# Block dashboard from public
iptables -C INPUT -p tcp --dport 8444 -j DROP 2>/dev/null || \
    iptables -A INPUT -p tcp --dport 8444 -j DROP

echo "  Port 22 open (honeypot) ✓"
echo "  Port 8444 restricted to WireGuard ✓"

# Save iptables
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save
elif command -v iptables-save &> /dev/null; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
fi

# --- Step 5: Build and prepare ---
echo "[5/6] Building containers..."
cd ${INSTALL_DIR}
docker compose build

echo "  Containers built ✓"

# --- Step 6: Verify ---
echo "[6/6] Verifying..."
echo ""
echo "  Install directory: ${INSTALL_DIR}"
echo "  Dashboard port:    8444 (WireGuard only)"
echo "  Honeypot port:     22"
echo "  Real SSH port:     $(grep '^Port' /etc/ssh/sshd_config | awk '{print $2}')"
echo ""
echo "================================================"
echo " BANSHEE is ready."
echo ""
echo " START:  cd ${INSTALL_DIR} && docker compose up -d"
echo " STOP:   cd ${INSTALL_DIR} && docker compose down"
echo " STATUS: cd ${INSTALL_DIR} && docker compose ps"
echo " LOGS:   cd ${INSTALL_DIR} && docker compose logs -f"
echo ""
echo " Dashboard: http://<WG_IP>:8444"
echo "================================================"
