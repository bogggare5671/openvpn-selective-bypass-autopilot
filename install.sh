#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/openvpn-selective-bypass-autopilot"
CONF_DIR="/etc/openvpn-selective-bypass-autopilot"
STATE_DIR="/var/lib/openvpn-selective-bypass-autopilot"
LOG_DIR="/var/log/openvpn-selective-bypass-autopilot"

echo "[1/8] Installing dependencies..."
apt-get update
apt-get install -y python3 python3-pip tcpdump
python3 -m pip install --break-system-packages -r "$REPO_DIR/requirements.txt"

echo "[2/8] Creating directories..."
mkdir -p "$APP_DIR/bin" "$CONF_DIR" "$STATE_DIR" "$LOG_DIR"

echo "[3/8] Copying scripts..."
cp "$REPO_DIR"/bin/* "$APP_DIR/bin/"
chmod +x "$APP_DIR"/bin/*.sh "$APP_DIR"/bin/*.py || true

echo "[4/8] Copying config examples..."
cp "$REPO_DIR/conf/classifier_rules.json" "$CONF_DIR/classifier_rules.json"
cp "$REPO_DIR/conf/autopilot.env.example" "$CONF_DIR/autopilot.env.example"
cp "$REPO_DIR/conf/category_catalog.example.json" "$CONF_DIR/category_catalog.example.json"
cp "$REPO_DIR/conf/presets.example.json" "$CONF_DIR/presets.example.json"
cp "$REPO_DIR/conf/client_profiles.example.json" "$CONF_DIR/client_profiles.example.json"

echo "[5/8] Installing systemd units..."
cp "$REPO_DIR"/systemd/*.service /etc/systemd/system/
cp "$REPO_DIR"/systemd/*.timer /etc/systemd/system/

echo "[6/8] Reloading systemd..."
systemctl daemon-reload

echo "[7/8] Done."
echo
echo "Next steps:"
echo "1. Copy $CONF_DIR/autopilot.env.example to $CONF_DIR/autopilot.env and edit paths."
echo "2. Copy example JSON files to production names and edit them:"
echo "   - category_catalog.json"
echo "   - presets.json"
echo "   - client_profiles.json"
echo "3. Enable timers:"
echo "   systemctl enable --now vpn-known-sync.timer vpn-learn-candidates.timer vpn-housekeeping.timer"
