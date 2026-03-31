#!/usr/bin/env bash
set -euo pipefail
source /etc/openvpn-selective-bypass-autopilot/autopilot.env

mkdir -p "$LOG_DIR" "$STATE_DIR"

LOG_FILE="$LOG_DIR/known-sync-$(date +%F).log"

(
  flock -x 200

  echo "==== $(date '+%F %T') known-sync START ===="
  python3 "$RESOLVE_SCRIPT"
  python3 "$SYNC_SCRIPT"
  python3 "$REBUILD_SCRIPT"
  python3 "$INVENTORY_SCRIPT" > "$INVENTORY_TXT"
  echo "==== $(date '+%F %T') known-sync END ===="
  echo

) 200>"$LOCK_FILE" >>"$LOG_FILE" 2>&1
