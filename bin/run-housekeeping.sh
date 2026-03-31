#!/usr/bin/env bash
set -euo pipefail
source /etc/openvpn-selective-bypass-autopilot/autopilot.env

mkdir -p "$LOG_DIR" "$STATE_DIR"
LOG_FILE="$LOG_DIR/housekeeping-$(date +%F).log"

(
  flock -w 2 -x 200 || { echo "autopilot busy: lock is held by another run"; exit 1; }

  echo "==== $(date '+%F %T') housekeeping START ===="

  find "$LOG_DIR" -type f -name '*.log' -mtime +"$AUTOPILOT_LOG_COMPRESS_AFTER_DAYS" -exec gzip -f {} \; || true
  find "$LOG_DIR" -type f -name '*.gz' -mtime +"$AUTOPILOT_LOG_DELETE_AFTER_DAYS" -delete || true

  find "$STATE_DIR" -type f -name '*.json' ! -name 'candidate_memory.json' -mtime +"$AUTOPILOT_STATE_DELETE_AFTER_DAYS" -delete || true
  find "$STATE_DIR" -type f -name '*.txt' -mtime +"$AUTOPILOT_STATE_DELETE_AFTER_DAYS" -delete || true

  echo "==== $(date '+%F %T') housekeeping END ===="
  echo

) 200>"$LOCK_FILE" >>"$LOG_FILE" 2>&1
