#!/usr/bin/env bash
set -euo pipefail
source /etc/openvpn-selective-bypass-autopilot/autopilot.env

mkdir -p "$LOG_DIR" "$STATE_DIR"
LOG_FILE="$LOG_DIR/learn-candidates-$(date +%F).log"

(
  flock -w 2 -x 200 || { echo "autopilot busy: lock is held by another run"; exit 1; }

  echo "==== $(date '+%F %T') learn-candidates START ===="

  python3 "$AUTOPILOT_DIR/bin/learn_candidates.py" \
    --catalog "$CATALOG_FILE" \
    --report "$DOMAINS_REPORT_JSON" \
    --rules "$RULES_FILE" \
    --memory-json "$CANDIDATE_MEMORY_JSON" \
    --out-json "$CANDIDATES_JSON" \
    --out-txt "$CANDIDATES_TXT" \
    --soft-decay-days "$CANDIDATE_SOFT_DECAY_DAYS" \
    --forget-days "$CANDIDATE_FORGET_DAYS" \
    --keep-auto-days "$CANDIDATE_KEEP_AUTOAPPROVED_DAYS" \
    --apply-auto

  for client in $CAPTURE_CLIENTS; do
    OBS_JSON="$STATE_DIR/observed_${client}.json"
    OBS_TXT="$STATE_DIR/observed_${client}.txt"
    PROMO_JSON="$STATE_DIR/observed_promotion_${client}.json"
    PROMO_TXT="$STATE_DIR/observed_promotion_${client}.txt"

    rm -f "$OBS_JSON" "$OBS_TXT" "$PROMO_JSON" "$PROMO_TXT"

    if "$AUTOPILOT_DIR/bin/capture-client-ips-smart.sh" "$client" "$CAPTURE_SECONDS" "$OBS_JSON" "$CATALOG_FILE"; then
      if [[ -s "$OBS_JSON" ]]; then
        python3 "$AUTOPILOT_DIR/bin/promote_observed_ips.py" \
          --catalog "$CATALOG_FILE" \
          --observed-json "$OBS_JSON" \
          --memory-json "$OBSERVED_MEMORY_JSON" \
          --out-json "$PROMO_JSON" \
          --out-txt "$PROMO_TXT" \
          --promote-threshold "$OBSERVED_PROMOTE_THRESHOLD" \
          --candidate-threshold "$OBSERVED_CANDIDATE_THRESHOLD" \
          --promote-after-sightings "$OBSERVED_PROMOTE_AFTER_SIGHTINGS" \
          --apply-auto
      fi
    else
      echo "capture skipped for client=$client"
    fi
  done

  python3 "$SYNC_SCRIPT"
  python3 "$REBUILD_SCRIPT"
  python3 "$INVENTORY_SCRIPT" > "$INVENTORY_TXT"

  echo "==== $(date '+%F %T') learn-candidates END ===="
  echo

) 200>"$LOCK_FILE" >>"$LOG_FILE" 2>&1
