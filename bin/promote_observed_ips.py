#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

def load_json(path, default):
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))

def save_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

def now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--observed-json", required=True)
    ap.add_argument("--memory-json", required=True)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-txt", required=True)
    ap.add_argument("--promote-threshold", type=int, default=85)
    ap.add_argument("--candidate-threshold", type=int, default=60)
    ap.add_argument("--promote-after-sightings", type=int, default=2)
    ap.add_argument("--apply-auto", action="store_true")
    args = ap.parse_args()

    catalog = load_json(args.catalog, {})
    observed = load_json(args.observed_json, {"results": []})
    memory = load_json(args.memory_json, {"ips": {}})

    auto_approved = []
    candidates = []
    manual_review = []
    auto_changes = 0

    for rec in observed.get("results", []):
        if rec.get("noise"):
            continue

        ip = rec["ip"]
        exact = rec.get("exact_categories", [])
        adjacent = rec.get("adjacent_categories", [])
        same24 = rec.get("same24_categories", [])
        no_reply = rec.get("no_reply", False)
        active = rec.get("active", False)

        mem = memory["ips"].get(ip, {
            "first_seen": now_iso(),
            "last_seen": now_iso(),
            "sightings": 0,
            "category_votes": {},
            "last_decision": None
        })
        mem["sightings"] += 1
        mem["last_seen"] = now_iso()

        suggested_category = None
        confidence = 0
        reason = None

        if len(exact) == 1:
            suggested_category = exact[0]
            confidence = 100
            reason = "exact_category"
        elif len(adjacent) == 1:
            suggested_category = adjacent[0]
            confidence = 92 if no_reply else 78 if active else 84
            reason = "adjacent_known_ip"
        elif len(same24) == 1:
            suggested_category = same24[0]
            confidence = 80 if no_reply else 62 if active else 68
            reason = "same_/24_as_known_ip"

        if suggested_category:
            mem["category_votes"][suggested_category] = mem["category_votes"].get(suggested_category, 0) + 1

        stable_votes = mem["category_votes"].get(suggested_category, 0) if suggested_category else 0

        if suggested_category and confidence >= args.promote_threshold:
            decision = "AUTO_APPROVED"
        elif suggested_category and confidence >= args.candidate_threshold:
            if stable_votes >= args.promote_after_sightings:
                decision = "AUTO_APPROVED"
            else:
                decision = "CANDIDATE"
        else:
            decision = "MANUAL_REVIEW"

        mem["last_decision"] = decision
        memory["ips"][ip] = mem

        item = {
            "ip": ip,
            "suggested_category": suggested_category,
            "confidence_score": confidence,
            "sightings": mem["sightings"],
            "stable_votes": stable_votes,
            "decision": decision,
            "reason": reason,
            "no_reply": no_reply,
            "active": active,
            "exact_categories": exact,
            "adjacent_categories": adjacent,
            "same24_categories": same24
        }

        if decision == "AUTO_APPROVED" and suggested_category and suggested_category in catalog:
            auto_approved.append(item)
            if args.apply_auto:
                catalog[suggested_category].setdefault("manual_ips", [])
                if ip not in catalog[suggested_category]["manual_ips"]:
                    catalog[suggested_category]["manual_ips"].append(ip)
                    auto_changes += 1
        elif decision == "CANDIDATE":
            candidates.append(item)
        else:
            manual_review.append(item)

    if args.apply_auto and auto_changes:
        save_json(args.catalog, catalog)

    save_json(args.memory_json, memory)

    payload = {
        "generated_at": now_iso(),
        "auto_changes": auto_changes,
        "auto_approved": auto_approved,
        "candidates": candidates,
        "manual_review": manual_review
    }
    save_json(args.out_json, payload)

    lines = []
    lines.append(f"generated_at: {payload['generated_at']}")
    lines.append(f"auto_changes: {auto_changes}")
    lines.append("")
    lines.append("=== AUTO APPROVED OBSERVED IPs ===")
    for x in auto_approved:
        lines.append(f"{x['ip']} -> {x['suggested_category']} | conf={x['confidence_score']} seen={x['sightings']} votes={x['stable_votes']} reason={x['reason']} no_reply={x['no_reply']} active={x['active']}")
    lines.append("")
    lines.append("=== OBSERVED IP CANDIDATES ===")
    for x in candidates:
        lines.append(f"{x['ip']} -> {x['suggested_category']} | conf={x['confidence_score']} seen={x['sightings']} votes={x['stable_votes']} reason={x['reason']} no_reply={x['no_reply']} active={x['active']}")
    lines.append("")
    lines.append("=== OBSERVED IP MANUAL REVIEW ===")
    for x in manual_review:
        near = x['adjacent_categories'] or x['same24_categories'] or x['exact_categories']
        lines.append(f"{x['ip']} -> REVIEW | conf={x['confidence_score']} near={','.join(near) or '-'} no_reply={x['no_reply']} active={x['active']}")

    Path(args.out_txt).write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("observed_auto_approved:", len(auto_approved))
    print("observed_candidates:", len(candidates))
    print("observed_manual_review:", len(manual_review))
    print("auto_changes:", auto_changes)

if __name__ == "__main__":
    main()
