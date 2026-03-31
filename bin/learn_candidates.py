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

def normalize_domain(d):
    return d.strip().lower().rstrip(".")

def unique_a_ips(rec):
    return sorted({ip for _, arr in rec.get("A", {}).items() for ip in arr})

def resolver_hit_count(rec):
    return sum(1 for _, arr in rec.get("A", {}).items() if arr)

def now_utc():
    return datetime.now(timezone.utc)

def iso_now():
    return now_utc().isoformat().replace("+00:00", "Z")

def parse_iso(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None

def days_since(iso_ts):
    dt = parse_iso(iso_ts)
    if not dt:
        return 999999
    return (now_utc() - dt).days

def best_match(domain, domain_to_categories, rules):
    if domain in rules.get("exact", {}):
        return rules["exact"][domain], "rule:exact", 98

    parent_matches = []
    for known_domain, cats in domain_to_categories.items():
        if domain.endswith("." + known_domain):
            if len(cats) == 1:
                parent_matches.append((known_domain, list(cats)[0]))

    if parent_matches:
        parent_matches.sort(key=lambda x: len(x[0]), reverse=True)
        best_parent, best_cat = parent_matches[0]
        same_len = [m for m in parent_matches if len(m[0]) == len(best_parent)]
        unique_cats = set(m[1] for m in same_len)
        if len(unique_cats) == 1:
            return best_cat, f"parent:{best_parent}", 94

    for suffix, cat in rules.get("suffix", {}).items():
        suffix = normalize_domain(suffix)
        if domain == suffix or domain.endswith("." + suffix):
            return cat, f"rule:suffix:{suffix}", 88

    contains_matches = []
    for token, cat in rules.get("contains", {}).items():
        token = token.lower().strip()
        if token and token in domain:
            contains_matches.append((len(token), token, cat))

    if contains_matches:
        contains_matches.sort(reverse=True)
        _, token, cat = contains_matches[0]
        return cat, f"rule:contains:{token}", 68

    return None, None, 0

def calc_popularity(resolver_hits, ip_count, sightings):
    score = 0
    score += min(resolver_hits, 6) * 10
    score += min(ip_count, 5) * 5
    score += min(sightings, 5) * 12
    return min(score, 100)

def decide(category, confidence, popularity, sightings, stable_votes, rules):
    auto_threshold = int(rules.get("auto_threshold", 88))
    candidate_threshold = int(rules.get("candidate_threshold", 60))
    promote_after_runs = int(rules.get("promote_after_runs", 2))

    if not category:
        return "MANUAL_REVIEW"

    if confidence >= 95:
        return "AUTO_APPROVED"

    if confidence >= auto_threshold and popularity >= 25:
        return "AUTO_APPROVED"

    if confidence >= 68 and sightings >= promote_after_runs and stable_votes >= promote_after_runs:
        return "AUTO_APPROVED"

    if confidence >= candidate_threshold:
        return "CANDIDATE"

    return "MANUAL_REVIEW"

def apply_decay(memory, soft_decay_days, forget_days, keep_auto_days):
    cleaned = {"domains": {}}
    pruned = 0

    for domain, mem in memory.get("domains", {}).items():
        age = days_since(mem.get("last_seen"))
        decision = mem.get("last_decision")
        sightings = int(mem.get("sightings", 0))
        votes = dict(mem.get("category_votes", {}))

        if decision == "AUTO_APPROVED":
            if age > keep_auto_days and sightings <= 1:
                pruned += 1
                continue
        else:
            if age > forget_days and sightings <= 2:
                pruned += 1
                continue

        if age > soft_decay_days:
            steps = max(1, age // soft_decay_days)
            sightings = max(0, sightings - steps)
            new_votes = {}
            for cat, val in votes.items():
                nv = max(0, int(val) - steps)
                if nv > 0:
                    new_votes[cat] = nv
            votes = new_votes

        mem["sightings"] = sightings
        mem["category_votes"] = votes
        cleaned["domains"][domain] = mem

    return cleaned, pruned

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--memory-json", required=True)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-txt", required=True)
    ap.add_argument("--apply-auto", action="store_true")
    ap.add_argument("--soft-decay-days", type=int, default=7)
    ap.add_argument("--forget-days", type=int, default=21)
    ap.add_argument("--keep-auto-days", type=int, default=60)
    args = ap.parse_args()

    catalog = load_json(args.catalog, {})
    report = load_json(args.report, {})
    rules = load_json(args.rules, {})
    memory = load_json(args.memory_json, {"domains": {}})

    memory, pruned_count = apply_decay(
        memory,
        args.soft_decay_days,
        args.forget_days,
        args.keep_auto_days
    )

    domain_to_categories = {}
    for cat, item in catalog.items():
        for d in item.get("domains", []):
            nd = normalize_domain(d)
            domain_to_categories.setdefault(nd, set()).add(cat)

    auto_assigned = []
    candidates = []
    manual_review = []
    auto_changes = 0
    now = iso_now()

    for raw_domain in sorted(report.keys()):
        domain = normalize_domain(raw_domain)

        if domain in domain_to_categories:
            continue

        rec = report.get(raw_domain, {})
        ips = unique_a_ips(rec)
        resolver_hits = resolver_hit_count(rec)

        mem = memory["domains"].get(domain, {
            "first_seen": now,
            "last_seen": now,
            "sightings": 0,
            "category_votes": {},
            "last_decision": None,
            "last_confidence": 0,
            "last_popularity": 0,
            "last_ips": []
        })

        mem["sightings"] += 1
        mem["last_seen"] = now
        mem["last_ips"] = ips

        category, reason, confidence = best_match(domain, domain_to_categories, rules)

        if category:
            mem["category_votes"][category] = mem["category_votes"].get(category, 0) + 1

        stable_votes = mem["category_votes"].get(category, 0) if category else 0
        popularity = calc_popularity(resolver_hits, len(ips), mem["sightings"])
        decision = decide(category, confidence, popularity, mem["sightings"], stable_votes, rules)

        mem["last_decision"] = decision
        mem["last_confidence"] = confidence
        mem["last_popularity"] = popularity
        memory["domains"][domain] = mem

        entry = {
            "domain": domain,
            "ips": ips,
            "resolver_hits": resolver_hits,
            "suggested_category": category,
            "reason": reason,
            "confidence_score": confidence,
            "popularity_score": popularity,
            "sightings": mem["sightings"],
            "stable_votes": stable_votes,
            "decision": decision
        }

        if decision == "AUTO_APPROVED" and category and category in catalog:
            auto_assigned.append(entry)
            if args.apply_auto:
                existing = set(normalize_domain(d) for d in catalog[category].get("domains", []))
                if domain not in existing:
                    catalog[category].setdefault("domains", [])
                    catalog[category]["domains"].append(domain)
                    auto_changes += 1
        elif decision == "CANDIDATE":
            candidates.append(entry)
        else:
            manual_review.append(entry)

    if args.apply_auto and auto_changes:
        save_json(args.catalog, catalog)

    save_json(args.memory_json, memory)

    payload = {
        "generated_at": now,
        "pruned_from_memory": pruned_count,
        "auto_changes": auto_changes,
        "auto_assigned": auto_assigned,
        "candidates": candidates,
        "manual_review": manual_review
    }
    save_json(args.out_json, payload)

    lines = []
    lines.append(f"generated_at: {now}")
    lines.append(f"pruned_from_memory: {pruned_count}")
    lines.append(f"auto_changes: {auto_changes}")
    lines.append("")

    lines.append("=== AUTO APPROVED ===")
    for x in auto_assigned:
        lines.append(f"{x['domain']} -> {x['suggested_category']} | conf={x['confidence_score']} pop={x['popularity_score']} seen={x['sightings']} reason={x['reason']}")
        if x["ips"]:
            lines.append("  ips: " + ", ".join(x["ips"]))

    lines.append("")
    lines.append("=== CANDIDATES ===")
    for x in candidates:
        lines.append(f"{x['domain']} -> {x['suggested_category']} | conf={x['confidence_score']} pop={x['popularity_score']} seen={x['sightings']} reason={x['reason']}")
        if x["ips"]:
            lines.append("  ips: " + ", ".join(x["ips"]))

    lines.append("")
    lines.append("=== MANUAL REVIEW ===")
    for x in manual_review:
        lines.append(f"{x['domain']} -> REVIEW | conf={x['confidence_score']} pop={x['popularity_score']} seen={x['sightings']} reason={x['reason']}")
        if x["ips"]:
            lines.append("  ips: " + ", ".join(x["ips"]))

    Path(args.out_txt).write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("auto_approved:", len(auto_assigned))
    print("candidates:", len(candidates))
    print("manual_review:", len(manual_review))
    print("auto_changes:", auto_changes)
    print("pruned_from_memory:", pruned_count)

if __name__ == "__main__":
    main()
