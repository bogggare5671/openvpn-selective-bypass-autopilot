#!/usr/bin/env python3
import json
from pathlib import Path
import ipaddress

CATALOG = Path("/etc/openvpn-selective-bypass-autopilot/category_catalog.json")
PROFILES = Path("/etc/openvpn-selective-bypass-autopilot/client_profiles.json")
PRESETS = Path("/etc/openvpn-selective-bypass-autopilot/presets.json")
DOMAINS_IPV4 = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_ipv4.txt")

def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def normalize_profiles(raw):
    out = {}
    for client, value in raw.items():
        if isinstance(value, list):
            out[client] = {"categories": value, "preset": None}
        elif isinstance(value, dict):
            out[client] = {
                "categories": value.get("categories", []),
                "preset": value.get("preset")
            }
    return out

def normalize_ip(s):
    s = s.strip()
    if not s:
        return None
    if "/" in s:
        s = s.split("/")[0]
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        return None

catalog = load_json(CATALOG, {})
profiles = normalize_profiles(load_json(PROFILES, {}))
presets = load_json(PRESETS, {})

all_found = set()
if DOMAINS_IPV4.exists():
    for line in DOMAINS_IPV4.read_text(encoding="utf-8", errors="ignore").splitlines():
        ip = normalize_ip(line)
        if ip:
            all_found.add(ip)

category_ips = {}
all_categorized = set()

for key, item in catalog.items():
    ips = set()
    for ip in item.get("ips", []):
        nip = normalize_ip(ip)
        if nip:
            ips.add(nip)
    category_ips[key] = ips
    all_categorized.update(ips)

uncategorized = sorted(all_found - all_categorized, key=lambda x: ipaddress.ip_address(x))

print("=== GLOBAL ===")
print("Found unique IPv4:", len(all_found))
print("Categorized IPv4:", len(all_categorized))
print("Uncategorized IPv4:", len(uncategorized))

print("\n=== CATEGORIES ===")
for key in sorted(catalog.keys()):
    group = catalog[key].get("group", "other")
    name = catalog[key].get("name", key)
    print(f"{key:28} | {group:10} | {len(category_ips[key]):4} IP | {name}")

print("\n=== PRESETS ===")
for key in sorted(presets.keys()):
    cats = presets[key].get("categories", [])
    ips = set()
    for c in cats:
        ips.update(category_ips.get(c, set()))
    print(f"{key:20} | {len(cats):2} categories | {len(ips):4} IP")

print("\n=== CLIENTS ===")
for client in sorted(profiles.keys()):
    cats = profiles[client].get("categories", [])
    ips = set()
    for c in cats:
        ips.update(category_ips.get(c, set()))
    print(f"{client:20} | {len(cats):2} categories | {len(ips):4} IP | preset={profiles[client].get('preset')}")

print("\n=== FIRST 50 UNCATEGORIZED ===")
for ip in uncategorized[:50]:
    print(ip)
