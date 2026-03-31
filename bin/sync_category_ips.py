#!/usr/bin/env python3
import json
from pathlib import Path
import ipaddress

CATALOG = Path("/etc/openvpn-selective-bypass-autopilot/category_catalog.json")
REPORT = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_report.json")

def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

catalog = load_json(CATALOG, {})
report = load_json(REPORT, {})

for key, item in catalog.items():
    auto_ips = set()
    domains = item.get("domains", [])
    manual_ips = set(item.get("manual_ips", []))

    # поддержка старого формата
    legacy_ips = set(item.get("ips", []))

    for domain in domains:
        rec = report.get(domain, {})
        for resolver_name, arr in rec.get("A", {}).items():
            for ip in arr:
                if valid_ip(ip):
                    auto_ips.add(ip)

    all_ips = sorted(auto_ips | manual_ips | legacy_ips, key=lambda x: ipaddress.ip_address(x))
    item["ips"] = all_ips
    item["auto_ip_count"] = len(auto_ips)
    item["manual_ip_count"] = len(manual_ips | legacy_ips)
    catalog[key] = item

save_json(CATALOG, catalog)

print("Updated categories:", len(catalog))
for key in sorted(catalog.keys()):
    item = catalog[key]
    print(f"{key:28} auto={item.get('auto_ip_count',0):3} manual={item.get('manual_ip_count',0):3} total={len(item.get('ips',[])):3}")
