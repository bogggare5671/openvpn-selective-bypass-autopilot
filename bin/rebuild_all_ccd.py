#!/usr/bin/env python3
import json
import ipaddress
from pathlib import Path
from datetime import datetime
import shutil

CATALOG = Path("/etc/openvpn-selective-bypass-autopilot/category_catalog.json")
PROFILES = Path("/etc/openvpn-selective-bypass-autopilot/client_profiles.json")
CCD_DIR = Path("/etc/openvpn/ccd")
BACKUP_DIR = Path("/var/lib/openvpn-selective-bypass-autopilot/ccd-backups")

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

def sort_ips(ips):
    return sorted(set(ips), key=lambda x: ipaddress.ip_address(x))

def weight_label(ip_count):
    if ip_count <= 40:
        return "mobile_safe"
    if ip_count <= 80:
        return "mobile_ok"
    if ip_count <= 120:
        return "heavy"
    return "desktop_only"

catalog = load_json(CATALOG, {})
profiles = normalize_profiles(load_json(PROFILES, {}))

CCD_DIR.mkdir(parents=True, exist_ok=True)
BACKUP_DIR.mkdir(parents=True, exist_ok=True)

for client in sorted(profiles.keys()):
    cats = profiles[client].get("categories", [])
    ips = []
    for cat in cats:
        ips.extend(catalog.get(cat, {}).get("ips", []))
    ips = sort_ips(ips)

    lines = [
        f"# auto-generated for {client}",
        'push "route-delay 5 30"'
    ]
    for cat in cats:
        item = catalog.get(cat)
        if item:
            lines.append(f"# [{cat}] {item.get('name', cat)}")
    for ip in ips:
        lines.append(f'push "route {ip} 255.255.255.255 net_gateway"')

    target = CCD_DIR / client
    if target.exists():
        ts = datetime.now().strftime("%Y-%m-%d-%H%M%S")
        shutil.copy2(target, BACKUP_DIR / f"{client}.{ts}.bak")

    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{client:20} | {len(cats):2} categories | {len(ips):4} IP | {weight_label(len(ips))}")
