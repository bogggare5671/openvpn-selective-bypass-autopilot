#!/usr/bin/env bash
set -euo pipefail
source /etc/openvpn-selective-bypass-autopilot/autopilot.env

TARGET="${1:-}"
DURATION="${2:-${CAPTURE_SECONDS:-12}}"
OUT_JSON="${3:-/var/lib/openvpn-selective-bypass-autopilot/observed_ip_candidates.json}"
CATALOG="${4:-/etc/openvpn-selective-bypass-autopilot/category_catalog.json}"

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <client_name_or_vpn_ip> [duration_seconds] [out_json] [category_catalog.json]"
  exit 1
fi

OUT_TXT="${OUT_JSON%.json}.txt"

resolve_client_ip() {
  local target="$1"

  if [[ "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "$target"
    return 0
  fi

  awk -F, -v cn="$target" '
    BEGIN { in_routes=0 }
    /^ROUTING TABLE$/ { in_routes=1; next }
    /^GLOBAL STATS$/ { in_routes=0 }
    in_routes && $2==cn { print $1; exit }
  ' "$OPENVPN_STATUS_LOG"
}

CLIENT_IP="$(resolve_client_ip "$TARGET" || true)"

if [[ -z "$CLIENT_IP" ]]; then
  echo "Could not resolve VPN IP for target: $TARGET"
  exit 1
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

echo "Capturing traffic for $TARGET ($CLIENT_IP) during ${DURATION}s..."
echo

timeout "$DURATION" tcpdump -ni any "(host $CLIENT_IP) and (tcp or udp)" 2>/dev/null > "$TMP" || true

python3 - "$TARGET" "$CLIENT_IP" "$TMP" "$CATALOG" "$OUT_JSON" "$OUT_TXT" "$NOISE_EXACT_IPS" "$NOISE_IPV4_CIDRS" <<'PY'
import sys, re, json, ipaddress
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone

target_name = sys.argv[1]
client_ip = sys.argv[2]
dump_file = Path(sys.argv[3])
catalog_file = Path(sys.argv[4])
out_json = Path(sys.argv[5])
out_txt = Path(sys.argv[6])
noise_exact_ips = set(sys.argv[7].split()) if len(sys.argv) > 7 and sys.argv[7].strip() else set()
noise_cidrs = [ipaddress.ip_network(x) for x in sys.argv[8].split()] if len(sys.argv) > 8 and sys.argv[8].strip() else []

line_re = re.compile(
    r'^\S+\s+\S+\s+(In|Out)\s+IP\s+([0-9.]+)\.(\d+)\s+>\s+([0-9.]+)\.(\d+):\s*(.*)$'
)

def load_catalog(path):
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding='utf-8'))

def last_octet(ip):
    try:
        return int(ip.split(".")[-1])
    except Exception:
        return None

def now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def ip_in_any_cidr(ip, cidrs):
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(obj in net for net in cidrs)

catalog = load_catalog(catalog_file)

exact_map = defaultdict(set)
same24_map = defaultdict(set)
same24_ips = defaultdict(list)

for cat, item in catalog.items():
    ips = set(item.get("ips", [])) | set(item.get("manual_ips", []))
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        exact_map[ip].add(cat)
        prefix24 = ".".join(ip.split(".")[:3])
        same24_map[prefix24].add(cat)
        same24_ips[prefix24].append((ip, cat))

stats = defaultdict(lambda: {
    "c2r_packets": 0,
    "r2c_packets": 0,
    "client_syn": 0,
    "server_synack": 0,
    "client_rst": 0,
    "server_rst": 0,
    "client_fin": 0,
    "server_fin": 0,
    "udp_c2r": 0,
    "udp_r2c": 0,
    "ports": set(),
    "sample_lines": []
})

for raw in dump_file.read_text(encoding="utf-8", errors="ignore").splitlines():
    m = line_re.match(raw)
    if not m:
        continue

    _io, src, sport, dst, dport, rest = m.groups()

    remote = None
    direction = None
    port = None

    if src == client_ip and dst != client_ip:
        remote = dst
        direction = "c2r"
        port = int(dport)
    elif dst == client_ip and src != client_ip:
        remote = src
        direction = "r2c"
        port = int(sport)
    else:
        continue

    st = stats[remote]
    st["ports"].add(port)

    if len(st["sample_lines"]) < 3:
        st["sample_lines"].append(raw)

    if direction == "c2r":
        st["c2r_packets"] += 1
    else:
        st["r2c_packets"] += 1

    if "UDP" in rest:
        if direction == "c2r":
            st["udp_c2r"] += 1
        else:
            st["udp_r2c"] += 1

    if "Flags [" in rest:
        if direction == "c2r":
            if "Flags [S" in rest:
                st["client_syn"] += 1
            if "Flags [R" in rest:
                st["client_rst"] += 1
            if "Flags [F" in rest:
                st["client_fin"] += 1
        else:
            if "Flags [S." in rest or "Flags [S.E" in rest:
                st["server_synack"] += 1
            if "Flags [R" in rest:
                st["server_rst"] += 1
            if "Flags [F" in rest:
                st["server_fin"] += 1

def classify(ip, st):
    exact = sorted(exact_map.get(ip, []))
    prefix24 = ".".join(ip.split(".")[:3])
    same24 = sorted(same24_map.get(prefix24, []))

    adjacent_cats = set()
    ip_last = last_octet(ip)
    if ip_last is not None:
        for known_ip, cat in same24_ips.get(prefix24, []):
            k_last = last_octet(known_ip)
            if k_last is not None and abs(ip_last - k_last) <= 2:
                adjacent_cats.add(cat)
    adjacent_cats = sorted(adjacent_cats)

    no_reply = st["client_syn"] >= 2 and st["server_synack"] == 0 and st["r2c_packets"] == 0
    partial_no_reply = st["client_syn"] >= 2 and st["server_synack"] == 0 and st["r2c_packets"] > 0
    active = st["c2r_packets"] > 0 and st["r2c_packets"] > 0 and (st["server_synack"] > 0 or st["udp_r2c"] > 0)

    score = 0
    reasons = []

    if exact:
        score += 100
        reasons.append("exact_category")
    if adjacent_cats:
        score += 45
        reasons.append("adjacent_to_known_ip")
    elif same24:
        score += 25
        reasons.append("same_/24_as_known_ip")
    if no_reply:
        score += 20
        reasons.append("repeated_syn_no_reply")
    elif partial_no_reply:
        score += 10
        reasons.append("syn_without_synack")
    if active:
        score += 5
        reasons.append("active_exchange")

    ports = st["ports"]

    noise = False
    noise_reason = None

    if ip in noise_exact_ips:
        noise = True
        noise_reason = "noise_exact_ip"
    elif 123 in ports:
        noise = True
        noise_reason = "ntp"
    elif ip_in_any_cidr(ip, noise_cidrs) and not exact and not adjacent_cats and not same24 and not no_reply:
        noise = True
        noise_reason = "infra_cidr"

    return {
        "exact_categories": exact,
        "same24_categories": same24,
        "adjacent_categories": adjacent_cats,
        "no_reply": no_reply,
        "partial_no_reply": partial_no_reply,
        "active": active,
        "score": score,
        "reasons": reasons,
        "noise": noise,
        "noise_reason": noise_reason,
        "ports": sorted(ports)
    }

results = []
for ip, st in stats.items():
    cls = classify(ip, st)
    item = {
        "ip": ip,
        "c2r_packets": st["c2r_packets"],
        "r2c_packets": st["r2c_packets"],
        "client_syn": st["client_syn"],
        "server_synack": st["server_synack"],
        "udp_c2r": st["udp_c2r"],
        "udp_r2c": st["udp_r2c"],
        "sample_lines": st["sample_lines"],
        **cls
    }
    results.append(item)

results.sort(key=lambda x: (x["noise"], -x["score"], -x["client_syn"], -(x["c2r_packets"] + x["r2c_packets"]), x["ip"]))

payload = {
    "generated_at": now_iso(),
    "target_name": target_name,
    "client_ip": client_ip,
    "results": results
}
out_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

visible = [x for x in results if not x["noise"]]

lines = []
lines.append("=== LIKELY BLOCKED / NO REPLY ===")
blocked = [x for x in visible if x["no_reply"] or x["partial_no_reply"]]
if blocked:
    for x in blocked:
        near = x["adjacent_categories"] or x["same24_categories"]
        lines.append(f"{x['ip']:16} score={x['score']:3} syn={x['client_syn']:2} synack={x['server_synack']:2} c2r={x['c2r_packets']:3} r2c={x['r2c_packets']:3} exact={','.join(x['exact_categories']) or '-'} near={','.join(near) or '-'}")
else:
    lines.append("none")

lines.append("")
lines.append("=== ACTIVE EXCHANGE ===")
active_rows = [x for x in visible if x["active"]]
if active_rows:
    for x in active_rows:
        near = x["adjacent_categories"] or x["same24_categories"]
        lines.append(f"{x['ip']:16} score={x['score']:3} c2r={x['c2r_packets']:3} r2c={x['r2c_packets']:3} exact={','.join(x['exact_categories']) or '-'} near={','.join(near) or '-'}")
else:
    lines.append("none")

lines.append("")
lines.append("=== TOP CANDIDATES ===")
for x in visible[:15]:
    near = x["adjacent_categories"] or x["same24_categories"]
    lines.append(f"{x['ip']:16} score={x['score']:3} syn={x['client_syn']:2} synack={x['server_synack']:2} c2r={x['c2r_packets']:3} r2c={x['r2c_packets']:3} exact={','.join(x['exact_categories']) or '-'} near={','.join(near) or '-'} reasons={','.join(x['reasons']) or '-'}")

lines.append("")
lines.append("=== HIDDEN AS INFRA NOISE ===")
hidden = [x for x in results if x["noise"]]
if hidden:
    for x in hidden[:15]:
        lines.append(f"{x['ip']:16} reason={x['noise_reason']} ports={','.join(str(p) for p in x['ports'])}")
else:
    lines.append("none")

text = "\n".join(lines) + "\n"
out_txt.write_text(text, encoding="utf-8")
print(text, end="")
PY
