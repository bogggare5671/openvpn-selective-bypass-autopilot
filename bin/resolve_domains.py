#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
from collections import defaultdict
import csv
import json
import time
import sys

import dns.resolver
import dns.exception

DOMAINS_FILE = Path("/etc/openvpn-selective-bypass-autopilot/domains.txt")
OUT_JSON = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_report.json")
OUT_CSV = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_report.csv")
OUT_V4 = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_ipv4.txt")
OUT_V6 = Path("/var/lib/openvpn-selective-bypass-autopilot/domains_ipv6.txt")

# system + публичные резолверы
RESOLVERS = {
    "system": None,
    "cloudflare": ["1.1.1.1", "1.0.0.1"],
    "google": ["8.8.8.8", "8.8.4.4"],
    "quad9": ["9.9.9.9", "149.112.112.112"],
    "adguard": ["94.140.14.14", "94.140.15.15"],
    "yandex": ["77.88.8.8", "77.88.8.1"],
}

ROUNDS = 3
SLEEP_BETWEEN_ROUNDS = 2.0
LIFETIME = 4.0

def read_domains(path: Path) -> list[str]:
    domains = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # чистим случайные URL
        line = line.replace("https://", "").replace("http://", "").strip("/")
        if "/" in line:
            line = line.split("/", 1)[0]
        domains.append(line.lower())
    return sorted(set(domains))

def make_resolver(ns: list[str] | None):
    if ns is None:
        r = dns.resolver.Resolver(configure=True)
    else:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ns
    r.lifetime = LIFETIME
    r.timeout = LIFETIME
    return r

def query_domain(domain: str, rrtype: str, resolver_name: str, ns: list[str] | None):
    r = make_resolver(ns)
    values = []
    cname = None
    err = None
    try:
        ans = r.resolve(domain, rrtype, raise_on_no_answer=False)
        try:
            cname = str(ans.canonical_name).rstrip(".")
        except Exception:
            cname = None
        if ans.rrset is not None:
            for item in ans:
                values.append(str(item))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, dns.exception.Timeout) as e:
        err = type(e).__name__
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
    return {
        "resolver": resolver_name,
        "type": rrtype,
        "values": sorted(set(values)),
        "cname": cname,
        "error": err,
    }

def main():
    if not DOMAINS_FILE.exists():
        print(f"domains file not found: {DOMAINS_FILE}", file=sys.stderr)
        sys.exit(1)

    domains = read_domains(DOMAINS_FILE)
    report = {}
    all_v4 = set()
    all_v6 = set()

    for domain in domains:
        report[domain] = {
            "A": defaultdict(list),
            "AAAA": defaultdict(list),
            "CNAME": set(),
        }

    for round_no in range(1, ROUNDS + 1):
        for domain in domains:
            for resolver_name, ns in RESOLVERS.items():
                for rrtype in ("A", "AAAA"):
                    res = query_domain(domain, rrtype, resolver_name, ns)
                    report[domain][rrtype][resolver_name].extend(res["values"])
                    if res["cname"]:
                        report[domain]["CNAME"].add(res["cname"])
                    if rrtype == "A":
                        all_v4.update(res["values"])
                    else:
                        all_v6.update(res["values"])
        if round_no < ROUNDS:
            time.sleep(SLEEP_BETWEEN_ROUNDS)

    # дедуп по каждому домену/резолверу
    for domain in domains:
        for rrtype in ("A", "AAAA"):
            for resolver_name in list(report[domain][rrtype].keys()):
                report[domain][rrtype][resolver_name] = sorted(set(report[domain][rrtype][resolver_name]))
        report[domain]["CNAME"] = sorted(report[domain]["CNAME"])

    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "resolver", "type", "values", "cname"])
        for domain in domains:
            cname = ";".join(report[domain]["CNAME"])
            for rrtype in ("A", "AAAA"):
                for resolver_name, values in report[domain][rrtype].items():
                    w.writerow([domain, resolver_name, rrtype, ";".join(values), cname])

    OUT_V4.write_text("\n".join(f"{ip}/32" for ip in sorted(all_v4)) + ("\n" if all_v4 else ""), encoding="utf-8")
    OUT_V6.write_text("\n".join(f"{ip}/128" for ip in sorted(all_v6)) + ("\n" if all_v6 else ""), encoding="utf-8")

    print("=== DONE ===")
    print(f"domains: {len(domains)}")
    print(f"unique IPv4: {len(all_v4)}")
    print(f"unique IPv6: {len(all_v6)}")
    print()
    print(OUT_JSON)
    print(OUT_CSV)
    print(OUT_V4)
    print(OUT_V6)

if __name__ == "__main__":
    main()
