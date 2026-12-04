#!/usr/bin/env python3
"""
Linux Log Analyzer - detects common attacks in Linux server logs.

Detections                              Log file      MITRE ATT&CK
  SSH brute force                       auth.log      T1110.001  Password Guessing
  Successful login after brute force    auth.log      T1078      Valid Accounts
  Port scan                             ufw.log       T1046      Network Service Discovery
  Web attacks (SQLi, XSS, path          access.log    T1190      Exploit Public-Facing Application
    traversal, command injection)
  Vulnerability scanner user agents     access.log    T1595.002  Vulnerability Scanning

Usage:
  python3 log_analyzer.py --auth auth.log --ufw ufw.log --web access.log --out report

Only standard-library Python is used, so there is nothing to install.
"""
import argparse
import csv
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from urllib.parse import unquote_plus

# ----------------------------------------------------------------------------
# Detection thresholds (tune these to reduce false positives)
# ----------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5   # failed SSH logins from one IP ...
BRUTE_FORCE_WINDOW = 60     # ... within this many seconds
PORT_SCAN_THRESHOLD = 10    # different ports probed by one IP ...
PORT_SCAN_WINDOW = 60       # ... within this many seconds

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Alert:
    severity: str
    detection: str
    source_ip: str
    first_seen: str
    last_seen: str
    count: int
    mitre: str
    details: str


# ----------------------------------------------------------------------------
# Timestamps
# ----------------------------------------------------------------------------
# Supports both syslog styles:
#   classic:  "Dec  4 10:15:01 host sshd[123]: ..."
#   ISO 8601: "2026-12-04T10:15:01.123456+05:30 host sshd[123]: ..."  (Ubuntu 24.04+)
SYSLOG_TS = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s"
)


def parse_syslog_time(line, year):
    match = SYSLOG_TS.match(line)
    if not match:
        return None
    ts = match.group("ts")
    if ts[0].isdigit():
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    # Classic syslog has no year, so we add it.
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# ----------------------------------------------------------------------------
# Sliding-window helpers
# ----------------------------------------------------------------------------
def max_events_in_window(times, window):
    """Largest number of events that fall inside any `window`-second span."""
    times = sorted(times)
    best = start = 0
    for end in range(len(times)):
        while (times[end] - times[start]).total_seconds() > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def max_distinct_in_window(events, window):
    """Largest number of distinct values (e.g. ports) seen inside any `window`-second span.
    `events` is a list of (time, value) tuples."""
    events = sorted(events)
    in_window = defaultdict(int)
    best = start = 0
    for t, value in events:
        in_window[value] += 1
        while (t - events[start][0]).total_seconds() > window:
            old = events[start][1]
            in_window[old] -= 1
            if in_window[old] == 0:
                del in_window[old]
            start += 1
        best = max(best, len(in_window))
    return best


# ----------------------------------------------------------------------------
# 1. SSH: brute force and login after brute force   (auth.log)
# ----------------------------------------------------------------------------
# "sshd-session" is used by newer OpenSSH versions instead of "sshd".
FAILED_RE = re.compile(
    r"sshd(?:-session)?\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port"
)
ACCEPTED_RE = re.compile(
    r"sshd(?:-session)?\[\d+\]: Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port"
)


def analyze_auth(lines, year):
    failures = defaultdict(list)    # ip -> [(time, user)]
    successes = defaultdict(list)   # ip -> [(time, user)]
    for line in lines:
        t = parse_syslog_time(line, year)
        if t is None:
            continue
        if m := FAILED_RE.search(line):
            failures[m["ip"]].append((t, m["user"]))
        elif m := ACCEPTED_RE.search(line):
            successes[m["ip"]].append((t, m["user"]))

    alerts = []
    for ip, attempts in failures.items():
        times = [t for t, _ in attempts]
        peak = max_events_in_window(times, BRUTE_FORCE_WINDOW)
        if peak < BRUTE_FORCE_THRESHOLD:
            continue  # a few typos is normal behaviour, not an attack
        users = sorted({u for _, u in attempts})
        alerts.append(Alert(
            "HIGH", "SSH Brute Force", ip, fmt(min(times)), fmt(max(times)), len(attempts),
            "T1110.001",
            f"{peak} failed logins within {BRUTE_FORCE_WINDOW}s; usernames tried: {', '.join(users[:5])}"
            + (" ..." if len(users) > 5 else ""),
        ))
        # Did the attacker eventually get in?
        later = [(t, u) for t, u in successes.get(ip, []) if t >= min(times)]
        if later:
            t, user = min(later)
            alerts.append(Alert(
                "CRITICAL", "Successful Login After Brute Force", ip, fmt(t), fmt(t), 1,
                "T1078",
                f"'{user}' logged in after {len(attempts)} failed attempts - possible compromised account",
            ))
    return alerts


# ----------------------------------------------------------------------------
# 2. Port scan   (ufw.log - blocked packets)
# ----------------------------------------------------------------------------
UFW_RE = re.compile(r"\[UFW BLOCK\].*?SRC=(?P<ip>\S+).*?PROTO=(?P<proto>\S+).*?DPT=(?P<port>\d+)")


def analyze_ufw(lines, year):
    probes = defaultdict(list)  # ip -> [(time, "TCP/22")]
    for line in lines:
        t = parse_syslog_time(line, year)
        m = UFW_RE.search(line)
        if t and m:
            probes[m["ip"]].append((t, f"{m['proto']}/{m['port']}"))

    alerts = []
    for ip, events in probes.items():
        peak = max_distinct_in_window(events, PORT_SCAN_WINDOW)
        if peak < PORT_SCAN_THRESHOLD:
            continue
        times = [t for t, _ in events]
        ports = {p for _, p in events}
        alerts.append(Alert(
            "MEDIUM", "Port Scan", ip, fmt(min(times)), fmt(max(times)), len(events),
            "T1046",
            f"{peak} different ports probed within {PORT_SCAN_WINDOW}s ({len(ports)} ports in total)",
        ))
    return alerts


# ----------------------------------------------------------------------------
# 3. Web attacks   (Apache / Nginx access.log, "combined" format)
# ----------------------------------------------------------------------------
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)

# (name, severity, OWASP category, pattern). Patterns run on the URL-decoded request.
WEB_SIGNATURES = [
    ("SQL Injection", "HIGH", "A03 Injection", re.compile(
        r"\bunion\b.+\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b"
        r"|\bsleep\s*\(\d|information_schema|\bwaitfor\s+delay\b", re.I)),
    ("Command Injection", "HIGH", "A03 Injection", re.compile(
        r"(?:;|\||&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b", re.I)),
    ("Cross-Site Scripting (XSS)", "MEDIUM", "A03 Injection", re.compile(
        r"<\s*script|javascript:|\bon(?:error|load)\s*=|<\s*svg[^>]*on\w+\s*=", re.I)),
    ("Path Traversal / Sensitive File Access", "MEDIUM", "A01 Broken Access Control", re.compile(
        r"\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini", re.I)),
]
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab", re.I)


def analyze_web(lines):
    hits = defaultdict(list)        # (ip, attack) -> [(time, url, status)]
    scanners = defaultdict(list)    # (ip, tool)   -> [time]
    for line in lines:
        m = WEB_RE.match(line)
        if not m:
            continue
        t = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
        url = unquote_plus(unquote_plus(m["url"]))  # decode twice to catch double-encoding
        for name, _sev, _owasp, pattern in WEB_SIGNATURES:
            if pattern.search(url):
                hits[(m["ip"], name)].append((t, url, m["status"]))
        if m["ua"] and (s := SCANNER_UA.search(m["ua"])):
            scanners[(m["ip"], s.group(0).lower())].append(t)

    meta = {name: (sev, owasp) for name, sev, owasp, _ in WEB_SIGNATURES}
    alerts = []
    for (ip, name), events in hits.items():
        sev, owasp = meta[name]
        times = [t for t, _, _ in events]
        ok = sum(1 for _, _, status in events if status.startswith("2"))
        sample = events[0][1]
        sample = sample if len(sample) <= 70 else sample[:67] + "..."
        alerts.append(Alert(
            sev, name, ip, fmt(min(times)), fmt(max(times)), len(events), "T1190",
            f"OWASP {owasp}; {ok} of {len(events)} got HTTP 2xx; e.g. {sample}",
        ))
    for (ip, tool), times in scanners.items():
        alerts.append(Alert(
            "LOW", "Vulnerability Scanner Detected", ip, fmt(min(times)), fmt(max(times)),
            len(times), "T1595.002", f"User-Agent contains '{tool}'",
        ))
    return alerts


# ----------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------
def print_report(alerts):
    print("=" * 78)
    print(" LINUX LOG ANALYZER - DETECTION REPORT")
    print("=" * 78)
    if not alerts:
        print(" No suspicious activity detected.")
        return
    totals = defaultdict(int)
    for a in alerts:
        totals[a.severity] += 1
    print(" Alerts: " + "  ".join(f"{s}={totals[s]}" for s in SEVERITY_ORDER if totals[s]))
    print("-" * 78)
    for a in alerts:
        print(f"[{a.severity:<8}] {a.detection}  |  {a.source_ip}  |  MITRE {a.mitre}")
        print(f"           {a.first_seen} -> {a.last_seen}  |  events: {a.count}")
        print(f"           {a.details}")
    print("-" * 78)
    by_ip = defaultdict(int)
    for a in alerts:
        by_ip[a.source_ip] += 1
    print(" Top source IPs: " + ", ".join(
        f"{ip} ({n})" for ip, n in sorted(by_ip.items(), key=lambda x: -x[1])[:5]))


def save_report(alerts, prefix):
    rows = [asdict(a) for a in alerts]
    with open(f"{prefix}.json", "w", encoding="utf-8") as f:
        json.dump({"generated": fmt(datetime.now()), "alert_count": len(rows), "alerts": rows}, f, indent=2)
    with open(f"{prefix}.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(Alert.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(rows)
    print(f" Saved {prefix}.json and {prefix}.csv")


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.readlines()


def main():
    parser = argparse.ArgumentParser(description="Detect attacks in Linux auth, UFW and web server logs.")
    parser.add_argument("--auth", help="SSH log, e.g. /var/log/auth.log")
    parser.add_argument("--ufw", help="UFW firewall log, e.g. /var/log/ufw.log")
    parser.add_argument("--web", help="Apache/Nginx access log, e.g. /var/log/apache2/access.log")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year for classic syslog timestamps (default: this year)")
    parser.add_argument("--out", help="save the report as <OUT>.json and <OUT>.csv")
    args = parser.parse_args()
    if not (args.auth or args.ufw or args.web):
        parser.error("give at least one of --auth, --ufw or --web")

    alerts = []
    if args.auth:
        alerts += analyze_auth(read_lines(args.auth), args.year)
    if args.ufw:
        alerts += analyze_ufw(read_lines(args.ufw), args.year)
    if args.web:
        alerts += analyze_web(read_lines(args.web))
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.first_seen))

    print_report(alerts)
    if args.out:
        save_report(alerts, args.out)


if __name__ == "__main__":
    main()
