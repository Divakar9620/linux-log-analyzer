#!/usr/bin/env python3
"""
Creates sample auth.log, ufw.log and access.log files in ./sample_logs so the
analyzer can be tried without a lab. They mix normal activity with attacks.
IP addresses are from private / documentation ranges.
"""
import os
import random
from datetime import datetime, timedelta

random.seed(7)
OUT = "sample_logs"
HOST = "ubuntu-srv"
START = datetime(2026, 12, 4, 10, 0, 0)

ATTACKER = "192.168.56.101"     # Kali VM in the lab
BOTNET = "203.0.113.45"         # internet brute-forcer
ADMIN = "192.168.56.1"          # legitimate admin who mistypes a password
WEB_SCANNER = "198.51.100.23"   # runs Nikto
USERS = ["root", "admin", "test", "ubuntu", "oracle", "guest", "pi", "testuser"]


def syslog(t):
    return f"{t.strftime('%b')} {t.day:>2} {t.strftime('%H:%M:%S')}"


def apache(t):
    return t.strftime("%d/%b/%Y:%H:%M:%S +0530")


def auth_log():
    lines, pid = [], 2100
    # Normal: admin logs in after two typos (should NOT alert)
    t = START + timedelta(minutes=2)
    for _ in range(2):
        lines.append((t, f"sshd[{pid}]: Failed password for divakar from {ADMIN} port 50122 ssh2"))
        t += timedelta(seconds=6)
    lines.append((t, f"sshd[{pid}]: Accepted password for divakar from {ADMIN} port 50122 ssh2"))

    # Attack 1: Hydra brute force from the Kali VM that eventually succeeds
    t = START + timedelta(minutes=20)
    for i in range(42):
        pid += 1
        user = "testuser"
        lines.append((t, f"sshd[{pid}]: Failed password for {user} from {ATTACKER} port {40000 + i} ssh2"))
        t += timedelta(seconds=random.uniform(0.4, 1.2))
    lines.append((t, f"sshd[{pid}]: Accepted password for testuser from {ATTACKER} port 40050 ssh2"))

    # Attack 2: internet bot guessing many usernames, never succeeds
    t = START + timedelta(minutes=35)
    for i in range(18):
        pid += 1
        user = random.choice(USERS[:-1])
        invalid = "" if user == "root" else "invalid user "
        lines.append((t, f"sshd[{pid}]: Failed password for {invalid}{user} from {BOTNET} port {51000 + i} ssh2"))
        t += timedelta(seconds=random.uniform(1, 3))

    # Background noise
    for m in range(0, 60, 10):
        lines.append((START + timedelta(minutes=m), "CRON[1999]: pam_unix(cron:session): session opened for user root(uid=0)"))
    lines.sort()
    return [f"{syslog(t)} {HOST} {msg}" for t, msg in lines]


def ufw_log():
    lines = []
    def block(t, src, port, proto="TCP"):
        return (t, f"kernel: [{random.randint(1000, 9999)}.{random.randint(100, 999)}] [UFW BLOCK] "
                   f"IN=enp0s8 OUT= MAC=08:00:27:aa:bb:cc SRC={src} DST=192.168.56.102 LEN=44 TOS=0x00 "
                   f"PREC=0x00 TTL=45 ID={random.randint(1, 65535)} PROTO={proto} SPT={random.randint(30000, 65000)} "
                   f"DPT={port} WINDOW=1024 RES=0x00 SYN URGP=0")
    # Attack: Nmap SYN scan of 120 ports in a few seconds
    t = START + timedelta(minutes=15)
    for port in random.sample(range(1, 1024), 120):
        lines.append(block(t, ATTACKER, port))
        t += timedelta(milliseconds=random.randint(10, 60))
    # Normal: a few random blocked packets from the internet (should NOT alert)
    for i in range(4):
        lines.append(block(START + timedelta(minutes=5 + i * 9), "192.0.2.77", random.choice([23, 445, 3389])))
    lines.sort()
    return [f"{syslog(t)} {HOST} {msg}" for t, msg in lines]


def access_log():
    lines = []
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
    def req(t, ip, url, status=200, ua=browser, size=None):
        return (t, f'{ip} - - [{apache(t)}] "GET {url} HTTP/1.1" {status} {size or random.randint(300, 9000)} "-" "{ua}"')

    # Normal visitors
    pages = ["/", "/index.php", "/products.php?id=12", "/products.php?id=7", "/cart.php", "/about.html",
             "/search.php?q=running+shoes", "/static/app.css", "/static/logo.png"]
    for i in range(60):
        t = START + timedelta(seconds=i * 50)
        lines.append(req(t, f"192.168.56.{random.randint(20, 40)}", random.choice(pages)))

    # Attack: sqlmap against a product page
    t = START + timedelta(minutes=25)
    sqli = ["/products.php?id=12%27%20OR%20%271%27%3D%271",
            "/products.php?id=12%20UNION%20ALL%20SELECT%20NULL%2CNULL%2Cversion()--%20-",
            "/products.php?id=12%20AND%20SLEEP(5)",
            "/products.php?id=-1%20UNION%20SELECT%20table_name%2C2%20FROM%20information_schema.tables"]
    for i in range(16):
        lines.append(req(t, ATTACKER, sqli[i % len(sqli)], status=random.choice([200, 500]), ua="sqlmap/1.8.11#stable (https://sqlmap.org)"))
        t += timedelta(seconds=2)

    # Attack: Nikto scan with XSS and path traversal probes
    t = START + timedelta(minutes=40)
    nikto = ["/search.php?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E",
             "/index.php?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd",
             "/search.php?q=%253Csvg%2520onload%253Dalert(1)%253E",   # double-encoded
             "/admin/", "/phpmyadmin/", "/.git/config"]
    for i in range(24):
        lines.append(req(t, WEB_SCANNER, nikto[i % len(nikto)], status=random.choice([404, 404, 403, 200]),
                         ua="Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:007294)"))
        t += timedelta(seconds=1)

    # Attack: manual command injection attempt
    t = START + timedelta(minutes=48)
    for payload in ["/ping.php?host=127.0.0.1%3Bcat%20%2Fetc%2Fpasswd", "/ping.php?host=127.0.0.1%7Cwhoami"]:
        lines.append(req(t, ATTACKER, payload, status=200, ua="curl/8.5.0"))
        t += timedelta(seconds=5)

    lines.sort()
    return [msg for _, msg in lines]


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name, content in [("auth.log", auth_log()), ("ufw.log", ufw_log()), ("access.log", access_log())]:
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write("\n".join(content) + "\n")
        print(f"wrote {OUT}/{name} ({len(content)} lines)")
