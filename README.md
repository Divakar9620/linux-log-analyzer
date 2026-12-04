# Linux Log Analyzer

A Python tool that reads Linux server logs and detects common attacks, the way a SOC analyst
triages alerts. It parses SSH authentication logs, UFW firewall logs and Apache/Nginx access logs,
applies time-window detection rules, and produces a prioritised report with MITRE ATT&CK mapping.

No external libraries: standard-library Python 3.8+ only.

## Detections

| Detection | Log | Rule | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| SSH brute force | auth.log | 5+ failed logins from one IP within 60 s | High | T1110.001 Password Guessing |
| Login after brute force | auth.log | Successful login from an IP that was brute-forcing | Critical | T1078 Valid Accounts |
| Port scan | ufw.log | 10+ different ports blocked for one IP within 60 s | Medium | T1046 Network Service Discovery |
| SQL injection | access.log | `UNION SELECT`, `' OR '1'='1`, `SLEEP(`, `information_schema` … | High | T1190 (OWASP A03) |
| Command injection | access.log | `;cat`, `\|whoami`, `$(id)` … | High | T1190 (OWASP A03) |
| Cross-site scripting | access.log | `<script`, `onerror=`, `javascript:` … | Medium | T1190 (OWASP A03) |
| Path traversal / sensitive file | access.log | `../`, `/etc/passwd`, `win.ini` | Medium | T1190 (OWASP A01) |
| Vulnerability scanner | access.log | User-Agent contains sqlmap, Nikto, Nmap, Gobuster … | Low | T1595.002 Vulnerability Scanning |

Requests are URL-decoded twice before matching, so encoded and double-encoded payloads are caught.
Thresholds sit at the top of `log_analyzer.py` and can be tuned to cut false positives.

## Quick start

```bash
python3 generate_sample_logs.py                     # creates sample_logs/ with normal + attack traffic
python3 log_analyzer.py --auth sample_logs/auth.log --ufw sample_logs/ufw.log \
                        --web sample_logs/access.log --out report
python3 -m unittest discover tests                   # 13 unit tests
```

`--out report` writes `report.json` and `report.csv` for import into a spreadsheet or SIEM.
See `sample_output.txt` for the console report.

## Home lab: testing with real attack traffic

All attacks were run only against my own virtual machines on an isolated host-only network.

| VM | Role | IP |
|---|---|---|
| Ubuntu Server 24.04 | Target: OpenSSH, Apache, UFW | 192.168.56.102 |
| Kali Linux | Attacker | 192.168.56.101 |

**Target setup (Ubuntu):**
```bash
sudo apt update && sudo apt install -y openssh-server apache2 ufw
sudo adduser testuser                      # deliberately weak password for the lab
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp
sudo ufw logging high                      # log blocked packets without rate limiting
sudo ufw enable
```

**Attacks (Kali):**
```bash
nmap -sS 192.168.56.102                                       # port scan       -> ufw.log
hydra -l testuser -P passwords.txt -t 4 ssh://192.168.56.102  # SSH brute force -> auth.log
nikto -h http://192.168.56.102                                # web scanner     -> access.log
sqlmap -u "http://192.168.56.102/index.html?id=1" --batch     # SQL injection   -> access.log
```

**Analyse (Ubuntu):**
```bash
mkdir -p ~/lab-logs
sudo cp /var/log/auth.log /var/log/ufw.log /var/log/apache2/access.log ~/lab-logs/
sudo chown $USER ~/lab-logs/*
python3 log_analyzer.py --auth ~/lab-logs/auth.log --ufw ~/lab-logs/ufw.log \
                        --web ~/lab-logs/access.log --out lab-report
```

Both classic syslog timestamps (`Dec  4 10:15:01`) and the ISO 8601 timestamps used by newer
Ubuntu releases are supported, as is the `sshd-session` process name used by newer OpenSSH.

## Limitations and next steps

- Signature-based web detection can miss obfuscated payloads and can flag harmless URLs.
- Port-scan detection depends on UFW logging blocked packets.
- Next steps: forward alerts to a SIEM (Wazuh or Splunk), add GeoIP lookup for source IPs,
  and auto-block attacking IPs with UFW (an active response).
