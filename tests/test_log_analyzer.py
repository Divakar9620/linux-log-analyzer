"""Run with:  python3 -m unittest discover tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import log_analyzer as la  # noqa: E402


def failed(sec, ip="10.0.0.5", user="root", proc="sshd"):
    return f"Dec  4 10:00:{sec:02d} srv {proc}[100]: Failed password for {user} from {ip} port 4000 ssh2"


class TestSSH(unittest.TestCase):
    def test_brute_force_detected(self):
        alerts = la.analyze_auth([failed(s) for s in range(0, 10, 2)], 2026)
        self.assertEqual([a.detection for a in alerts], ["SSH Brute Force"])

    def test_few_typos_not_flagged(self):
        alerts = la.analyze_auth([failed(0), failed(5), failed(9)], 2026)
        self.assertEqual(alerts, [])

    def test_slow_attempts_outside_window_not_flagged(self):
        lines = [f"Dec  4 10:{m:02d}:00 srv sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2"
                 for m in range(0, 10, 2)]  # 5 attempts, 2 minutes apart
        self.assertEqual(la.analyze_auth(lines, 2026), [])

    def test_login_after_brute_force_is_critical(self):
        lines = [failed(s) for s in range(6)]
        lines.append("Dec  4 10:00:30 srv sshd[1]: Accepted password for root from 10.0.0.5 port 4000 ssh2")
        severities = {a.severity for a in la.analyze_auth(lines, 2026)}
        self.assertIn("CRITICAL", severities)

    def test_iso_timestamps_and_sshd_session(self):
        lines = [f"2026-12-04T10:00:0{s}.123456+05:30 srv sshd-session[9]: Failed password for "
                 f"invalid user admin from 10.0.0.9 port 1 ssh2" for s in range(6)]
        alerts = la.analyze_auth(lines, 2026)
        self.assertEqual(alerts[0].source_ip, "10.0.0.9")


class TestPortScan(unittest.TestCase):
    def line(self, sec, port):
        return (f"Dec  4 10:00:{sec:02d} srv kernel: [1.0] [UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.7 "
                f"DST=10.0.0.1 PROTO=TCP SPT=5000 DPT={port} SYN")

    def test_scan_detected(self):
        alerts = la.analyze_ufw([self.line(1, p) for p in range(20, 40)], 2026)
        self.assertEqual(alerts[0].detection, "Port Scan")

    def test_same_port_repeated_not_a_scan(self):
        self.assertEqual(la.analyze_ufw([self.line(s, 22) for s in range(30)], 2026), [])


class TestWeb(unittest.TestCase):
    def line(self, url, ua="Mozilla/5.0"):
        return f'1.2.3.4 - - [04/Dec/2026:10:00:00 +0530] "GET {url} HTTP/1.1" 200 100 "-" "{ua}"'

    def detections(self, url, ua="Mozilla/5.0"):
        return {a.detection for a in la.analyze_web([self.line(url, ua)])}

    def test_url_encoded_sqli(self):
        self.assertIn("SQL Injection", self.detections("/p.php?id=1%27%20OR%20%271%27%3D%271"))

    def test_double_encoded_xss(self):
        self.assertIn("Cross-Site Scripting (XSS)", self.detections("/s?q=%253Cscript%253Ealert(1)"))

    def test_path_traversal(self):
        self.assertIn("Path Traversal / Sensitive File Access", self.detections("/i.php?f=../../etc/passwd"))

    def test_command_injection(self):
        self.assertIn("Command Injection", self.detections("/ping?h=1.1.1.1%3Bwhoami"))

    def test_scanner_user_agent(self):
        self.assertIn("Vulnerability Scanner Detected", self.detections("/", ua="sqlmap/1.8"))

    def test_normal_request_is_clean(self):
        self.assertEqual(self.detections("/search.php?q=running+shoes&page=2"), set())


if __name__ == "__main__":
    unittest.main()
