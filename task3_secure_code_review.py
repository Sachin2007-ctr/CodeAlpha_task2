#!/usr/bin/env python3
"""
Task 3: Secure Coding Review Tool
CodeAlpha Cybersecurity Internship
Description: Analyzes Python source code for common security vulnerabilities
             using static analysis and manual inspection patterns.
"""

import ast
import re
import sys
import os
from pathlib import Path

# ─────────────────────────────────────────────
# VULNERABILITY PATTERNS
# ─────────────────────────────────────────────

# Regex-based patterns (quick scan)
REGEX_PATTERNS = [
    {
        "id": "SEC-001",
        "name": "Hardcoded Password / Secret",
        "severity": "CRITICAL",
        "pattern": re.compile(
            r'(password|passwd|secret|api_key|token|auth)\s*=\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE
        ),
        "fix": "Use environment variables or a secrets manager (e.g., os.environ['SECRET']) instead of hardcoding credentials.",
    },
    {
        "id": "SEC-002",
        "name": "SQL Injection Risk",
        "severity": "CRITICAL",
        "pattern": re.compile(
            r'(execute|query|cursor\.execute)\s*\(\s*["\'].*%(s|d).*["\'].*%\s*\(',
            re.IGNORECASE
        ),
        "fix": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id=?', (user_id,))",
    },
    {
        "id": "SEC-003",
        "name": "Use of eval() / exec()",
        "severity": "HIGH",
        "pattern": re.compile(r'\b(eval|exec)\s*\('),
        "fix": "Avoid eval()/exec() with untrusted input. Use ast.literal_eval() for safe parsing.",
    },
    {
        "id": "SEC-004",
        "name": "Shell Injection Risk (shell=True)",
        "severity": "HIGH",
        "pattern": re.compile(r'subprocess\.(call|run|Popen).*shell\s*=\s*True'),
        "fix": "Use shell=False and pass arguments as a list: subprocess.run(['ls', '-la'])",
    },
    {
        "id": "SEC-005",
        "name": "Use of MD5 / SHA1 (Weak Hashing)",
        "severity": "HIGH",
        "pattern": re.compile(r'hashlib\.(md5|sha1)\s*\(', re.IGNORECASE),
        "fix": "Use SHA-256 or SHA-3: hashlib.sha256(data).hexdigest()",
    },
    {
        "id": "SEC-006",
        "name": "Insecure Random (random module for security)",
        "severity": "MEDIUM",
        "pattern": re.compile(r'\brandom\.(randint|random|choice|shuffle)\b'),
        "fix": "Use secrets module for security-sensitive randomness: secrets.token_hex(16)",
    },
    {
        "id": "SEC-007",
        "name": "SSL Certificate Verification Disabled",
        "severity": "HIGH",
        "pattern": re.compile(r'verify\s*=\s*False', re.IGNORECASE),
        "fix": "Never disable SSL verification in production. Use verify=True or provide a CA bundle path.",
    },
    {
        "id": "SEC-008",
        "name": "Pickle Deserialization (Unsafe)",
        "severity": "HIGH",
        "pattern": re.compile(r'\bpickle\.loads?\b'),
        "fix": "Never unpickle data from untrusted sources. Use JSON or protobuf instead.",
    },
    {
        "id": "SEC-009",
        "name": "Debug Mode Enabled",
        "severity": "MEDIUM",
        "pattern": re.compile(r'debug\s*=\s*True', re.IGNORECASE),
        "fix": "Disable debug mode in production. Use environment-based config: DEBUG=os.getenv('DEBUG', False)",
    },
    {
        "id": "SEC-010",
        "name": "Broad Exception Handling (hides errors)",
        "severity": "LOW",
        "pattern": re.compile(r'except\s*:\s*$|except\s+Exception\s*:', re.MULTILINE),
        "fix": "Catch specific exceptions. Broad except clauses can hide security-relevant errors.",
    },
]

# ─────────────────────────────────────────────
# SAMPLE VULNERABLE CODE (for demo)
# ─────────────────────────────────────────────

SAMPLE_VULNERABLE_CODE = '''
import sqlite3
import subprocess
import hashlib
import random
import pickle
import requests

# Hardcoded credentials (SEC-001)
password = "admin123"
api_key  = "sk-abc123secret"

def login(username, user_input):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection (SEC-002)
    cursor.execute("SELECT * FROM users WHERE username='%s'" % user_input)
    return cursor.fetchone()

def run_command(user_cmd):
    # Shell injection (SEC-004)
    subprocess.run(user_cmd, shell=True)

def hash_password(pwd):
    # Weak hashing (SEC-005)
    return hashlib.md5(pwd.encode()).hexdigest()

def generate_token():
    # Insecure random (SEC-006)
    return str(random.randint(100000, 999999))

def fetch_data(url):
    # SSL disabled (SEC-007)
    return requests.get(url, verify=False)

def load_object(data):
    # Pickle deserialization (SEC-008)
    return pickle.loads(data)

# Debug mode (SEC-009)
DEBUG = True

def process(x):
    try:
        result = eval(x)   # eval() (SEC-003)
    except:                # broad except (SEC-010)
        pass
'''

# ─────────────────────────────────────────────
# SCANNER ENGINE
# ─────────────────────────────────────────────

class SecurityScanner:
    def __init__(self):
        self.findings = []

    def scan_text(self, code: str, filename: str = "<string>"):
        lines = code.splitlines()
        for pattern_info in REGEX_PATTERNS:
            for line_num, line in enumerate(lines, start=1):
                if pattern_info["pattern"].search(line):
                    self.findings.append({
                        "file": filename,
                        "line": line_num,
                        "code": line.strip(),
                        **pattern_info,
                        "pattern": None,  # remove compiled regex from output
                    })

    def scan_file(self, filepath: str):
        path = Path(filepath)
        if not path.exists():
            print(f"[!] File not found: {filepath}")
            return
        code = path.read_text(encoding="utf-8", errors="ignore")
        self.scan_text(code, filepath)

    def report(self):
        print("\n" + "=" * 70)
        print("  CodeAlpha — Secure Code Review Report")
        print("  Task 3 | Cybersecurity Internship")
        print("=" * 70)

        if not self.findings:
            print("\n  ✅ No vulnerabilities detected.")
            return

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self.findings.sort(key=lambda f: severity_order.get(f["severity"], 9))

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

        print(f"\n  Total Issues Found: {len(self.findings)}")
        print(f"  CRITICAL : {severity_counts['CRITICAL']}")
        print(f"  HIGH     : {severity_counts['HIGH']}")
        print(f"  MEDIUM   : {severity_counts['MEDIUM']}")
        print(f"  LOW      : {severity_counts['LOW']}")
        print()

        for idx, f in enumerate(self.findings, 1):
            severity_icons = {
                "CRITICAL": "🔴",
                "HIGH": "🟠",
                "MEDIUM": "🟡",
                "LOW": "🔵",
            }
            icon = severity_icons.get(f["severity"], "⚪")
            print(f"  {'─'*64}")
            print(f"  [{idx}] {icon} [{f['severity']}] {f['id']} — {f['name']}")
            print(f"       File : {f['file']}  Line : {f['line']}")
            print(f"       Code : {f['code']}")
            print(f"       Fix  : {f['fix']}")

        print(f"\n  {'─'*64}")
        print("\n  📋 Remediation Priority:")
        print("  1. Fix all CRITICAL issues immediately (data breach risk)")
        print("  2. Address HIGH severity before deployment")
        print("  3. Schedule MEDIUM & LOW fixes in next sprint")
        print("\n" + "=" * 70)


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def main():
    scanner = SecurityScanner()

    if len(sys.argv) > 1:
        # Scan provided file
        target = sys.argv[1]
        print(f"[*] Scanning file: {target}")
        scanner.scan_file(target)
    else:
        # Demo: scan the built-in vulnerable sample
        print("[*] No file provided — scanning built-in vulnerable code demo...")
        scanner.scan_text(SAMPLE_VULNERABLE_CODE, filename="vulnerable_demo.py")

    scanner.report()


if __name__ == "__main__":
    main()
