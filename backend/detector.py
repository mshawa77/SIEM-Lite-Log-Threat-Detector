import re
import datetime
import urllib.request
import json
from typing import List, Dict

SSH_FAILED_PATTERN = re.compile(
    r'(?:Failed password|authentication failure|Connection closed by authenticating user).*?(?:from\s+)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
    re.IGNORECASE
)

SQLI_PATTERNS = [
    re.compile(r"(\bOR\b|\bAND\b).*?['\"].*?=.*?['\"]", re.IGNORECASE),
    re.compile(r"UNION\s+(ALL\s+)?SELECT", re.IGNORECASE),
    re.compile(r"['\"]\s*(?:OR|AND)\s*['\"].*?=", re.IGNORECASE),
    re.compile(r"SELECT.*?FROM.*?INFORMATION_SCHEMA", re.IGNORECASE),
    re.compile(r"DROP\s+TABLE", re.IGNORECASE),
    re.compile(r"'\s*OR\s*'1'\s*=\s*'1", re.IGNORECASE),
]

PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"(?:\.\./){2,}(?:etc|var|usr|windows|boot)", re.IGNORECASE),
    re.compile(r"(?:\.\.\\){2,}(?:windows|etc|var)", re.IGNORECASE),
    re.compile(r"\.\./\.\./\.\./", re.IGNORECASE),
    re.compile(r"(?:\.\./|\.\.\\)+(?:etc|var|windows|boot|usr|proc)", re.IGNORECASE),
    re.compile(r"/etc/passwd|/etc/shadow|/etc/hosts", re.IGNORECASE),
]

GEO_CACHE: Dict[str, tuple] = {}

def extract_ip(text: str) -> str:
    match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', text)
    return match.group(1) if match else "0.0.0.0"

def geo_lookup(ip: str) -> tuple:
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    if ip in ("0.0.0.0", "127.0.0.1", "localhost"):
        GEO_CACHE[ip] = ("", "")
        return ("", "")
    try:
        req = urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=country,countryCode", timeout=3)
        data = json.loads(req.read().decode())
        country = data.get("country", "")
        code = data.get("countryCode", "")
        GEO_CACHE[ip] = (country, code)
        return (country, code)
    except:
        GEO_CACHE[ip] = ("", "")
        return ("", "")

def detect_threats(log_content: str) -> List[Dict]:
    alerts = []
    lines = log_content.split('\n')
    now = datetime.datetime.utcnow().isoformat()

    for line in lines:
        line = line.strip()
        if not line:
            continue

        # SSH Brute Force
        ssh_match = SSH_FAILED_PATTERN.search(line)
        if ssh_match:
            ip = ssh_match.group(1)
            country, code = geo_lookup(ip)
            alerts.append({
                "timestamp": now, "source_ip": ip, "log_type": "SSH",
                "threat_level": "High", "description": "Failed SSH login attempt (Brute Force)",
                "raw_log": line, "country": country, "country_code": code
            })
            continue

        # SQL Injection
        is_sqli = False
        for pat in SQLI_PATTERNS:
            if pat.search(line):
                is_sqli = True
                break
        if is_sqli:
            ip = extract_ip(line)
            country, code = geo_lookup(ip)
            alerts.append({
                "timestamp": now, "source_ip": ip, "log_type": "SQL Injection",
                "threat_level": "High", "description": "SQL Injection attempt detected",
                "raw_log": line, "country": country, "country_code": code
            })
            continue

        # Path Traversal
        is_pt = False
        for pat in PATH_TRAVERSAL_PATTERNS:
            if pat.search(line):
                is_pt = True
                break
        if is_pt:
            ip = extract_ip(line)
            country, code = geo_lookup(ip)
            alerts.append({
                "timestamp": now, "source_ip": ip, "log_type": "Path Traversal",
                "threat_level": "Medium", "description": "Path Traversal / LFI attempt detected",
                "raw_log": line, "country": country, "country_code": code
            })

    return alerts
