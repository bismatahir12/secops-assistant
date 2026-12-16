"""
Log analysis: turns raw log lines into structured findings the agent can reason about.

Understands sshd auth logs, web access logs (combined format), generic key=value
logs (firewall / EDR style) and extracts IOCs (IPs, hashes, domains, URLs).
Everything here is deterministic: the LLM never has to "eyeball" 500 log lines.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from typing import Any

SSH_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
WEB_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
KV_PAIR = re.compile(r'(\w+)=("([^"]*)"|\S+)')

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|tk|ml|ga|su|example|test|invalid)\b",
    re.I,
)

WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("sql_injection", re.compile(r"(union(\s|%20|\+)+select|%27|'--|\bor\b(\s|%20|\+)+1=1|sleep\(\d)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.%2f|%2e%2e|/etc/passwd|/etc/shadow)", re.I)),
    ("xss", re.compile(r"(<script|%3cscript|onerror=|javascript:)", re.I)),
    ("sensitive_file_probe", re.compile(r"(/\.env|/\.git/|wp-config|/backup\.(zip|sql|tar)|id_rsa)", re.I)),
    ("admin_panel_probe", re.compile(r"(wp-login|xmlrpc\.php|phpmyadmin|/admin\b|/manager/html)", re.I)),
    ("command_injection", re.compile(r"(;|%3b|\|)\s*(wget|curl|nc|bash|sh)\b|cmd=|/bin/(ba)?sh", re.I)),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|hydra|wpscan|zgrab)", re.I)

SUSPICIOUS_PROCESS: list[tuple[str, re.Pattern, str, str]] = [
    # (name, pattern, mitre, severity)
    ("encoded_powershell", re.compile(r"powershell(\.exe)?\s+.*-(enc|encodedcommand)\b", re.I), "T1059.001", "high"),
    ("download_cradle", re.compile(r"(certutil.*-urlcache|bitsadmin.*/transfer|IEX\s*\(|Invoke-WebRequest|DownloadString)", re.I), "T1105", "high"),
    ("credential_dumping", re.compile(r"(mimikatz|sekurlsa|lsass.*(dump|procdump)|procdump.*lsass)", re.I), "T1003", "critical"),
    ("shadow_copy_deletion", re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no)", re.I), "T1490", "critical"),
    ("reverse_shell", re.compile(r"(/dev/tcp/|nc(\.exe)?\s+.*-e\s|bash\s+-i\s+>&|base64\s+-d\s*\|\s*(ba)?sh)", re.I), "T1059.004", "critical"),
    ("recon_commands", re.compile(r"(whoami\s*/(priv|all)|net\s+group\s+\"?domain admins|nltest\s+/dclist)", re.I), "T1087", "medium"),
]

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Thresholds (kept as module constants so they are easy to tune and to test).
BRUTE_FORCE_MIN_FAILURES = 5
SPRAY_MIN_DISTINCT_USERS = 4
SCAN_MIN_404 = 20
PORT_SCAN_MIN_PORTS = 10


# "Internal" = your own network. Deliberately NOT ipaddress.is_private, which is also True for
# the RFC 5737 documentation ranges (203.0.113.0/24 ...) that the demo data uses as "attackers".
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_internal_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL_NETS)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _finding(type_: str, severity: str, detail: str, *, ip: str | None = None,
             mitre: str | None = None, evidence: int = 0, **extra: Any) -> dict[str, Any]:
    out = {"type": type_, "severity": severity, "detail": detail, "source_ip": ip,
           "mitre": mitre, "evidence_count": evidence}
    out.update(extra)
    return out


def extract_iocs(text: str) -> dict[str, list[str]]:
    ips = sorted({m for m in IPV4.findall(text) if _valid_ip(m)})
    hashes = sorted({h.lower() for h in SHA256.findall(text)} | {h.lower() for h in MD5.findall(text)})
    urls = sorted(set(URL.findall(text)))
    domains = {d.lower() for d in DOMAIN.findall(text) if not _valid_ip(d)}
    return {"ips": ips, "hashes": hashes, "domains": sorted(domains), "urls": urls[:20]}


def _kv(line: str) -> dict[str, str]:
    return {m.group(1).lower(): (m.group(3) if m.group(3) is not None else m.group(2)) for m in KV_PAIR.finditer(line)}


def analyze(raw_logs: str, max_lines: int = 5000) -> dict[str, Any]:
    lines = [ln for ln in (raw_logs or "").splitlines() if ln.strip()][:max_lines]

    ssh_fail: dict[str, list[str]] = defaultdict(list)  # ip -> users attempted (in order)
    ssh_events: list[tuple[str, str, str]] = []  # (kind, ip, user) in log order
    ssh_ok: list[tuple[str, str, str]] = []
    web_by_ip: dict[str, list[dict]] = defaultdict(list)
    fw: dict[str, dict[str, Any]] = defaultdict(lambda: {"ports": set(), "deny": 0})
    proc_hits: list[dict[str, Any]] = []
    formats: Counter = Counter()

    for ln in lines:
        m = SSH_FAILED.search(ln) or SSH_INVALID.search(ln)
        if m:
            formats["sshd"] += 1
            ssh_fail[m["ip"]].append(m["user"])
            ssh_events.append(("fail", m["ip"], m["user"]))
            continue
        m = SSH_ACCEPTED.search(ln)
        if m:
            formats["sshd"] += 1
            ssh_ok.append((m["ip"], m["user"], m["method"]))
            ssh_events.append(("ok", m["ip"], m["user"]))
            continue
        m = WEB_ACCESS.match(ln)
        if m:
            formats["web_access"] += 1
            web_by_ip[m["ip"]].append(m.groupdict())
            continue
        kv = _kv(ln)
        if kv:
            formats["key_value"] += 1
            src = kv.get("src") or kv.get("srcip") or kv.get("src_ip")
            if src and kv.get("action", "").lower() in {"deny", "drop", "block", "reject"}:
                fw[src]["deny"] += 1
                dport = kv.get("dport") or kv.get("dst_port")
                if dport:
                    fw[src]["ports"].add(dport)
            cmd = kv.get("cmdline") or kv.get("command") or ""
            if cmd or kv.get("process"):
                haystack = f"{kv.get('process', '')} {cmd}"
                for name, pat, mitre, sev in SUSPICIOUS_PROCESS:
                    if pat.search(haystack):
                        proc_hits.append({"name": name, "mitre": mitre, "severity": sev,
                                          "host": kv.get("host") or kv.get("hostname"),
                                          "user": kv.get("user"), "cmd": haystack.strip()[:200]})
        else:
            # free-text line: still scan for suspicious process patterns
            for name, pat, mitre, sev in SUSPICIOUS_PROCESS:
                if pat.search(ln):
                    proc_hits.append({"name": name, "mitre": mitre, "severity": sev,
                                      "host": None, "user": None, "cmd": ln.strip()[:200]})
            formats["unstructured"] += 1

    findings: list[dict[str, Any]] = []

    # ---- SSH / authentication -------------------------------------------------
    for ip, users in ssh_fail.items():
        distinct = set(users)
        if len(distinct) >= SPRAY_MIN_DISTINCT_USERS and len(users) >= BRUTE_FORCE_MIN_FAILURES:
            findings.append(_finding(
                "password_spraying", "high",
                f"{len(users)} failed SSH logins from {ip} across {len(distinct)} different accounts "
                f"(e.g. {', '.join(sorted(distinct)[:5])}).",
                ip=ip, mitre="T1110.003", evidence=len(users), users=sorted(distinct)[:10]))
        elif len(users) >= BRUTE_FORCE_MIN_FAILURES:
            findings.append(_finding(
                "brute_force", "high" if not is_internal_ip(ip) else "medium",
                f"{len(users)} failed SSH logins from {ip} targeting {', '.join(sorted(distinct)[:5])}.",
                ip=ip, mitre="T1110.001", evidence=len(users), users=sorted(distinct)[:10]))
        if "root" in distinct and len(users) >= 3:
            findings.append(_finding(
                "root_login_attempts", "medium",
                f"Repeated attempts to log in as root from {ip}.", ip=ip, mitre="T1110.001",
                evidence=users.count("root")))

    # Success after failures: the most important brute-force signal.
    fail_so_far: Counter = Counter()
    reported: set[tuple[str, str]] = set()
    for kind, ip, user in ssh_events:
        if kind == "fail":
            fail_so_far[ip] += 1
        elif fail_so_far[ip] > 0 and (ip, user) not in reported:
            n = fail_so_far[ip]
            internal = is_internal_ip(ip)
            threshold = 10 if internal else BRUTE_FORCE_MIN_FAILURES
            if n >= threshold:
                reported.add((ip, user))
                findings.append(_finding(
                    "success_after_failures", "critical",
                    f"Account '{user}' logged in successfully from {ip} after {n} failed attempts. "
                    f"Credentials may be compromised.", ip=ip, mitre="T1078", evidence=n, user=user))
            else:
                reported.add((ip, user))
                findings.append(_finding(
                    "failed_then_success_low", "info",
                    f"'{user}' logged in from {ip} after only {n} failed attempt(s): consistent with a "
                    f"mistyped password.", ip=ip, evidence=n, user=user))

    # ---- Web access -----------------------------------------------------------
    for ip, reqs in web_by_ip.items():
        attack_hits: dict[str, int] = Counter()
        possible_success = 0
        for r in reqs:
            target = r["path"]
            for name, pat in WEB_ATTACK_PATTERNS:
                if pat.search(target):
                    attack_hits[name] += 1
                    if r["status"].startswith("2") and name in {"sql_injection", "path_traversal", "command_injection", "sensitive_file_probe"}:
                        possible_success += 1
                    break
        uas = {r["ua"] for r in reqs if r.get("ua")}
        scanner = next((ua for ua in uas if SCANNER_UA.search(ua)), None)
        if attack_hits:
            kinds = ", ".join(f"{k} x{v}" for k, v in attack_hits.items())
            sev = "high"
            detail = f"{sum(attack_hits.values())} malicious web requests from {ip} ({kinds})."
            if possible_success:
                sev = "critical"
                detail += f" {possible_success} of them returned HTTP 2xx, so the exploit may have worked."
            findings.append(_finding("web_attack", sev, detail, ip=ip, mitre="T1190",
                                     evidence=sum(attack_hits.values()), kinds=dict(attack_hits),
                                     possible_success=possible_success))
        if scanner:
            findings.append(_finding("scanner_user_agent", "medium",
                                     f"{ip} identified itself with a scanning tool user-agent ({scanner[:60]}).",
                                     ip=ip, mitre="T1595", evidence=len(reqs)))
        n404 = sum(1 for r in reqs if r["status"] == "404")
        if n404 >= SCAN_MIN_404:
            findings.append(_finding("directory_scan", "medium",
                                     f"{n404} HTTP 404 responses to {ip}: content/URL enumeration.",
                                     ip=ip, mitre="T1595.003", evidence=n404))

    # ---- Firewall -------------------------------------------------------------
    for ip, d in fw.items():
        if len(d["ports"]) >= PORT_SCAN_MIN_PORTS:
            findings.append(_finding("port_scan", "medium",
                                     f"{ip} was denied on {len(d['ports'])} distinct destination ports ({d['deny']} blocked packets).",
                                     ip=ip, mitre="T1046", evidence=d["deny"]))

    # ---- Endpoint / process ---------------------------------------------------
    seen_proc: set[tuple[str, str | None]] = set()
    for h in proc_hits:
        key = (h["name"], h.get("host"))
        if key in seen_proc:
            continue
        seen_proc.add(key)
        findings.append(_finding(
            h["name"], h["severity"],
            f"Suspicious process activity ({h['name'].replace('_', ' ')}) on {h.get('host') or 'host'}"
            f"{' as ' + h['user'] if h.get('user') else ''}: {h['cmd']}",
            mitre=h["mitre"], evidence=sum(1 for x in proc_hits if x["name"] == h["name"])))
    names = {h["name"] for h in proc_hits}
    if "shadow_copy_deletion" in names or ({"encoded_powershell", "download_cradle"} & names and "credential_dumping" in names):
        findings.append(_finding("possible_ransomware_precursor", "critical",
                                 "Backup/shadow-copy destruction or a script-download + credential-theft chain: "
                                 "typical ransomware pre-encryption behaviour.", mitre="T1486",
                                 evidence=len(proc_hits)))

    findings.sort(key=lambda f: -SEV_ORDER[f["severity"]])
    iocs = extract_iocs("\n".join(lines))
    top = findings[0]["severity"] if findings else "info"
    all_ips = Counter()
    for ip, users in ssh_fail.items():
        all_ips[ip] += len(users)
    for ip, reqs in web_by_ip.items():
        all_ips[ip] += len(reqs)
    return {
        "line_count": len(lines),
        "formats_detected": dict(formats),
        "findings": findings,
        "highest_finding_severity": top,
        "top_source_ips": [{"ip": ip, "events": n, "internal": is_internal_ip(ip)} for ip, n in all_ips.most_common(5)],
        "iocs": iocs,
        "successful_logins": [{"ip": ip, "user": u, "method": m} for ip, u, m in ssh_ok][:10],
    }
