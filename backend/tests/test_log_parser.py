from app.services import demo, log_parser
from datetime import datetime, timezone

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def types(result):
    return {f["type"] for f in result["findings"]}


def test_detects_success_after_brute_force_as_critical():
    r = log_parser.analyze(demo.ssh_bruteforce_success(NOW))
    f = next(x for x in r["findings"] if x["type"] == "success_after_failures")
    assert f["severity"] == "critical" and f["source_ip"] == "203.0.113.45" and f["mitre"] == "T1078"
    assert "brute_force" in types(r) or "password_spraying" in types(r)
    assert r["findings"][0]["severity"] == "critical"  # sorted worst-first


def test_few_failures_then_success_from_internal_ip_is_not_an_attack():
    r = log_parser.analyze(demo.ssh_typo(NOW))
    assert types(r) == {"failed_then_success_low"}
    assert r["highest_finding_severity"] == "info"


def test_password_spraying_across_accounts():
    r = log_parser.analyze(demo.ssh_spray(NOW))
    assert "password_spraying" in types(r)


def test_web_attack_with_2xx_marks_possible_success():
    r = log_parser.analyze(demo.web_sqli(NOW))
    f = next(x for x in r["findings"] if x["type"] == "web_attack")
    assert f["severity"] == "critical" and f["possible_success"] >= 1 and f["mitre"] == "T1190"
    assert "scanner_user_agent" in types(r)


def test_directory_scan_and_normal_traffic():
    assert "directory_scan" in types(log_parser.analyze(demo.web_dirscan(NOW)))
    assert log_parser.analyze(demo.web_normal(NOW))["findings"] == []


def test_endpoint_intrusion_chain():
    r = log_parser.analyze(demo.endpoint_intrusion(NOW))
    assert {"encoded_powershell", "download_cradle", "credential_dumping"} <= types(r)
    assert "evil-updates.example" in r["iocs"]["domains"]
    assert "203.0.113.99" in r["iocs"]["ips"]


def test_ransomware_precursor_detected():
    r = log_parser.analyze(demo.ransomware_precursor(NOW))
    assert "possible_ransomware_precursor" in types(r)


def test_port_scan_from_firewall_log():
    assert "port_scan" in types(log_parser.analyze(demo.firewall_portscan(NOW)))


def test_hash_extraction_and_empty_input():
    r = log_parser.analyze(demo.eicar_edr(NOW))
    assert "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" in r["iocs"]["hashes"]
    assert log_parser.analyze("")["findings"] == []


def test_internal_ip_classification():
    assert log_parser.is_internal_ip("10.1.2.3") and log_parser.is_internal_ip("192.168.0.9")
    assert not log_parser.is_internal_ip("203.0.113.45") and not log_parser.is_internal_ip("not-an-ip")
