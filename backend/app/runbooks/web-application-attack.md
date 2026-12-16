# Web Application Attack Response (SQL Injection, Path Traversal, Scanning)

## Detection
Web access logs containing union select, quote characters, ../ sequences, /etc/passwd, script tags, or user-agents such as sqlmap, nikto and nmap. Mapped to MITRE ATT&CK T1190 (exploit public-facing application) and T1595 (active scanning).

## Triage
1. Identify the attacker IP and the targeted endpoints.
2. Check the HTTP status and response size. A 200 response with a large body to an injection attempt may mean data was returned: treat as a possible breach.
3. Repeated 404 responses from one IP indicate directory enumeration only.

## Containment
- Block the source IP at the WAF or firewall.
- If any exploit request returned 200, preserve logs, check database query logs for unusual queries, and assess what data the endpoint can reach.

## Remediation
- Use parameterised queries and input validation on the affected endpoint.
- Enable WAF rules for injection and traversal patterns and rate-limit repeated errors.
- Rotate any credentials that were stored in files exposed through the vulnerable path.
