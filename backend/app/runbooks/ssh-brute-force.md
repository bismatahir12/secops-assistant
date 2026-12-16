# SSH Brute Force and Password Spraying Response

## Detection
Repeated "Failed password" or "Invalid user" lines in sshd logs from one source IP. Password spraying shows one IP failing against many different usernames. Mapped to MITRE ATT&CK T1110.001 (password guessing) and T1110.003 (password spraying).

## Triage
1. Count failures per source IP and list the usernames targeted.
2. Check whether any "Accepted password" or "Accepted publickey" line follows the failures from the same IP. A success after many failures means the account is compromised (T1078 valid accounts).
3. Internal IP with fewer than 10 failures followed by a success is normally a user mistyping a password. Confirm with the user.

## Containment
- Block the source IP at the firewall or with fail2ban.
- If a login succeeded: disable the account immediately, kill active sessions, revoke SSH keys, and force a password reset.
- Review shell history, new cron jobs, new users and authorized_keys changes made after the successful login.

## Hardening
- Disable password authentication and use SSH keys only.
- Set PermitRootLogin no.
- Restrict SSH to a VPN or an allow-list of IP addresses and enable MFA for administrators.
