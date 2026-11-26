# Playbook 2 — Brute-Force Logons

Severity: Medium (High if logons succeed). Owner: SOC L1.
Source cases: PowerShell failed-logon triage on DC01, 26 Nov
2026 — 20x Event 4625, 19 from the Nessus scanner; and the
Splunk BOTS v3 Windows logon investigation — only 4 failed
logons, no brute-force.

## Trigger — how you detect it

- SIEM alert: many Event ID 4625 (failed logon) in a short
  window, same source IP or same account.
- Account lockouts (Event ID 4740) spiking.
- PowerShell triage: `Get-WinEvent -FilterHashtable
  @{LogName='Security'; ID=4625}`.

## Triage — first 15 minutes

1. Count the failures: how many, over what time, on which
   accounts, from which source IPs.
2. Check for a successful logon (4624) from the same IP or
   account right after the failures. A success after many
   failures is the real incident.
3. Check the source IP: is it internal, a known scanner, a
   VPN exit, or an unknown external IP? In the lab case,
   192.168.56.1 was the host running the Nessus scan — scanner
   noise, not an attack.
4. Check the account names: are they real users, service
   accounts, or guessed names (`admin`, `test`, `Administrator`)?
   Guessed names point to an automated attack.
5. Check for a test string: a Nessus Log4Shell test
   (`${jndi:ldap://...nessus.org}`) in the account field is a
   scanner test, not a real login attempt.

## Contain

1. If logons are still coming in from an unknown external IP:
   block the IP at the firewall / VPN, and disable the targeted
   account if it is locked or compromised.
2. If a logon succeeded: disable that account immediately,
   force a password reset, and revoke its sessions.
3. Do NOT block an internal scanner IP without checking with
   the team — in the lab case, blocking 192.168.56.1 would
   have blocked the Nessus scan itself.

## Investigate

1. Pull the full 4625 list with time, account, and source IP
   (see the PowerShell script in the PowerShell-SOC-Automation
   repo).
2. Check the same IP in the firewall / VPN logs — did it try
   other services?
3. Check the account's recent activity: any new logons, any
   privilege changes, any new scheduled tasks?
4. If the attack is password spraying (many accounts, few
   attempts each), note that — it will not show as a lockout
   spike.

## Eradicate and recover

1. Reset passwords for any account with a successful logon
   after the failures.
2. Enable MFA on the affected accounts if not already on.
3. Review the lockout policy — too loose lets attackers keep
   trying, too strict locks out real users.

## Close

- Ticket: create a Jira incident with the count, the time
  window, the source IPs, and the verdict. Lab ticket: OPS-4.
- Close as a false positive only when you can name the source
  (e.g. "Nessus scan, 192.168.56.1, 00:27–00:30") and there
  was no successful logon.
- Lesson: always check the source IP and the scan schedule
  before calling a spike a brute-force.
