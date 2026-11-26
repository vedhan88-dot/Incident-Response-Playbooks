# Incident Response Playbooks

Home lab, not employment. Four one-page playbooks for the
incidents a SOC L1 analyst is most likely to be handed on
shift — written from the real cases in my other labs, not
from a textbook.

Each playbook follows the same shape: Trigger (how you
detect it), Triage (first 15–30 minutes), Contain, Investigate,
Eradicate and recover, Close (including the Jira ticket).

## Playbooks

| # | Playbook | Severity | Source case |
|---|---|---|---|
| 1 | S3 Bucket Exposure | High | Splunk BOTS v3 — frothlywebcode, AllUsers READ/WRITE ~56 min |
| 2 | Brute-Force Logons | Medium (High if logons succeed) | PowerShell triage on DC01, 26 Nov 2026 — 20x Event 4625, Nessus noise |
| 3 | Phishing Email | Medium (High if clicked) | Phishing Email Analysis — headers, SPF/DKIM/DMARC, IOCs, VirusTotal |
| 4 | Vulnerability Scan Triage | Low–Critical, by finding | Nessus + Nmap on DC01, 26 Nov 2026 — 24 vulns, all Info; 12 open ports |

## How to use one

1. Read the Trigger — confirm you are looking at the right
   playbook, not a similar-looking alert.
2. Work the Triage steps in order. Do not skip to Contain
   before you know the source IP, the account, and whether
   anything succeeded.
3. Contain first, investigate second — stopping the exposure
   beats a perfect timeline.
4. Close in Jira. Every playbook names its lab ticket
   (OPS-1, OPS-2, OPS-4) — the Jira tickets for these cases
   are in the Jira-ITSM-Ticketing repo.

## Structure

- `playbooks/` — the 4 playbooks, one file each
- No screenshots — the playbooks are the deliverable

## Tools

None. No install, no VM, no account. These are written
procedures, tested against the lab evidence in the repos
they cite.
