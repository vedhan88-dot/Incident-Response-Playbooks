# Playbook 3 — Phishing Email

Severity: Medium (High if a user clicked or entered
credentials). Owner: SOC L1. Source case: Phishing Email
Analysis project — header, SPF/DKIM/DMARC, IOC, and VirusTotal
analysis.

## Trigger — how you detect it

- User reports a suspicious email, or the mail gateway flags
  one.
- SIEM / EDR alert: a user clicked a link or opened an
  attachment from an unknown sender.
- Multiple users report the same email — treat it as a
  campaign, not a single mail.

## Triage — first 15 minutes

1. Do NOT click the link or open the attachment. Work from
   the headers and the gateway copy.
2. Read the headers: `From`, `Reply-To`, `Return-Path`,
   and the `Received` chain. Does the sender domain match
   the company it claims to be?
3. Check authentication: SPF, DKIM, and DMARC — pass or fail?
   A fail on all three is a strong phishing signal.
4. Check the link without clicking it: hover / copy the URL.
   Is the domain a lookalike (e.g. `micros0ft.com`), a URL
   shortener, or an IP address?
5. Check the attachment type: `.exe`, `.scr`, `.iso`, a macro
   `.docm` / `.xlsm`, or a password-protected zip are high
   risk. A plain `.pdf` is lower risk but not safe.
6. Check the URL and any file hash in VirusTotal. Record the
   result — do not trust one vendor alone.

## Contain

1. If a user clicked: isolate their machine from the network
   (EDR isolate, or unplug / disable Wi-Fi), and ask them to
   stop using it.
2. If a user entered credentials: force a password reset
   immediately and revoke their sessions.
3. Block the sender domain, the link domain, and the file hash
   at the mail gateway, the proxy, and the EDR.
4. Search the mailbox for the same sender / subject / link and
   delete every copy — do not leave it in other inboxes.

## Investigate

1. Extract IOCs: sender address, sender IP, link URL and
   domain, attachment name and hash.
2. Check who else received it, who opened it, and who clicked
   it — the gateway / EDR report will show this.
3. Check the clicked machine: new processes, new scheduled
   tasks, new outbound connections, any credential access
   (LSASS, browser password stores).
4. Check for data sent out after the click — large uploads to
   an unknown IP are exfiltration, not just a click.

## Eradicate and recover

1. Remove the mail from all mailboxes and block the IOCs.
2. Reset credentials for every user who entered them.
3. Re-image the machine if malware ran — a cleanup scan is
   not enough for a confirmed infection.
4. Tell the affected users what happened and what to watch
   for — in plain language, no blame.

## Close

- Ticket: create a Jira incident with the sender, the subject,
  the IOCs, who clicked, and what was blocked.
- Close only after the mail is deleted everywhere, the IOCs
  are blocked, and any clicked credentials are reset.
- Lesson: the header check (SPF/DKIM/DMARC + `Reply-To`)
  catches most phishing in under 5 minutes — do that before
  anything else.
