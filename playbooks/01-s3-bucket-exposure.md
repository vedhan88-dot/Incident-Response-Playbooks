# Playbook 1 — S3 Bucket Exposure

Severity: High. Owner: SOC L1. Source case: Splunk BOTS v3,
frothlywebcode bucket, 20 Aug 2018 — AllUsers READ + WRITE for
~56 minutes, external downloads at 18:33:46 and 19:03:35.

## Trigger — how you detect it

- CloudTrail alert: `PutBucketAcl` granting `AllUsers` /
  `AuthenticatedUsers` READ or WRITE.
- Splunk / SIEM: `eventName=PutBucketAcl` in CloudTrail logs.
- Nessus / CSPM scan flagging a public S3 bucket.

## Triage — first 15 minutes

1. Confirm the bucket name and the ACL change: who made it
   (`userIdentity.userName`), from which IP (`sourceIPAddress`),
   and at what time.
2. Check what is in the bucket: is it public files, backups,
   code, or sensitive data? Do not download sensitive files to
   your own machine.
3. Check access logs for the exposure window: who downloaded
   what, and when. Note the IP, the object, the HTTP status
   (200 = downloaded), and the byte size.
4. Note whether the downloader was anonymous or used an
   authenticated role — it changes the impact. In the lab case,
   the second download used an authenticated EC2 role, so
   anonymous exploitation was not proven.

## Contain — stop the exposure

1. Remove the public ACL grant immediately — do not wait for
   approval if data is public. In the lab case the grants were
   removed at 19:27:54, 56 minutes after opening.
2. If the bucket must stay public, confirm exactly which objects
   are meant to be public and remove the rest.
3. Block public access at the account level (S3 Block Public
   Access) if the team agrees it is safe.

## Investigate

1. List every download in the exposure window from the S3
   access logs and CloudTrail.
2. For each external IP, check: is it a known scanner, a cloud
   IP, or a residential IP? Record it as an IOC.
3. Check whether any downloaded file contained credentials,
   keys, or personal data. If yes, escalate — those credentials
   must be rotated.
4. Check for follow-on activity: did the same IP or user touch
   other buckets or services?

## Eradicate and recover

1. Rotate any credentials or keys that were in the exposed
   bucket.
2. Re-apply the correct bucket policy — least privilege, no
   AllUsers grants.
3. Enable S3 access logging and CloudTrail data events on the
   bucket if not already on.

## Close

- Ticket: create a Jira incident with the bucket name, the
  exposure window, the IPs, and the objects downloaded.
  Lab ticket: OPS-1.
- Status: close only after the ACL is fixed, the logs are
  reviewed, and any exposed credentials are rotated.
- Lesson: alert on `PutBucketAcl` granting AllUsers, and run a
  weekly public-bucket check.
