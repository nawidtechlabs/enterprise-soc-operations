# IR-001 | Phishing Threat Investigation

## Incident Summary

- Classification: True Positive (simulated incident)
- Severity: High
- Affected asset: LAB-WS01
- Attack vector: Recruitment-themed phishing email
- MITRE ATT&CK: T1566.002
- Recommended disposition: Tier 2 escalation

## Investigation Objectives

Determine whether a suspicious recruitment email was
delivered, whether the recipient interacted with its URL,
and whether subsequent endpoint activity indicated
potential compromise.

## Email Analysis

Email authentication checks showed SPF, DKIM, and DMARC
passed. No evidence of sender-address spoofing was
identified during the original training investigation.

The email nevertheless contained suspicious recruitment
impersonation and an associated phishing link.

## Splunk Investigation

A reconstructed dataset containing 307 synthetic events
was generated and successfully ingested into four
dedicated Splunk indexes.

DET-001 identified the expected suspicious email.

Network and endpoint searches identified subsequent
suspicious URL access, curl download activity, and a
PowerShell archive extraction command.

## Reconstructed Timeline (UTC)

| Time | Activity |
|---|---|
| 00:00 | Suspicious email delivered |
| 00:21 | Recruitment URL accessed |
| 00:24 | Suspicious external network request |
| 00:24 | curl download command observed |
| 00:25 | PowerShell extraction command observed |

## Scope and Impact

One workstation matched the suspicious network
indicators within the available dataset.

No additional affected workstations were identified.

Identity telemetry contained 50 successful authentication
events on a separate workstation. No authentication
events were available for the affected workstation.

Malware execution, credential compromise, successful
file extraction, and data exfiltration remain unconfirmed.

## Recommended Response

1. Escalate the incident to Tier 2.
2. Recommend precautionary endpoint isolation.
3. Preserve endpoint and network evidence.
4. Investigate archive contents and persistence.
5. Search for additional affected users and assets.
6. Review email filtering and blocking requirements.

## Limitations

This is an independent cybersecurity lab using synthetic
telemetry inspired by a training investigation.

All public domains and IP addresses are reserved examples.
No live malware was executed.

Detection performance has not been established against
production telemetry. Containment and remediation are
recommendations, not actions performed on a real asset.
