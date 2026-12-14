# Enterprise SOC Operations

## Phishing Threat Investigation & Detection Engineering

An independent cybersecurity project demonstrating
SOC alert triage, phishing analysis, SIEM investigation,
detection engineering, and incident escalation.

## Technology Stack

- Splunk Enterprise
- Splunk Processing Language (SPL)
- Python
- LetsDefend
- VirusTotal
- MITRE ATT&CK

## Project Results

| Metric | Result |
|---|---|
| Training playbook score | 100% |
| Synthetic events generated | 307 |
| Events successfully indexed | 307 |
| Duplicate event IDs | 0 |
| Active telemetry indexes | 4 |
| Custom detection rules tested | 1 |
| Affected simulated workstations | 1 |

## Investigation Workflow

1. Phishing alert triage
2. Email header and authentication analysis
3. Threat intelligence enrichment
4. SIEM detection validation
5. Endpoint process investigation
6. Network traffic correlation
7. Incident scoping
8. Identity investigation
9. Incident classification and escalation

## Architecture

Python Telemetry Generator
        |
        v
Structured JSON Security Events
        |
        v
Splunk Enterprise
        |
        v
SPL Detection and Analyst Investigation
        |
        v
Incident Documentation and Escalation

## Repository Structure

- automation/ - Telemetry generation and ingestion
- config/ - Splunk configuration
- detections/ - Custom SPL detection rules
- investigations/ - Incident investigation reports
- sample-data/ - Synthetic security telemetry
- screenshots/ - Sanitized investigation evidence
- validation/ - Detection validation evidence

## Featured Investigation

[IR-001: Phishing Threat Investigation](investigations/phishing/IR-001/incident-report.md)

## Featured Detection

[DET-001: Recruitment Phishing](detections/splunk/DET-001.spl)

## Disclaimer

This project is an independent educational lab.
Public telemetry is synthetic and does not contain
production security data or live malicious infrastructure.

## Author

Nawid Farani

CompTIA Security+ | CompTIA CySA+ |
AWS Solutions Architect - Associate |
AWS Cloud Practitioner | Splunk Core Certified User
