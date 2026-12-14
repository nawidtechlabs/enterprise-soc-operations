# Enterprise SOC Operations Lab

An independent security operations portfolio project using Splunk Enterprise and Python to investigate a synthetic phishing-to-endpoint scenario. This is a personal lab, not a production SOC or employer engagement.

## Implemented work

- Generated and ingested 307 synthetic events across email, endpoint, network and identity sources.
- Developed and ran an initial custom SPL phishing detection (DET-001).
- Investigated endpoint process activity and network connections using SPL.
- Identified an identity telemetry coverage gap; missing telemetry is not evidence of absence of compromise.

## Investigation evidence

### Endpoint analysis

The search returned two synthetic process records involving curl and PowerShell archive extraction. These records demonstrate investigative pivots, not confirmed malware execution.

![Splunk endpoint investigation](screenshots/splunk-endpoint-investigation.png)

### Network analysis

The search returned two synthetic allowed network connections. The domains use the reserved `.invalid` suffix and IP addresses use documentation ranges.

![Splunk network investigation](screenshots/splunk-network-investigation.png)

## Repository components

- `automation/ingestion/` — telemetry generation and ingestion scripts
- `config/splunk/` — parsing configuration
- `detections/splunk/` — SPL detection logic
- `sample-data/` — synthetic event records
- `screenshots/` — original lab evidence
- [Publication and disclosure notice](documentation/publication-and-disclosure.md)

## Limitations and next steps

The initial detection matched the intended synthetic email. Broader detection validation, Microsoft Sentinel integration, automated response and dashboard development are future work, not completed capabilities. Synthetic test results do not establish production detection effectiveness.
