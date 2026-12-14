#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPLUNK="/Applications/Splunk/bin/splunk"

echo "=== Enterprise SOC Telemetry Ingestion ==="

for category in email endpoint network identity; do
    FILE="$ROOT/sample-data/$category/ir001.jsonl"
    INDEX="soc_$category"

    if [[ ! -f "$FILE" ]]; then
        echo "[ERROR] Missing file: $FILE"
        exit 1
    fi

    echo "[INGEST] $category -> $INDEX"

    "$SPLUNK" add oneshot "$FILE" \
        -index "$INDEX" \
        -sourcetype "soc:json" \
        -host "soc-lab-generator"
done

echo "[OK] All ingestion requests submitted."
