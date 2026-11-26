#!/usr/bin/env bash

set -euo pipefail

ARCHIVES="/var/ossec/logs/archives/archives.json"
OUTPUT="${1:-$HOME/ThreatHunting-ML/datasets/baseline}"

mkdir -p "$OUTPUT"

echo "[INFO] Extracting Sysmon events..."

sudo jq -c '
  select(
    .data.win.system.channel ==
    "Microsoft-Windows-Sysmon/Operational"
  )
  | . + {dataset_label: "baseline_unverified"}
' "$ARCHIVES" > "$OUTPUT/baseline_raw.jsonl"

echo "[INFO] Exporting CSV features..."

{
  printf '%s\n' '"timestamp","agent_id","event_id","image","parent_image","command_line","user","destination_ip","destination_port","query_name","target_filename","label"'

  jq -r '
    [
      .timestamp,
      .agent.id,
      .data.win.system.eventID,
      .data.win.eventdata.image,
      .data.win.eventdata.parentImage,
      .data.win.eventdata.commandLine,
      .data.win.eventdata.user,
      .data.win.eventdata.destinationIp,
      .data.win.eventdata.destinationPort,
      .data.win.eventdata.queryName,
      .data.win.eventdata.targetFilename,
      .dataset_label
    ]
    | map(. // "" | tostring)
    | @csv
  ' "$OUTPUT/baseline_raw.jsonl"

} > "$OUTPUT/baseline_features.csv"

echo "[INFO] Export completed."
echo "[INFO] Output directory: $OUTPUT"

wc -l "$OUTPUT/baseline_raw.jsonl"
wc -l "$OUTPUT/baseline_features.csv"