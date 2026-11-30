#!/usr/bin/env bash
# Collect the evidence the lab 01 write-up cites, as TSV files, masked on the way out.
#
#   bash scripts/collect-evidence.sh
#
# Read-only: every query only reads the workspace. Output goes to
# 01-sentinel-detection-as-code/evidence/, one file per claim, each starting with a "#" line that
# says what it is and when it was run. Masking: 12-digit AWS account IDs -> 58********27,
# GUIDs -> <guid>, email addresses -> <email>, IPv4 addresses -> <ip> (not when preceded by "/",
# so user-agent versions such as aws-sdk-dotnet-coreclr/4.0.6.6 stay readable). Run the redaction
# gate on the folder afterwards anyway.
# Needs: az (signed in), jq.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="$ROOT/01-sentinel-detection-as-code"
OUT="$LAB/evidence"
RG="rg-sentinel-lab"
WS="log-sentinel-lab"
RUN_AT="$(date -u +%Y-%m-%dT%H:%MZ)"
mkdir -p "$OUT"

WS_GUID=$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query customerId -o tsv 2>/dev/null)
if [[ ${#WS_GUID} -ne 36 ]]; then
  echo "error: could not look up workspace $WS (is az signed in?)" >&2
  exit 2
fi

mask() {
  sed -E 's/[0-9]{12}/58********27/g;
          s/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/<guid>/g;
          s/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<email>/g;
          s#(^|[^0-9./])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)#\1<ip>\3#g'
}

# collect <file> <timespan or ""> <description> <query>
collect() {
  local file="$1" span="$2" desc="$3" query="$4" body
  if [[ -n "$span" ]]; then
    body=$(jq -n --arg q "$query" --arg t "$span" '{query:$q, timespan:$t}')
  else
    body=$(jq -n --arg q "$query" '{query:$q}')
  fi
  {
    echo "# $desc. Run $RUN_AT${span:+, timespan $span}."
    az rest --method post --resource https://api.loganalytics.io \
      --url "https://api.loganalytics.io/v1/workspaces/$WS_GUID/query" --body "$body" -o json 2>&1 \
      | jq -r '(.tables[0].columns | map(.name)), (.tables[0].rows[]) | @tsv' 2>&1
  } | mask > "$OUT/$file"
  printf '%-40s %s lines\n' "$file" "$(($(wc -l < "$OUT/$file") - 2))"
}

collect baseline-sentinel-signins.tsv "" \
  "Sentinel connector role sign-ins (AssumeRoleWithWebIdentity to OIDC_SentinelCloudTrail) per hour, last 7 days" \
  'AWSCloudTrail
| where TimeGenerated > ago(7d)
| where EventName == "AssumeRoleWithWebIdentity"
| where tostring(parse_json(RequestParameters).roleArn) endswith ":role/OIDC_SentinelCloudTrail"
| summarize signins = count(), errors = countif(isnotempty(ErrorCode)), agents = make_set(tostring(split(UserAgent, " ")[0])) by Hour = bin(TimeGenerated, 1h)
| order by Hour asc'

collect delay-sample.tsv "" \
  "One measured CloudTrail-to-Sentinel delay: a GetCallerIdentity call made at about 15:47 UTC on 2026-11-27" \
  'AWSCloudTrail
| where TimeGenerated between (datetime(2026-11-27 15:40) .. datetime(2026-11-27 15:55))
| where EventName == "GetCallerIdentity"
| project EventTime = TimeGenerated, Arrived = ingestion_time(), Delay = ingestion_time() - TimeGenerated, SessionIssuerUserName, UserAgent = tostring(split(UserAgent, " ")[0])'

for dir in "$LAB"/rules/*/; do
  rule="$(basename "$dir")"
  collect "real-data-$rule.tsv" "P7D" \
    "Rule $rule run unchanged against real data, last 7 days" \
    "$(cat "$dir/query.kql")"
done

collect who-calls-24h.tsv "" \
  "Who makes the API calls in the AWS account: CloudTrail events by role and identity type, last 24 hours" \
  'AWSCloudTrail
| where TimeGenerated > ago(1d)
| summarize calls = count() by SessionIssuerUserName, UserIdentityType
| order by calls desc'

collect ingestion-by-day.tsv "" \
  "Data ingested per table per day in MB (Usage table), last 7 days; the trial allows 10 GB/day" \
  'Usage
| where TimeGenerated > ago(7d)
| summarize MB = round(sum(Quantity), 2) by DataType, Day = bin(TimeGenerated, 1d)
| order by Day asc, DataType asc'

echo
echo "Written to ${OUT#$ROOT/}. Next: bash scripts/redact-audit.sh --all"
