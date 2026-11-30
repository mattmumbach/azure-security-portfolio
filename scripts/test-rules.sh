#!/usr/bin/env bash
# Run every detection's tests against the Log Analytics query API.
#
#   bash scripts/test-rules.sh [lab-folder]     default: 01-sentinel-detection-as-code
#
# For each rules/<rule>/rule.yaml, every entry under `tests:` names a test file and the number
# of rows the rule must return. The test file (a `let <Table> = datatable(...)` that stands in
# for the real table) is placed in front of query.kql and the result is counted.
#
# Read-only: tests read their own made-up rows, never the real tables. Nothing is written.
# Needs: az (signed in), jq. The workspace is looked up by name; its ID is never printed.
# Exit 1 if any test fails or cannot run.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="${1:-01-sentinel-detection-as-code}"
RG="rg-sentinel-lab"
WS="log-sentinel-lab"

WS_GUID=$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query customerId -o tsv 2>/dev/null)
if [[ ${#WS_GUID} -ne 36 ]]; then
  echo "error: could not look up workspace $WS (is az signed in?)" >&2
  exit 2
fi

run_query() {
  az rest --method post --resource https://api.loganalytics.io \
    --url "https://api.loganalytics.io/v1/workspaces/$WS_GUID/query" \
    --body "$(jq -n --arg q "$1" '{query:$q}')" \
    --query "length(tables[0].rows)" -o tsv 2>&1
}

total=0; passed=0
for rule_yaml in "$ROOT/$LAB"/rules/*/rule.yaml; do
  dir="$(dirname "$rule_yaml")"
  rule="$(basename "$dir")"
  query_file="$dir/query.kql"
  # Pairs of "- file: X" then "expect_rows: N" under tests:, in the format these rule.yaml files use.
  while read -r test_file expect; do
    total=$((total + 1))
    got=$(run_query "$(cat "$dir/$test_file")"$'\n'"$(cat "$query_file")")
    if [[ "$got" =~ ^[0-9]+$ && "$got" -eq "$expect" ]]; then
      result="PASS"; passed=$((passed + 1))
    else
      result="FAIL"
    fi
    printf '%-32s %-16s expect %-2s got %-6s %s\n' "$rule" "$test_file" "$expect" "${got:0:6}" "$result"
    [[ "$result" == "FAIL" && ! "$got" =~ ^[0-9]+$ ]] && echo "    query error: ${got:0:200}"
  done < <(awk '/^tests:/{t=1; next} t && /^[a-z_]+:/{t=0} t && /- file:/{f=$3} t && /expect_rows:/{print f, $2}' "$rule_yaml")
done

echo
echo "$total tests, $passed passed"
(( total > 0 && passed == total ))
