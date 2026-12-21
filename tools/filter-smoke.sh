#!/usr/bin/env bash
# End-to-end smoke test for the holt filter fleet.
# Runs local C/Node tests, checks live vendor count, and probes benign/harmful URLs.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

API_BASE="${HOLT_API_BASE:-https://fracit.al/_holt/api/filter}"
EXPECTED_VENDOR_COUNT=44

FAILURES=()

record_fail() {
	FAILURES+=("$1")
}

echo "=== holt filter-smoke.sh ==="
echo "Repo: $REPO_ROOT"
echo "API:  $API_BASE"
echo ""

# 1. Core C test binaries
echo "--- [1/4] Core C test binaries ---"
CORE_BINS=(
	"./build-c/test_filter_check"
	"./build-c/test_filter_barracuda"
	"./build-c/test_filter_zscaler"
	"./build-c/test_filter_interclass"
)

for bin in "${CORE_BINS[@]}"; do
	if [ ! -x "$bin" ]; then
		echo "  $bin: MISSING"
		continue
	fi
	if out="$("$bin" 2>&1)"; then
		summary_line="$(printf '%s\n' "$out" | tail -n 1)"
		echo "  $bin: PASS ($summary_line)"
	else
		rc=$?
		echo "  $bin: FAIL (exit $rc)"
		printf '%s\n' "$out" | tail -n 10 | sed 's/^/    /'
		record_fail "core test failed: $bin (exit $rc)"
	fi
done
echo ""

# 2. Node extnav test
echo "--- [2/4] Node extnav.test.mjs ---"
if [ ! -f "tools/extnav.test.mjs" ]; then
	echo "  tools/extnav.test.mjs: FAIL (file missing)"
	record_fail "missing tools/extnav.test.mjs"
else
	if extnav_out="$(node tools/extnav.test.mjs 2>&1)"; then
		pass_line="$(printf '%s\n' "$extnav_out" | grep -E 'pass [0-9]+' | tail -n 1 || true)"
		fail_line="$(printf '%s\n' "$extnav_out" | grep -E 'fail [0-9]+' | tail -n 1 || true)"
		echo "  tools/extnav.test.mjs: PASS (${pass_line:-ok}, ${fail_line:-fail 0})"
	else
		rc=$?
		echo "  tools/extnav.test.mjs: FAIL (exit $rc)"
		printf '%s\n' "$extnav_out" | tail -n 20 | sed 's/^/    /'
		record_fail "node tools/extnav.test.mjs failed (exit $rc)"
	fi
fi
echo ""

# Check required CLI tools for live API probes
for tool in curl jq; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "ERROR: required tool not found in PATH: $tool"
		record_fail "missing tool: $tool"
	fi
done

if [ "${#FAILURES[@]}" -gt 0 ] && { ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; }; then
	echo "SUMMARY: FAIL (${#FAILURES[@]} issue(s))"
	for f in "${FAILURES[@]}"; do
		echo "  - $f"
	done
	exit 1
fi

# 3. Live API: vendor count
echo "--- [3/4] Live API: GET $API_BASE/vendors ---"
if vendors_json="$(curl -fsS --max-time 30 "$API_BASE/vendors" 2>&1)"; then
	if vendor_count="$(printf '%s' "$vendors_json" | jq -er '.count // (.vendors | length)' 2>/dev/null)" &&
		configured_count="$(printf '%s' "$vendors_json" | jq -er '.configuredCount // ([.vendors[] | select(.configured == true)] | length)' 2>/dev/null)" &&
		array_len="$(printf '%s' "$vendors_json" | jq -er '.vendors | length' 2>/dev/null)"; then
		echo "  count=$vendor_count array_len=$array_len configured=$configured_count (expected=$EXPECTED_VENDOR_COUNT)"
		if [ "$vendor_count" -ne "$EXPECTED_VENDOR_COUNT" ] || [ "$array_len" -ne "$EXPECTED_VENDOR_COUNT" ]; then
			echo "  vendors check: FAIL (expected $EXPECTED_VENDOR_COUNT, got count=$vendor_count array_len=$array_len)"
			record_fail "vendor count mismatch: expected $EXPECTED_VENDOR_COUNT, got $vendor_count (array_len=$array_len)"
		else
			echo "  vendors check: PASS"
		fi
	else
		echo "  vendors check: FAIL (invalid JSON response)"
		record_fail "invalid JSON from $API_BASE/vendors"
	fi
else
	rc=$?
	echo "  vendors check: FAIL (curl exit $rc: $vendors_json)"
	record_fail "GET $API_BASE/vendors failed (curl exit $rc)"
fi
echo ""

# 4. Live API: probe hosts
echo "--- [4/4] Live API: probe hosts ---"
PROBE_SPECS=(
	"https://porn.com|block|expect block"
	"https://example.com|allow|expect allow (CRITICAL: no live blocks)"
	"https://wikipedia.org|allow|expect allow (CRITICAL: no live blocks)"
	"https://casino.com|block_or_error|expect block or error depending on vendor"
)

for spec in "${PROBE_SPECS[@]}"; do
	IFS='|' read -r url expect note <<<"$spec"
	echo ""
	echo "Probe: $url ($note)"
	if resp="$(curl -fsS --max-time 60 --get --data-urlencode "url=$url" "$API_BASE/check" 2>&1)"; then
		if ! printf '%s' "$resp" | jq -e '.results | type == "array"' >/dev/null 2>&1; then
			echo "  ERROR: invalid JSON response from $API_BASE/check"
			record_fail "invalid JSON for probe $url"
			continue
		fi

		counts="$(printf '%s' "$resp" | jq -r '
			(.results // []) as $r |
			"total=\($r | length) allow=\([$r[] | select(.verdict=="allow")] | length) block=\([$r[] | select(.verdict=="block")] | length) unknown=\([$r[] | select(.verdict=="unknown")] | length) error=\([$r[] | select(.verdict=="error")] | length)"
		')"
		echo "  Counts: $counts"

		printf '%s' "$resp" | jq -r '
			.results[] |
			"  \(.vendor)\t\(.verdict)\t\(.category // "")\t[\(.source // "")]"
		' | awk -F'\t' '{ printf "  %-20s %-8s %-36s %s\n", $1, $2, $3, $4 }'

		if [ "$expect" = "allow" ]; then
			fp_vendors="$(printf '%s' "$resp" | jq -r '[.results[] | select(.verdict == "block") | .vendor] | join(",")')"
			if [ -n "$fp_vendors" ]; then
				echo "  FALSE POSITIVE: benign host $url blocked by live vendor(s): $fp_vendors"
				record_fail "benign host $url blocked by live vendor(s): $fp_vendors"
			fi
		fi
	else
		rc=$?
		echo "  ERROR: curl failed for $url (exit $rc: $resp)"
		record_fail "probe request failed for $url (curl exit $rc)"
	fi
done

echo ""
echo "=== Summary ==="
if [ "${#FAILURES[@]}" -eq 0 ]; then
	echo "PASS: all filter smoke checks succeeded."
	exit 0
else
	echo "FAIL: ${#FAILURES[@]} check(s) failed:"
	for f in "${FAILURES[@]}"; do
		echo "  - $f"
	done
	exit 1
fi
