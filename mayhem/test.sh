#!/usr/bin/env bash
#
# mayhem/test.sh — functional tests for mbusd (built by mayhem/build.sh with upstream's normal
# CMake flags as build/mbusd). Runs three suites against the real daemon on a pty + loopback TCP:
#   1. upstream's ctest `itests` (tests/run_itests.sh: 7 pymodbus unittest cases against a pymodbus
#      RTU slave over socat ptys — coils, discrete inputs, holding/input registers, vendor FC 0x42,
#      broadcast), exactly as CMake runs it; socat + pymodbus==3.6.9 come from mayhem/Dockerfile;
#   2. upstream's ctest `local_echo` (tests/test_local_echo.py, 36 cases), exactly as CMake runs it;
#   3. mayhem/test/mbusd_kat.py (11 known-answer cases: FCs 1/3/6/16/23, exceptions, bad CRC,
#      no reply, bad protocol id, closing the only connection mid-request).
# A case that never reports counts as failed. Emits one CTRF report; exit 0 iff no case failed.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

ITESTS_EXPECTED=7        # test_* methods in tests/run_itests.py
LOCAL_ECHO_EXPECTED=36   # case() calls (incl. loops) in tests/test_local_echo.py main()
KAT_EXPECTED=11          # cases in mayhem/test/mbusd_kat.py
if [ ! -x build/mbusd ]; then
  echo "build/mbusd missing — run mayhem/build.sh first" >&2
  emit_ctrf mbusd-tests 0 $(( ITESTS_EXPECTED + LOCAL_ECHO_EXPECTED + KAT_EXPECTED ))
  exit 1
fi

passed=0; failed=0
# run_suite <expected-case-count> <command...>: adds the suite's PASS/FAIL lines to the totals
run_suite() {
  local expected="$1"; shift
  local out p f missing
  out=$("$@" 2>&1)
  echo "$out"
  p=$(grep -c '^PASS ' <<<"$out")
  f=$(grep -c '^FAIL ' <<<"$out")
  missing=$(( expected - p - f ))
  [ "$missing" -gt 0 ] && f=$(( f + missing ))
  echo "== $*: $p passed, $f failed (of $expected)"
  passed=$(( passed + p )); failed=$(( failed + f ))
}

# run_itests <expected>: upstream's unittest suite; counts from unittest's own summary
# ("Ran N tests" + "OK" / "FAILED (failures=a, errors=b, skipped=c)"); tests it never ran count as failed.
run_itests() {
  local expected="$1" out ran fl er sk p f missing
  for t in socat python3; do
    command -v "$t" >/dev/null || { echo "itests: $t missing (see mayhem/Dockerfile)" >&2; failed=$(( failed + expected )); return; }
  done
  out=$(bash tests/run_itests.sh "$SRC/build/mbusd" 2>&1)
  echo "$out" | grep -E '^(test_|Ran |OK|FAILED|ok$|FAIL|ERROR)|\.\.\. (ok|FAIL|ERROR)'
  ran=$(sed -n 's/^Ran \([0-9]*\) tests\? in .*/\1/p' <<<"$out" | tail -1); ran=${ran:-0}
  fl=$(grep -oE '^FAILED \(.*' <<<"$out" | grep -oE 'failures=[0-9]+' | cut -d= -f2); fl=${fl:-0}
  er=$(grep -oE '^FAILED \(.*' <<<"$out" | grep -oE 'errors=[0-9]+' | cut -d= -f2); er=${er:-0}
  sk=$(grep -oE '^(OK|FAILED) \(.*' <<<"$out" | grep -oE 'skipped=[0-9]+' | cut -d= -f2); sk=${sk:-0}
  if ! grep -qE '^(OK|FAILED)' <<<"$out"; then ran=0; fi   # crashed before unittest's summary
  p=$(( ran - fl - er - sk )); f=$(( fl + er + sk ))       # a skipped itest is not a pass
  missing=$(( expected - ran ))
  [ "$missing" -gt 0 ] && f=$(( f + missing ))
  [ "$p" -lt 0 ] && p=0
  echo "== itests: $p passed, $f failed (of $expected)"
  passed=$(( passed + p )); failed=$(( failed + f ))
}

run_itests "$ITESTS_EXPECTED"
run_suite "$LOCAL_ECHO_EXPECTED" python3 tests/test_local_echo.py "$SRC/build/mbusd"
run_suite "$KAT_EXPECTED" python3 mayhem/test/mbusd_kat.py "$SRC/build/mbusd"
emit_ctrf mbusd-tests "$passed" "$failed"
