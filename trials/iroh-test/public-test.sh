#!/bin/bash
# Both ends on this computer, over the public relays, as a user would run it.
set -euo pipefail
"$1" wait > wait.txt 2>&1 &
trap 'kill %1 2>/dev/null || true' EXIT
for _ in $(seq 60); do grep -q Waiting wait.txt && break; sleep 1; done
sed 's/^[0-9a-f]\{64\}@/(id)@/' wait.txt
IROH_TEST_STAY=5 "$1" "$(grep -m1 @https wait.txt)"
grep -q "Still connected" iroh-test-report.txt
grep -q "^through the relay" iroh-test-report.txt
