#!/bin/sh
# The verifier step of `make skeleton` and `make restart`, called with the number of boot
# records and of decision records the log must hold: `1 1` for the skeleton, `2 2` after
# one restart with the scenario run on each side of it. Both numbers are required. The
# verifier does not run checks 8 and 10 yet, so on a
# sound log its exit is 4 ("not every check ran", SPEC §5), never 0. The run passes
# only when the report says no check failed, the prefix is verified (the log starts at
# seq 0) and the log holds that many boot records, that many decisions, and nothing else
# but heartbeats: the gate writes one every 60 seconds, however long this run takes. Any
# other exit, or any other report, fails. The gate is still running, so the log is copied
# once and both the verifier and the counts read the copy: a heartbeat written meanwhile is
# in both or in neither. A line is canonical, so its type appears as these exact bytes.
# This script relaxes no check of the verifier's.
set -u
if [ "$#" -ne 2 ]; then
  echo "usage: skeleton-verify.sh BOOTS DECISIONS" >&2
  exit 1
fi
want_boots=$1
want_decisions=$2
mkdir /tmp/snapshot || exit 1
LOG=/tmp/snapshot/skeleton.0000000000000000.jsonl
cp /log/skeleton.0000000000000000.jsonl "$LOG" || exit 1
report=$(audittrail-verify --keyring /keyring/keyring.json --reasons /app/spec/reasons.txt \
  --boot-config /app/deploy/boot-config.txt "$LOG")
rc=$?
printf '%s\n' "$report"
if [ "$rc" -ne 0 ] && [ "$rc" -ne 4 ]; then
  echo "skeleton: verifier exit $rc" >&2
  exit "$rc"
fi
boots=$(grep -c '"type":"boot"' "$LOG")
decisions=$(grep -c '"type":"decision"' "$LOG")
heartbeats=$(grep -c '"type":"heartbeat"' "$LOG")
printf '%s' "$report" | python3 -c '
import json, sys
boots, decisions, heartbeats, want_boots, want_decisions = (int(n) for n in sys.argv[1:6])
r = json.load(sys.stdin)
sound = (
    r["first_failing_check"] is None
    and r["failures"] == []
    and r["prefix_unverified"] is False
    and (boots, decisions) == (want_boots, want_decisions)
    and r["records"] == boots + decisions + heartbeats
)
print(f"skeleton: log is sound, {boots} boot(s) + {decisions} decision(s) + {heartbeats} heartbeat(s)" if sound else f"skeleton: report is not the expected one (boots {boots}, decisions {decisions}, wanted {want_boots} and {want_decisions})")
sys.exit(0 if sound else 1)
' "$boots" "$decisions" "$heartbeats" "$want_boots" "$want_decisions"
