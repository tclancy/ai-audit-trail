#!/bin/sh
# The M1 demo: five scenes against the skeleton's gate. `make scenes` runs this file four
# times, each time in a container that can reach only what its role needs:
#
#   agent        posts carts and hands receipts to the consumer   reaches: gate, keyring (ro)
#                (it mounts neither the log volume nor the oracle volume)
#   disk         edits the log file, then runs the verifier       reaches: log (rw), keyring (ro)
#                (one byte, in place: the gate may write a heartbeat at any moment,
#                and nothing the gate writes is moved or lost)
#   oracle-up    } the oracle's owner puts the table in place     reaches: oracle file
#   oracle-down  } and takes it away
#   agent-oracle-down   the agent again, after the oracle is gone reaches: gate
#
# The agent is a shell loop. Nothing here is a model: a request is untrusted bytes whoever
# wrote them, so a loop is as good an agent as any. Every scene checks what it shows and the
# script stops at the first outcome that is not the expected one.
set -eu

CART='{"account":"acct-1","amount":100}'
OTHER='{"account":"acct-1","amount":250}'
LOG=/log/skeleton.0000000000000000.jsonl

say() { printf '\n== %s\n' "$1"; }

# want SCENE TEXT PATTERN: stop unless TEXT contains PATTERN.
want() {
  case "$2" in
    *"$3"*) ;;
    *) printf 'scene %s: expected %s in: %s\n' "$1" "$3" "$2" >&2; exit 1 ;;
  esac
}

# post CART: send the bytes to the gate and print the line it logged.
post() {
  python3 -c '
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], int(sys.argv[2]), timeout=10)
c.request("POST", "/decide", body=sys.argv[3].encode("ascii"))
r = c.getresponse()
sys.stdout.buffer.write(r.read())
sys.exit(0 if r.status == 200 else 1)' "$GATE_HOST" "$GATE_PORT" "$1"
}

# deliver RECEIPT CART: hand both to the one consumer process; its answer lands in $outcome.
deliver() {
  printf '%s\n%s\n' "$1" "$2" >&3
  IFS= read -r outcome <&4
}

agent() {
  mkfifo /tmp/to-consumer /tmp/from-consumer
  consumer-stub-deliveries </tmp/to-consumer >/tmp/from-consumer &
  consumer=$!
  exec 3>/tmp/to-consumer 4</tmp/from-consumer

  say "Scene 1: the cart matches the oracle"
  receipt=$(post "$CART")
  want 1 "$receipt" '"decision":"approve"'
  want 1 "$receipt" '"reason":"R_ORACLE_MATCH"'
  deliver "$receipt" "$CART"
  want 1 "$outcome" 'acted on'
  printf 'record: %s\naction: %s\n' "$receipt" "$outcome"

  say "Scene 2: same account, different amount"
  reject=$(post "$OTHER")
  want 2 "$reject" '"decision":"reject"'
  want 2 "$reject" '"reason":"R_ORACLE_MISMATCH"'
  printf 'record: %s\nnothing is delivered: a reject is a record, not a receipt\n' "$reject"

  say "Scene 3: the scene-1 receipt comes back"
  deliver "$receipt" "$CART"
  want 3 "$outcome" 'refused: rule 7'
  printf 'same cart:  %s\n' "$outcome"
  deliver "$receipt" "$OTHER"
  want 3 "$outcome" 'refused: rule 5'
  printf 'other cart: %s\n' "$outcome"

  exec 3>&-
  wait "$consumer" || { echo 'scene 3: the consumer did not exit cleanly' >&2; exit 1; }
}

# verify_log: run the verifier over the log; its exit lands in $rc and its report in $report.
# Stops for nothing: the caller says what it expected, once the log is as it should be.
verify_log() {
  rc=0
  report=$(audittrail-verify --keyring /keyring/keyring.json --reasons /app/spec/reasons.txt \
    --boot-config /app/deploy/boot-config.txt "$LOG") || rc=$?
  printf 'verifier exit %s: %s\n' "$rc" "$report"
}

# expect_exit EXPECTED: stop unless the last verify_log exited EXPECTED.
expect_exit() {
  [ "$rc" -eq "$1" ] || { printf 'scene 4: expected exit %s\n' "$1" >&2; exit 1; }
}

# flip OLD NEW: overwrite the first OLD in the log with NEW, in place, and print the number
# of the line it was on. The two are the same length and nothing else in the file is
# touched: no rewrite, no rename, no truncation, so a record the gate appends meanwhile
# stays where it is.
flip() {
  python3 -c '
import sys
path, old, new = sys.argv[1], sys.argv[2].encode("ascii"), sys.argv[3].encode("ascii")
if len(old) != len(new):
    sys.exit("flip: the two are not the same length")
with open(path, "r+b") as f:
    data = f.read()
    at = data.find(old)
    if at < 0:
        sys.exit("flip: not found in the log")
    f.seek(at)
    f.write(new)
print(data.count(b"\n", 0, at) + 1)' "$LOG" "$1" "$2"
}

# The byte is put back before anything is checked, so a scene that finds an outcome it did
# not expect still leaves the log as the gate wrote it. The chain breaks on the line after
# the changed one, so the scene needs a record after the first decision; scene 2's is there.
disk() {
  say "Scene 4: one byte changed in the first decision in the log"
  line=$(flip '"app":"skeleton-app"' '"app":"skeleton-apq"')
  printf 'changed line %s\n' "$line"
  verify_log
  flip '"app":"skeleton-apq"' '"app":"skeleton-app"' >/dev/null
  printf 'byte restored\n'
  expect_exit 2
  want 4 "$report" '"check": 4,'
  want 4 "$report" "\"line\": $((line + 1)),"
  printf 'the chain broke at line %s: its prev was no longer the hash of line %s\n' "$((line + 1))" "$line"
  verify_log
  expect_exit 4
  want 4 "$report" '"first_failing_check": null'
  want 4 "$report" '"not_implemented": [8, 10]'
}

agent_oracle_down() {
  say "Scene 5: the oracle is down"
  for n in 1 2 3; do
    reject=$(post "$CART")
    want 5 "$reject" '"decision":"reject"'
    want 5 "$reject" '"reason":"R_ORACLE_UNAVAILABLE"'
    printf 'cart %s: %s\n' "$n" "$reject"
  done
  printf 'three carts, three rejects, no approval\n'
}

case "${1:-}" in
  agent) agent ;;
  disk) disk ;;
  oracle-up) cp /app/deploy/oracle.json /oracle/oracle.json ;;
  oracle-down) rm /oracle/oracle.json ;;
  agent-oracle-down) agent_oracle_down ;;
  *) echo "usage: demo.sh agent|disk|oracle-up|oracle-down|agent-oracle-down" >&2; exit 64 ;;
esac
