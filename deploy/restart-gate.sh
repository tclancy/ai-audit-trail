#!/bin/sh
# The middle step of `make restart`: kill the gate with SIGKILL and start it again. Passes
# only when the gate is healthy again less than LIMIT_S seconds after the kill was sent.
# The two times are whole seconds, so a difference of LIMIT_S can be a little over the
# limit; it fails.
# The gate gets no chance to finish a write or close its log; it comes back on the same
# volumes, so it boots onto the log, the keyring and the seed it left. Run from the
# repository root, on the host, against the compose project `make restart` brought up.
# Does not verify the log: the verifier step after it does.
set -u
LIMIT_S=10
COMPOSE="docker compose -f deploy/compose.yml"

killed=$(date +%s) || exit 1
$COMPOSE kill --signal SIGKILL gate-stub || exit 1
if ! $COMPOSE up --detach --wait --wait-timeout "$LIMIT_S" gate-stub; then
  echo "restart: the gate was not healthy within $LIMIT_S s of being started again" >&2
  $COMPOSE logs --tail 20 gate-stub >&2
  exit 1
fi
healthy=$(date +%s) || exit 1
took=$((healthy - killed))
echo "restart: gate healthy $took s after the kill"
if [ "$took" -ge "$LIMIT_S" ]; then
  echo "restart: that is not under $LIMIT_S s" >&2
  exit 1
fi
