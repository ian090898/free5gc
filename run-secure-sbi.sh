#!/usr/bin/env bash
# Direct-mTLS lab runner: no collection drop, no credential generation at startup.
set -euo pipefail
if [ "$#" -ne 1 ]; then echo "usage: $0 PROVISIONED_DIRECTORY" >&2; exit 2; fi
DEPLOYMENT=$(cd "$1" && pwd)
NF_LIST="nrf amf smf udr pcf udm nssf ausf chf nef"
PIDS=()
stop() { for pid in "${PIDS[@]}"; do kill -INT "$pid" 2>/dev/null || true; done; wait || true; }
trap stop EXIT
trap 'exit 130' INT TERM
for nf in $NF_LIST; do
  test -x "./bin/$nf"
  test -r "$DEPLOYMENT/${nf}cfg.yaml"
  test -r "$DEPLOYMENT/$nf/tls.json"
done
for nf in $NF_LIST; do
  FREE5GC_SBI_TLS_CONFIG="$DEPLOYMENT/$nf/tls.json" ./bin/"$nf" -c "$DEPLOYMENT/${nf}cfg.yaml" &
  PIDS+=("$!")
  sleep 0.3
  kill -0 "${PIDS[-1]}" # fail the run if startup already exited
done
wait -n
echo "An NF exited; inspect logs before declaring startup successful." >&2
exit 1
