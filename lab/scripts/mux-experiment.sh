#!/bin/bash
# Experiment for the article (not a pqc-check fixture): does a session over an
# existing ControlMaster connection run its own key exchange?
# 1. master with classical KEX (curve25519-sha256), synthetic client key
# 2. session over the master (normal ssh, no measurement options), runs `true`
# 3. master closed
# Logs go to lab/runs/client-<version>/experiment-mux/.
set -euo pipefail
LAB=$(cd "$(dirname "$0")/.." && pwd)
cd "$LAB"
export CLIENT_VERSION=${CLIENT_VERSION:-10.6p2}
CLIENT_SHA256=$(awk -v v="$CLIENT_VERSION" '$1==v {print $2}' openssh/versions.txt)
export CLIENT_SHA256
OUT=runs/client-$CLIENT_VERSION/experiment-mux
DC=(docker compose)
"${DC[@]}" up -d --build >/dev/null 2>&1
"${DC[@]}" exec -T client bash -c '
  set -u
  CFG=/lab/profiles/controlmaster/ssh_config
  rm -rf /runs/experiment-mux && mkdir -p /runs/experiment-mux && cd /runs/experiment-mux
  ssh -F $CFG -O exit lab-hybrid >/dev/null 2>&1 || true
  ssh -vv -E master.log -F $CFG -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 -f -N lab-hybrid
  echo "master_exit=$?" > run.txt
  ssh -F $CFG -O check lab-hybrid > check.txt 2>&1
  ssh -vv -F $CFG -o BatchMode=yes lab-hybrid true 2> session.log
  echo "session_exit=$?" >> run.txt
  ssh -F $CFG -O exit lab-hybrid >> check.txt 2>&1
  ssh -V 2>> run.txt'
rm -rf "$OUT"
"${DC[@]}" cp client:/runs/experiment-mux "$OUT" >/dev/null 2>&1
echo "written to lab/$OUT"
