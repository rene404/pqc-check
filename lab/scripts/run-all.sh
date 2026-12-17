#!/bin/bash
# Runs all lab scenarios (or the ones given as arguments, e.g. 01 06) and
# stores raw evidence under lab/runs/client-<version>/<scenario>/.
# CLIENT_VERSION selects the client OpenSSH (default 10.6p2, see
# openssh/versions.txt). Run from anywhere on the host.
set -euo pipefail

LAB=$(cd "$(dirname "$0")/.." && pwd)
cd "$LAB"
DC=(docker compose)

# shellcheck source=client-env.sh
source scripts/client-env.sh
RUNS=runs/client-$CLIENT_VERSION
mkdir -p "$RUNS"

"${DC[@]}" up -d --build --force-recreate
"${DC[@]}" exec -T client bash -c '
  for h in lab-hybrid lab-classic lab-none-auth lab-ed25519-only; do
    for i in $(seq 50); do (echo > /dev/tcp/$h/22) 2>/dev/null && break; sleep 0.2; done
  done'

{
  echo "client_image=$(docker image inspect "pqc-lab/openssh:$CLIENT_VERSION" --format '{{.Id}}')"
  if [ -n "${CLIENT_BASE_IMAGE:-}" ]; then
    echo "client_openssh=$CLIENT_VERSION distribution build, base_image=$CLIENT_BASE_IMAGE"
    echo "client_package=$("${DC[@]}" exec -T client dpkg-query -W -f '${Package} ${Version}' openssh-client)"
  else
    echo "client_openssh=$CLIENT_VERSION sha256=$CLIENT_SHA256"
  fi
  echo "server_image=$(docker image inspect pqc-lab/openssh:10.6p2 --format '{{.Id}}')"
  echo "server_openssh=10.6p2"
  echo "base_image=$(sed -n 's/^ARG BASE_IMAGE=//p' openssh/Dockerfile)"
  echo "client_ssh_version=$("${DC[@]}" exec -T client ssh -V 2>&1)"
  echo "docker=$(docker version --format '{{.Server.Version}}')"
} > "$RUNS/.environment.new"
# Every run directory records the environment it ran in. The shared
# environment.txt is only replaced by a full run; a partial run must not
# rewrite it for scenarios it did not run.

cm() { "${DC[@]}" exec -T client ssh -F /lab/profiles/controlmaster/ssh_config "$@" lab-hybrid 2>&1; }

selected=("$@")
for f in scenarios/*.env; do
  id=$(basename "$f" .env)
  if [ ${#selected[@]} -gt 0 ]; then
    match=no
    for s in "${selected[@]}"; do [[ $id == "$s"* ]] && match=yes; done
    [ $match = yes ] || continue
  fi
  (
    TIMEOUT=15 SETUP= CLIENTS=
    # shellcheck disable=SC1090
    source "$f"
    if [ -n "$CLIENTS" ] && [[ " $CLIENTS " != *" $CLIENT_VERSION "* ]]; then
      echo "== $id: skipped (only for clients $CLIENTS)"
      exit 0
    fi
    echo "== $id: $TARGET / $PROFILE / $MODE"
    setup_log=
    if [ "$SETUP" = controlmaster ]; then
      setup_log+="\$ ssh -F controlmaster -o BatchMode=yes -f -N lab-hybrid"$'\n'
      setup_log+="$(cm -o BatchMode=yes -f -N; echo "exit=$?")"$'\n'
      setup_log+="\$ ssh -F controlmaster -O check lab-hybrid (before measurement)"$'\n'
      setup_log+="$(cm -O check; echo "exit=$?")"$'\n'
    fi
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    "${DC[@]}" exec -T client bash /lab/scripts/measure.sh \
      "/runs/$id" "$TARGET" "$PROFILE" "$MODE" "$TIMEOUT"
    rm -rf "${RUNS:?}/$id"
    "${DC[@]}" cp "client:/runs/$id" "$RUNS/$id" >/dev/null 2>&1
    if [ "$SETUP" = controlmaster ]; then
      setup_log+="\$ ssh -F controlmaster -O check lab-hybrid (after measurement)"$'\n'
      setup_log+="$(cm -O check; echo "exit=$?")"$'\n'
      setup_log+="\$ ssh -F controlmaster -O exit lab-hybrid"$'\n'
      setup_log+="$(cm -O exit; echo "exit=$?")"$'\n'
      printf '%s' "$setup_log" > "$RUNS/$id/setup.log"
    fi
    sleep 1
    # Not `config --services | grep -q`: with pipefail an early grep exit can
    # fail the pipeline (SIGPIPE) and the server log is skipped.
    if [ "$TARGET" != lab-closed ] && grep -qx "$TARGET" <<< "$("${DC[@]}" config --services)"; then
      "${DC[@]}" logs --no-log-prefix --since "$since" "$TARGET" > "$RUNS/$id/server.log" 2>&1 || true
    fi
    cp "$f" "$RUNS/$id/scenario.env"
    cp "$RUNS/.environment.new" "$RUNS/$id/environment.txt"
    grep -E '^ssh_exit|^profile_known' "$RUNS/$id/run.txt" | sed 's/^/   /'
  )
done

if [ ${#selected[@]} -eq 0 ]; then
  mv "$RUNS/.environment.new" "$RUNS/environment.txt"
else
  rm -f "$RUNS/.environment.new"
fi
