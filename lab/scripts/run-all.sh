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

# Address of a lab service, from Docker (independent of the parser).
service_ip() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
    "$("${DC[@]}" ps -q "$1")"
}

# EXPECT_ADDRESSES="svc1 svc2 ...": the log must show ssh trying each
# address in this order, every one but the last failing, the last connecting.
check_addresses() {
  local log=$1 last=0 n ip svc i=0 count
  set -- $EXPECT_ADDRESSES
  count=$#
  for svc; do
    i=$((i + 1))
    ip=$(service_ip "$svc")
    n=$(grep -nF "Connecting to $TARGET [$ip] port 22." "$log" | head -1 | cut -d: -f1)
    [ -n "$n" ] && [ "$n" -gt "$last" ] || { echo "   address check: no attempt to $svc ($ip) after line $last"; return 1; }
    last=$n
    if [ $i -lt $count ]; then
      n=$(grep -nF "connect to address $ip port 22: " "$log" | head -1 | cut -d: -f1)
    else
      n=$(grep -nF "debug1: Connection established." "$log" | head -1 | cut -d: -f1)
    fi
    [ -n "$n" ] && [ "$n" -gt "$last" ] || { echo "   address check: $svc ($ip) did not end as expected"; return 1; }
    last=$n
  done
  echo "lab_connected_ip=$ip" >> "$(dirname "$log")/run.txt"
}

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
    TIMEOUT=15 SETUP= CLIENTS= EXPECT_ADDRESSES=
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
    server=$TARGET
    [ -n "$EXPECT_ADDRESSES" ] && server=${EXPECT_ADDRESSES##* }
    if [ "$server" != lab-closed ] && grep -qx "$server" <<< "$("${DC[@]}" config --services)"; then
      "${DC[@]}" logs --no-log-prefix --since "$since" "$server" > "$RUNS/$id/server.log" 2>&1 || true
    fi
    cp "$f" "$RUNS/$id/scenario.env"
    cp "$RUNS/.environment.new" "$RUNS/$id/environment.txt"
    if [ -n "$EXPECT_ADDRESSES" ]; then
      check_addresses "$RUNS/$id/ssh-vv.log" || exit 1
    fi
    grep -E '^ssh_exit|^profile_known|^lab_connected' "$RUNS/$id/run.txt" | sed 's/^/   /'
  )
done

if [ ${#selected[@]} -eq 0 ]; then
  mv "$RUNS/.environment.new" "$RUNS/environment.txt"
else
  rm -f "$RUNS/.environment.new"
fi
