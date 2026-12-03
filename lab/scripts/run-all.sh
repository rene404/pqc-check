#!/bin/bash
# Runs all lab scenarios (or the ones given as arguments, e.g. 01 06) and
# stores raw evidence under lab/runs/<scenario>/. Run from anywhere on the host.
set -euo pipefail

LAB=$(cd "$(dirname "$0")/.." && pwd)
cd "$LAB"
DC=(docker compose)

"${DC[@]}" up -d --build
"${DC[@]}" exec -T client bash -c '
  for h in lab-hybrid lab-classic lab-none-auth; do
    for i in $(seq 50); do (echo > /dev/tcp/$h/22) 2>/dev/null && break; sleep 0.2; done
  done'

{
  echo "image=$(docker image inspect pqc-lab/openssh:10.6p2 --format '{{.Id}}')"
  echo "openssh_label=$(docker image inspect pqc-lab/openssh:10.6p2 --format '{{index .Config.Labels "org.pqc-check.openssh-version"}}')"
  echo "base_image=$(sed -n 's/^ARG BASE_IMAGE=//p' openssh/Dockerfile)"
  echo "client_ssh_version=$("${DC[@]}" exec -T client ssh -V 2>&1)"
  echo "docker=$(docker version --format '{{.Server.Version}}')"
} > runs/environment.txt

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
    TIMEOUT=15 SETUP=
    # shellcheck disable=SC1090
    source "$f"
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
    rm -rf "runs/$id" >/dev/null 2>&1
    "${DC[@]}" cp "client:/runs/$id" "runs/$id" >/dev/null 2>&1
    if [ "$SETUP" = controlmaster ]; then
      setup_log+="\$ ssh -F controlmaster -O check lab-hybrid (after measurement)"$'\n'
      setup_log+="$(cm -O check; echo "exit=$?")"$'\n'
      setup_log+="\$ ssh -F controlmaster -O exit lab-hybrid"$'\n'
      setup_log+="$(cm -O exit; echo "exit=$?")"$'\n'
      printf '%s' "$setup_log" > "runs/$id/setup.log"
    fi
    sleep 1
    if [ "$TARGET" != lab-closed ]; then
      "${DC[@]}" logs --no-log-prefix --since "$since" "$TARGET" > "runs/$id/server.log" 2>&1 || true
    fi
    cp "$f" "runs/$id/scenario.env"
    grep -E '^ssh_exit|^profile_known' "runs/$id/run.txt" | sed 's/^/   /'
  )
done
