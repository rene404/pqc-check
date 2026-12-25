#!/bin/bash
# One lab measurement, run inside the client container. Mirrors the
# measurement described in PLAN.md: identical arguments for `ssh -G` and
# `ssh -vv`, fixed measurement options first (first obtained value wins,
# ssh_config(5)), then the profile options, then the destination.
#
# Usage: measure.sh <out-dir> <target> <profile> <mode: profile|observe> [timeout-seconds]
set -uo pipefail

OUT=$1 TARGET=$2 PROFILE=$3 MODE=$4 TIMEOUT=${5:-15}
CONNECT_TIMEOUT=5
PROFILE_CFG=/lab/profiles/$PROFILE/ssh_config

[ -f "$PROFILE_CFG" ] || { echo "unknown profile: $PROFILE" >&2; exit 2; }
mkdir -p "$OUT"
rm -f "$OUT"/*

PROFILE_OPTS=(-F "$PROFILE_CFG")

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
KH="$TMP/known_hosts"

# known_hosts files the profile would use (read only, never written).
mapfile -t PROFILE_KH < <(ssh -G "${PROFILE_OPTS[@]}" "$TARGET" 2>/dev/null \
  | awk 'tolower($1)=="userknownhostsfile" { for (i = 2; i <= NF; i++) print $i }')

: > "$KH"
: > "$OUT/known_hosts.sources"
if [ "$MODE" = profile ]; then
  for f in "${PROFILE_KH[@]}"; do
    f=${f/#\~/$HOME}
    if [ -f "$f" ]; then
      cat "$f" >> "$KH"
      echo "$(sha256sum "$f")" >> "$OUT/known_hosts.sources"
    else
      echo "missing $f" >> "$OUT/known_hosts.sources"
    fi
  done
fi
cp "$KH" "$OUT/known_hosts.before"

MEASURE_OPTS=(
  -N -T -n
  -o ForkAfterAuthentication=no
  -o ControlPath=none
  -o ClearAllForwardings=yes
  -o BatchMode=yes
  -o PreferredAuthentications=none
  -o PubkeyAuthentication=no -o PasswordAuthentication=no
  -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no
  -o HostbasedAuthentication=no
  -o IdentityAgent=none
  -o PermitLocalCommand=no
  -o UpdateHostKeys=no
  -o "LogVerbose=*"
  -o ConnectTimeout=$CONNECT_TIMEOUT
  -o UserKnownHostsFile="$KH"
)
if [ "$MODE" = observe ]; then
  MEASURE_OPTS+=(
    -o GlobalKnownHostsFile=/dev/null
    -o KnownHostsCommand=none
    -o VerifyHostKeyDNS=no
    -o StrictHostKeyChecking=accept-new
  )
elif [ "$MODE" != profile ]; then
  echo "unknown mode: $MODE" >&2; exit 2
fi

ARGS=("${MEASURE_OPTS[@]}" "${PROFILE_OPTS[@]}" "$TARGET")

# The temp path differs per run; record it under a stable placeholder.
printf '%s\n' "${ARGS[@]}" | sed "s#$KH#<tmp-known-hosts>#" > "$OUT/args.txt"

ssh -V > "$OUT/ssh-V.txt" 2>&1

ssh -G "${ARGS[@]}" > "$OUT/ssh-G.txt" 2> "$OUT/ssh-G.stderr"
echo $? > "$OUT/ssh-G.exit"
sed -i "s#$KH#<tmp-known-hosts>#" "$OUT/ssh-G.txt"

START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
timeout "$TIMEOUT" ssh -vv "${ARGS[@]}" > "$OUT/ssh-vv.stdout" 2> "$OUT/ssh-vv.log"
RC=$?
END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sed -i "s#$KH#<tmp-known-hosts>#g" "$OUT/ssh-vv.log"

cp "$KH" "$OUT/known_hosts.after"

{
  echo "target=$TARGET"
  echo "profile=$PROFILE"
  echo "mode=$MODE"
  echo "timeout_seconds=$TIMEOUT"
  echo "started=$START"
  echo "ended=$END"
  echo "ssh_exit=$RC"
  [ "$RC" = 124 ] && echo "note=killed by timeout(1) after ${TIMEOUT}s"
  echo "resolved_ip=$(getent ahostsv4 "$TARGET" | awk 'NR==1{print $1}')"
} > "$OUT/run.txt"

# Profile known_hosts must be unchanged after the run.
if [ "$MODE" = profile ]; then
  for f in "${PROFILE_KH[@]}"; do
    f=${f/#\~/$HOME}
    [ -f "$f" ] && echo "$(sha256sum "$f")"
  done | diff -q - <(grep -v '^missing ' "$OUT/known_hosts.sources") >/dev/null \
    && echo "profile_known_hosts_unchanged=yes" >> "$OUT/run.txt" \
    || echo "profile_known_hosts_unchanged=NO" >> "$OUT/run.txt"
fi

exit 0
