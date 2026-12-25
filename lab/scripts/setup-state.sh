#!/bin/sh
# Generates the synthetic lab keys and known_hosts files into the lab-state
# volume (/state). Idempotent: existing keys are kept, known_hosts files are
# rebuilt from them.
set -eu

STATE=/state
SERVERS="lab-hybrid lab-classic lab-none-auth"

for s in $SERVERS; do
  d="$STATE/hostkeys/$s"
  mkdir -p "$d"
  # Same key types as `ssh-keygen -A` in OpenSSH 10.6 (ssh-keygen(1)).
  for t in ed25519 ecdsa rsa mldsa44-ed25519; do
    f="$d/ssh_host_$(echo "$t" | tr - _)_key"
    [ -f "$f" ] || ssh-keygen -q -t "$t" -N '' -C "$s-lab-host-key" -f "$f"
  done
done

# lab-ed25519-only: one Ed25519 host key, not in any known_hosts file (its
# scenario ends before host key verification).
mkdir -p "$STATE/hostkeys/lab-ed25519-only"
[ -f "$STATE/hostkeys/lab-ed25519-only/ssh_host_ed25519_key" ] || \
  ssh-keygen -q -t ed25519 -N '' -C lab-ed25519-only-lab-host-key \
    -f "$STATE/hostkeys/lab-ed25519-only/ssh_host_ed25519_key"

mkdir -p "$STATE/client" "$STATE/decoy" "$STATE/known_hosts"
[ -f "$STATE/client/id_ed25519" ] || \
  ssh-keygen -q -t ed25519 -N '' -C labuser-lab-client-key -f "$STATE/client/id_ed25519"
cp "$STATE/client/id_ed25519.pub" "$STATE/client/authorized_keys"
chmod 644 "$STATE/client/authorized_keys"

# Decoy key: recorded for lab-hybrid in the "changed" known_hosts file.
[ -f "$STATE/decoy/ssh_host_ed25519_key" ] || \
  ssh-keygen -q -t ed25519 -N '' -C decoy-lab-host-key -f "$STATE/decoy/ssh_host_ed25519_key"

kh_line() { # host pubkey-file
  printf '%s %s\n' "$1" "$(cut -d' ' -f1,2 "$2")"
}

: > "$STATE/known_hosts/all"
for s in $SERVERS; do
  for t in ed25519 ecdsa rsa mldsa44_ed25519; do
    kh_line "$s" "$STATE/hostkeys/$s/ssh_host_${t}_key.pub" >> "$STATE/known_hosts/all"
  done
done
: > "$STATE/known_hosts/empty"
kh_line lab-hybrid "$STATE/decoy/ssh_host_ed25519_key.pub" > "$STATE/known_hosts/changed"
kh_line lab-hybrid "$STATE/hostkeys/lab-hybrid/ssh_host_mldsa44_ed25519_key.pub" > "$STATE/known_hosts/mldsa-only"
kh_line lab-hybrid "$STATE/hostkeys/lab-hybrid/ssh_host_ed25519_key.pub" > "$STATE/known_hosts/ed25519-only"
# "revoked": lab-hybrid's Ed25519 key marked @revoked and nothing else. With
# other keys of the server on record, ssh asks for one of those types instead
# and never sees the revoked key.
{
  printf '@revoked '
  kh_line lab-hybrid "$STATE/hostkeys/lab-hybrid/ssh_host_ed25519_key.pub"
} > "$STATE/known_hosts/revoked"
chmod 644 "$STATE"/known_hosts/*

echo "lab state ready"
