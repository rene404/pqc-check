#!/bin/sh
# Starts a lab sshd. LAB_SERVER selects /lab/servers/<name>/sshd_config.
# LAB_EMPTY_PASSWORD=1 clears labuser's password (lab-none-auth only).
set -eu

: "${LAB_SERVER:?LAB_SERVER not set}"
if [ "${LAB_EMPTY_PASSWORD:-0}" = 1 ]; then
  passwd --delete labuser >/dev/null
fi
exec /usr/local/sbin/sshd -D -e -f "/lab/servers/$LAB_SERVER/sshd_config"
