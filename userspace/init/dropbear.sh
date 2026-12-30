#!/bin/sh
# Installed as rcS on new disks that include a local Dropbear build.
# Keep private material on this guest, including across reboots.
set -eu
# Without a tty group Dropbear makes slave terminals world-writable.
if ! /busybox grep -q '^tty:' /etc/group; then
    /busybox addgroup -S tty
fi
mkdir -p /var/run /var/log
session_mask=$(umask)
umask 077
mkdir -p /etc/dropbear
chmod 700 /etc/dropbear
key=/etc/dropbear/dropbear_ed25519_host_key
if [ ! -e "$key" ]; then
    /usr/bin/dropbearkey -t ed25519 -f "$key" >/dev/null
    /busybox sync
fi
chmod 600 "$key"

# Open the log privately, then restore init's mask for SSH sessions.
exec </dev/null >>/var/log/dropbear.log 2>&1
umask "$session_mask"
# Root signs in at the console only. Dropbear daemonizes on startup.
exec /usr/sbin/dropbear -E -w -j -k -p 22 -r "$key" -P /var/run/dropbear.pid
