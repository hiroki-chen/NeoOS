# Embedded in PID 1. The arguments contain the same defaults as the image builder.
if [ ! -e /bin/.busybox-installed ]; then
    /busybox --install /bin && : > /bin/.busybox-installed
    /busybox sync
fi

# Upgrade only the original pair of account files. Leave local edits intact.
setup_accounts() {
    old_passwd='nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
root:x:0:0:root:/root:./busybox
'
    old_group='nogroup:x:65534:
'
    [ -d /etc ] || mkdir -m 755 /etc || return 1
    [ ! -L /etc/passwd ] && [ ! -L /etc/group ] || return 0
    if [ ! -e /etc/passwd ] && [ ! -e /etc/group ]; then
        printf '%s' "$1" > /etc/passwd && printf '%s' "$2" > /etc/group || return 1
    fi
    [ -f /etc/passwd ] && [ -f /etc/group ] || return 0
    passwd="$(cat /etc/passwd && echo .)" || return 1
    group="$(cat /etc/group && echo .)" || return 1
    if [ "$passwd" = "$old_passwd." ] && [ "$group" = "$old_group." ]; then
        printf '%s' "$1" > /etc/passwd || return 1
        passwd="$1."
    fi
    if [ "$passwd" = "$1." ] && [ "$group" = "$old_group." ]; then
        printf '%s' "$2" > /etc/group || return 1
        group="$2."
    fi
    [ "$passwd" = "$1." ] && [ "$group" = "$2." ] || return 0
    chown 0:0 / /etc /etc/passwd /etc/group || return 1
    chmod 755 / /etc || return 1
    chmod 644 /etc/passwd /etc/group || return 1
    if [ ! -e /etc/shells ] && [ ! -L /etc/shells ]; then
        printf '/bin/sh\n/bin/ash\n' > /etc/shells || return 1
    fi
    [ -d /root ] || mkdir -m 700 /root || return 1
    [ -d /home ] || mkdir -m 755 /home || return 1
    if [ ! -e /home/neo ] && [ ! -L /home/neo ]; then
        mkdir -m 700 /home/neo && chown 1000:1000 /home/neo || return 1
    fi
    [ -d /tmp ] || mkdir /tmp || return 1
    [ ! -L /tmp ] && chmod 1777 /tmp || return 1
    : > /etc/.neoos-accounts
    /busybox sync
}
if [ ! -e /etc/.neoos-accounts ]; then
    setup_accounts "$1" "$2" || echo 'init: account setup failed' >&2
fi
# Replace only the stock BusyBox hard links. Never truncate the shared
# BusyBox inode or overwrite locally installed programs.
if [ -x /sys/neoos/sudo ] && [ -x /sys/neoos/launcher ]; then
    for app in sudo su passwd; do
        if [ ! -L /bin/$app ] && { [ ! -e /bin/$app ] || [ /bin/$app -ef /busybox ]; }; then
            tmp=$(mktemp /bin/.auth-XXXXXX) || continue
            cp /sys/neoos/launcher "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" /bin/$app || {
                rm -f "$tmp"
                echo "init: cannot install $app" >&2
            }
        fi
    done
    if ! grep -q '^sudo:' /etc/group; then
        addgroup -S sudo
    fi
fi
if [ -n "$NEOOS_DNS" ] && [ ! -e /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
    echo nameserver "$NEOOS_DNS" > /etc/resolv.conf
fi
unset NEOOS_DNS
if [ -f /etc/init.d/rcS ]; then
    /busybox ash /etc/init.d/rcS
fi
