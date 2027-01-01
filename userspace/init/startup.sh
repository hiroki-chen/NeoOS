# Embedded in PID 1. The arguments contain the same defaults as the image builder.
if [ ! -e /bin/.busybox-installed ]; then
    /busybox --install /bin && : > /bin/.busybox-installed
fi

# Upgrade only the original pair of account files. Leave local edits intact.
setup_accounts() {
    # Older disk images only have the BusyBox shell. They may still need
    # their first-boot setup when started with a new kernel.
    ash_passwd=${1//bash/ash}
    if [ ! -x /bin/bash ]; then
        set -- "$ash_passwd" "$2"
    fi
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
    [ "$passwd" = "$1." ] || [ "$passwd" = "$ash_passwd." ] || return 0
    if [ "$group" = "$old_group." ]; then
        printf '%s' "$2" > /etc/group || return 1
        group="$2."
    fi
    [ "$group" = "$2." ] || return 0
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
    : > /etc/.neoos-accounts
}
if [ ! -e /etc/.neoos-accounts ]; then
    setup_accounts "$1" "$2" || echo 'init: account setup failed' >&2
fi

# Repair /tmp on every boot. Without mode 1777 ordinary users either cannot
# create files there or can remove each other's. Leave a local symlink alone.
if [ ! -L /tmp ]; then
    { [ -d /tmp ] || mkdir /tmp; } && chmod 1777 /tmp || echo 'init: cannot prepare /tmp' >&2
fi

# An empty marker identifies a pre-Bash installation. Migrate exactly the
# stock account records once, allowing later changes back to ash.
upgrade_shells() {
    [ -x /bin/bash ] && [ ! -L /etc ] || return 0
    [ -f /etc/.neoos-accounts ] && [ ! -L /etc/.neoos-accounts ] && [ ! -s /etc/.neoos-accounts ] || return 0
    [ -f /etc/passwd ] && [ ! -L /etc/passwd ] || return 0
    if [ ! -L /etc/shells ]; then
        if [ ! -e /etc/shells ]; then
            printf '/bin/sh\n/bin/ash\n/bin/bash\n' > /etc/shells || return 1
        elif [ -f /etc/shells ] && [ "$(/busybox cat /etc/shells && echo .)" = '/bin/sh
/bin/ash
.' ]; then
            printf '/bin/bash\n' >> /etc/shells || return 1
        fi
    fi
    stock='^(root:[!x]:0:0:root:/root|neo:[!x]:1000:1000:NeoOS user:/home/neo):/bin/ash$'
    if /busybox grep -Eq "$stock" /etc/passwd; then
        /busybox sed -Ei "s%$stock%\1:/bin/bash%" /etc/passwd || return 1
    fi
    printf 'bash\n' > /etc/.neoos-accounts || return 1
}
upgrade_shells || echo 'init: shell upgrade failed' >&2

# Upgrade known stock launchers without replacing local programs. Unrecognized
# builds of the previous launcher still delegate to the embedded helper.
install_launcher() {
    [ ! -L "$1" ] || return 0
    if [ -e "$1" ] && [ ! "$1" -ef /busybox ]; then
        [ -f "$1" ] && [ "$(/busybox stat -c %s "$1")" = 13392 ] || return 0
        digest=$(/busybox sha256sum "$1") || return 0
        [ "${digest%% *}" = 8947444ed666c33e3bd771f667a1155147c48d2ae673362e397bbabc10edc5db ] || return 0
    fi
    # Rename over hard links so the BusyBox inode is never truncated.
    tmp=$(mktemp /bin/.auth-XXXXXX) || return 1
    cp /sys/neoos/launcher "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$1" && return 0
    rm -f "$tmp"
    return 1
}
if [ -x /sys/neoos/sudo ] && [ -x /sys/neoos/launcher ]; then
    for app in sudo su passwd; do
        install_launcher "/bin/$app" || echo "init: cannot install $app" >&2
    done
    if ! grep -q '^sudo:' /etc/group; then
        addgroup -S sudo
    fi
fi
if [ -n "$NEOOS_DNS" ] && [ ! -e /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
    echo nameserver "$NEOOS_DNS" > /etc/resolv.conf
fi
unset NEOOS_DNS
# Publish the first-boot changes together before starting guest services.
/busybox sync
rc=/etc/init.d/rcS
if [ -f "$rc" ]; then
    # Only the original Dropbear script passed the private key's umask to
    # every SSH login. Run its fixed copy without rewriting the user's disk.
    if [ ! -L "$rc" ] && [ "$(/busybox stat -c %s "$rc")" = 783 ] &&
        digest=$(/busybox sha256sum "$rc") &&
        [ "${digest%% *}" = 6c9d96b09659091680f7b7656663bd6f48672a61bbf98aee1654c5d41593edb2 ]; then
        exec /busybox ash -c "$3" "$rc"
    fi
    exec /busybox ash "$rc"
fi
