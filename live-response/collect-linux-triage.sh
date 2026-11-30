#!/bin/bash
# collect-linux-triage.sh — Linux triage snapshot for Defender for Endpoint Live Response.
#
# Collects into one tar.gz what a web server or Linux host intrusion needs and the built-in Live Response commands
# don't give in one go: processes with parents and deleted binaries, sockets, users and sudoers, cron, systemd units
# and timers, SSH authorized_keys, shell profiles and preload files, shell histories, recently changed files in web
# roots and staging folders (with SHA256), the tail of web server logs, and kernel segfault lines (PHP2Shell and
# Node2Shell crash evidence).
#
# Read-only apart from writing the output folder and archive. Does NOT read /proc/*/environ or .env files: those
# hold secrets. Collect them deliberately with getfile if the investigation needs them.
#
# Usage (Live Response, after uploading to the library):
#   run collect-linux-triage.sh
#   run collect-linux-triage.sh -parameters "/var/www,/srv/app 30"
#   then: getfile <archive path printed at the end> &
# Arguments: 1 = comma-separated web roots (default /var/www,/srv,/usr/share/nginx/html,/opt), 2 = days back (default 14)
#
# Handbook: docs/live-response.md

WEBROOTS="${1:-/var/www,/srv,/usr/share/nginx/html,/opt}"
DAYS="${2:-14}"
case "$DAYS" in ''|*[!0-9]*) DAYS=14 ;; esac

HOST="$(hostname 2>/dev/null || echo unknown)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BASE="/var/tmp/ir-triage"
OUT="$BASE/$HOST-$STAMP"
mkdir -p "$OUT" || { echo "Cannot create $OUT"; exit 1; }
LOG="$OUT/collection-log.txt"

step() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
run() { # run <outfile> <command...>
    local f="$OUT/$1"; shift
    { echo "# $*"; "$@"; } >"$f" 2>&1
}
copy() { # copy <source> <dest name>
    [ -e "$1" ] && cp -a "$1" "$OUT/$2" 2>/dev/null
}

step "Start on $HOST, web roots: $WEBROOTS, days: $DAYS"

# System
run system.txt sh -c 'uname -a; echo; cat /etc/os-release; echo; uptime; echo; date -u; echo; df -h'

# Processes: tree, full list with start times, and binaries deleted from disk while running
run processes-tree.txt ps -eo pid,ppid,user,lstart,args --forest
run processes.txt ps -eo pid,ppid,uid,user,lstart,etimes,comm,args
run processes-deleted-exe.txt sh -c 'for p in /proc/[0-9]*; do l=$(readlink "$p/exe" 2>/dev/null); case "$l" in *"(deleted)"*) echo "${p#/proc/} $l $(tr "\0" " " <"$p/cmdline" 2>/dev/null)";; esac; done'
run processes-cwd.txt sh -c 'for p in /proc/[0-9]*; do c=$(readlink "$p/cwd" 2>/dev/null); [ -n "$c" ] && echo "${p#/proc/} $c $(cat "$p/comm" 2>/dev/null)"; done'
step "Processes collected"

# Network
if command -v ss >/dev/null 2>&1; then
    run sockets.txt ss -tanup
else
    run sockets.txt netstat -tanup
fi
run ip.txt sh -c 'ip addr; echo; ip route; echo; cat /etc/resolv.conf; echo; cat /etc/hosts'
step "Network collected"

# Users and access
copy /etc/passwd passwd.txt
copy /etc/group group.txt
copy /etc/sudoers sudoers.txt
[ -d /etc/sudoers.d ] && mkdir -p "$OUT/sudoers.d" && cp -a /etc/sudoers.d/. "$OUT/sudoers.d/" 2>/dev/null
run logins.txt sh -c 'who; echo; last -F -n 200 2>/dev/null || last -n 200; echo; lastlog 2>/dev/null'
mkdir -p "$OUT/ssh"
cut -d: -f1,6 /etc/passwd 2>/dev/null | while IFS=: read -r user home; do
    for k in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
        [ -f "$k" ] && cp -a "$k" "$OUT/ssh/${user}_$(basename "$k")"
    done
    for h in "$home/.bash_history" "$home/.zsh_history" "$home/.ash_history" "$home/.python_history" "$home/.mysql_history"; do
        [ -f "$h" ] && mkdir -p "$OUT/history" && cp -a "$h" "$OUT/history/${user}_$(basename "$h")"
    done
done
copy /etc/ssh/sshd_config sshd_config.txt
step "Users, SSH keys and histories collected"

# Scheduled execution: cron and systemd
mkdir -p "$OUT/cron"
for c in /etc/crontab /etc/anacrontab; do [ -f "$c" ] && cp -a "$c" "$OUT/cron/"; done
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs; do
    [ -d "$d" ] && mkdir -p "$OUT/cron$d" && cp -a "$d/." "$OUT/cron$d/" 2>/dev/null
done
if command -v systemctl >/dev/null 2>&1; then
    run systemd-services.txt systemctl list-units --type=service --all --no-pager
    run systemd-timers.txt systemctl list-timers --all --no-pager
    run systemd-unit-files.txt systemctl list-unit-files --no-pager
fi
run systemd-changed.txt sh -c "find /etc/systemd /lib/systemd /usr/lib/systemd /run/systemd/system /home/*/.config/systemd /root/.config/systemd -type f -mtime -$DAYS -exec ls -la --time-style=full-iso {} + 2>/dev/null"
step "Cron and systemd collected"

# Shell profiles and preload
mkdir -p "$OUT/profiles"
for f in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/ld.so.preload /etc/rc.local; do
    [ -f "$f" ] && cp -a "$f" "$OUT/profiles/$(echo "$f" | tr / _)"
done
[ -d /etc/profile.d ] && mkdir -p "$OUT/profiles/profile.d" && cp -a /etc/profile.d/. "$OUT/profiles/profile.d/" 2>/dev/null
cut -d: -f1,6 /etc/passwd 2>/dev/null | while IFS=: read -r user home; do
    for f in .bashrc .bash_profile .profile .zshrc; do
        [ -f "$home/$f" ] && cp -a "$home/$f" "$OUT/profiles/${user}_$f"
    done
done
step "Profiles collected"

# Recently changed files: web roots and staging folders, with SHA256 for anything executable or script-like
{
    echo "# mtime (UTC) | size | sha256 | path   (changed in the last $DAYS days)"
    IFS=',' read -r -a roots <<<"$WEBROOTS"
    for d in "${roots[@]}" /tmp /var/tmp /dev/shm /root /home /etc/init.d; do
        [ -d "$d" ] || continue
        find "$d" -xdev -type f -mtime "-$DAYS" -not -path "$BASE/*" -not -path '*/node_modules/*' -not -path '*/.git/*' 2>/dev/null | head -n 20000 |
        while IFS= read -r f; do
            sha=""
            case "$f" in
                *.php|*.phtml|*.phar|*.php[0-9]|*.inc|*.js|*.mjs|*.cjs|*.jsp|*.sh|*.py|*.pl|*.elf|*.so|*.aspx|*.ashx) sha=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1) ;;
                *) [ -x "$f" ] && sha=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1) ;;
            esac
            printf '%s | %s | %s | %s\n' "$(date -u -r "$f" +%FT%TZ 2>/dev/null)" "$(stat -c %s "$f" 2>/dev/null)" "$sha" "$f"
        done
    done
} >"$OUT/recent-files.txt" 2>&1
step "Recent files listed"

# Web server and runtime logs: the tail of each, plus segfault lines
mkdir -p "$OUT/weblogs"
for d in /var/log/apache2 /var/log/httpd /var/log/nginx /var/log/php-fpm /var/log/php*-fpm* /var/log/pm2 /root/.pm2/logs; do
    [ -d "$d" ] || continue
    find "$d" -maxdepth 1 -type f -mtime "-$DAYS" -not -name '*.gz' 2>/dev/null | while IFS= read -r f; do
        tail -n 50000 "$f" >"$OUT/weblogs/$(echo "$f" | tr / _)" 2>/dev/null
    done
done
run crashes.txt sh -c "grep -hiE 'segfault|signal 11|SIGSEGV|core dumped|exited on signal' /var/log/syslog /var/log/messages /var/log/kern.log /var/log/php*-fpm*.log /var/log/php-fpm/*.log 2>/dev/null | tail -n 5000; command -v journalctl >/dev/null && journalctl -k --since '-$DAYS days' --no-pager 2>/dev/null | grep -iE 'segfault|general protection' | tail -n 2000"
step "Web logs and crash lines collected"

# Package
ARCHIVE="$OUT.tar.gz"
step "Packaging"
tar -czf "$ARCHIVE" -C "$BASE" "$(basename "$OUT")" 2>/dev/null
if [ -s "$ARCHIVE" ]; then
    rm -rf "$OUT"
    echo
    echo "Output : $ARCHIVE"
    echo "SHA256 : $(sha256sum "$ARCHIVE" | cut -d' ' -f1)"
    echo "Next   : getfile $ARCHIVE &"
else
    echo "Packaging failed. Files are in $OUT"
fi
