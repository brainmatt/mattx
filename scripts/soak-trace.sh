#!/bin/bash
#
# MattX - The Modern Single System Image (SSI) Cluster
# 
# Copyright (c) 2026 by Matthias Rechenburg
# All rights reserved.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#
# Commercial licensing options are available upon request.
#
# soak-trace.sh - capture side of the MattX soak test (run as root, on EVERY node)
#
#   soak-trace.sh start [OUTDIR]   arm ftrace (signals 6/11/32/33/7 + stack traces), follow dmesg
#   soak-trace.sh mark  "text"     write a marker line into the kernel log (and the trace buffer)
#   soak-trace.sh status [OUTDIR]  what is running, how many events so far
#   soak-trace.sh stop  [OUTDIR]   stop followers, disarm ftrace, snapshot /proc/mattx, make OUTDIR.tar.gz
#
# OUTDIR defaults to /tmp/mattx-soak-$(hostname). Everything is plain text:
#   dmesg.log     the kernel log, followed live (nothing is lost to the ring buffer)
#   ftrace.log    signal_generate (with kernel stack) + signal_deliver of SIGABRT, SIGSEGV, SIGBUS,
#                 SIGCANCEL (32), SIGSETXID (33), job control (SIGCONT 18, SIGSTOP 19, SIGTSTP 20, SIGTTIN 21, SIGTTOU 22); trace clock = boot (same base as dmesg time stamps)
#   proc-start/   /proc/mattx/* and /proc/mattx/version when the capture started
#   proc-stop/    the same when it was stopped, plus a /proc/<pid>/maps count if SOAK_PID is set
#
# Overrides (environment): TRACEFS, MATTX_PROC, SOAK_SIGS, SOAK_BUF_KB
set -u

TRACEFS=${TRACEFS:-}
if [ -z "$TRACEFS" ]; then
    for d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
        [ -d "$d/events" ] && TRACEFS=$d && break
    done
fi
MATTX_PROC=${MATTX_PROC:-/proc/mattx}
SIGS=${SOAK_SIGS:-"6 7 11 18 19 20 21 22 32 33"}   # SIGABRT SIGBUS SIGSEGV, SIGCONT SIGSTOP SIGTSTP SIGTTIN SIGTTOU (issue #87: who stops the Deputy?), SIGCANCEL SIGSETXID
BUF_KB=${SOAK_BUF_KB:-16384}             # per CPU, only matters if the reader stalls
CMD=${1:-}
OUT=${2:-/tmp/mattx-soak-$(hostname)}
SIGEV=$TRACEFS/events/signal/signal_generate
DELEV=$TRACEFS/events/signal/signal_deliver

die() { echo "soak-trace: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || [ -n "${SOAK_NOROOT:-}" ] || die "run as root"; }

filter_expr() {                          # "sig==6 || sig==11 || ..."
    local s e=""
    for s in $SIGS; do e="${e:+$e || }sig==$s"; done
    echo "$e"
}

snap_proc() {                            # $1 = target dir
    local f
    mkdir -p "$1"
    [ -d "$MATTX_PROC" ] || { echo "no $MATTX_PROC (module not loaded?)" > "$1/NO_MATTX"; return; }
    for f in version nodes remote guests stats migrations dsm; do
        [ -r "$MATTX_PROC/$f" ] && cat "$MATTX_PROC/$f" > "$1/$f" 2>&1
    done
    if [ -n "${SOAK_PID:-}" ] && [ -d "/proc/$SOAK_PID" ]; then
        wc -l < "/proc/$SOAK_PID/maps" > "$1/maps-lines-pid$SOAK_PID"
        ps -L -o pid,tid,stat,wchan:24,comm -p "$SOAK_PID" > "$1/threads-pid$SOAK_PID" 2>&1
        # issue #87: pending / blocked / caught signals and the job control state (pgrp, tpgid) of every thread
        for t in /proc/$SOAK_PID/task/*; do
            [ -d "$t" ] || continue
            { echo "== tid ${t##*/}"; grep -E '^(State|SigQ|SigPnd|ShdPnd|SigBlk|SigIgn|SigCgt)' "$t/status"; cat "$t/stat"; echo "wchan: $(cat "$t/wchan" 2>/dev/null)"; cat "$t/stack" 2>/dev/null; } >> "$1/signals-pid$SOAK_PID" 2>&1
        done
    fi
}

do_start() {
    need_root
    [ -n "$TRACEFS" ] || die "no tracefs (mount -t tracefs nodev /sys/kernel/tracing)"
    if [ -f "$OUT/followers.pid" ] && kill -0 "$(head -1 "$OUT/followers.pid")" 2>/dev/null; then
        die "already running (OUTDIR $OUT); run stop first"
    fi
    mkdir -p "$OUT"
    : > "$OUT/followers.pid"

    local expr; expr=$(filter_expr)
    echo "tracefs: $TRACEFS   filter: $expr" | tee "$OUT/README.txt"
    uname -a >> "$OUT/README.txt"

    # --- ftrace ---------------------------------------------------------------
    echo 0 > "$TRACEFS/tracing_on"
    echo > "$TRACEFS/trace"
    echo "$BUF_KB" > "$TRACEFS/buffer_size_kb" 2>/dev/null
    grep -q boot "$TRACEFS/trace_clock" && echo boot > "$TRACEFS/trace_clock"
    echo 0 > "$TRACEFS/options/stacktrace" 2>/dev/null   # no stack for every event: only the trigger below adds them

    # clean start: drop a trigger or filter of an earlier run
    echo '!stacktrace' > "$SIGEV/trigger" 2>/dev/null
    echo 0 > "$SIGEV/enable"; echo 0 > "$DELEV/enable"

    echo "$expr" > "$SIGEV/filter" || die "cannot set the signal_generate filter"
    echo "stacktrace if $expr" > "$SIGEV/trigger" || die "cannot set the stacktrace trigger"
    echo "$expr" > "$DELEV/filter" || die "cannot set the signal_deliver filter"
    echo 1 > "$SIGEV/enable"
    echo 1 > "$DELEV/enable"
    echo 1 > "$TRACEFS/tracing_on"

    # the readers: filtered events are rare, so the files stay small
    nohup cat "$TRACEFS/trace_pipe" > "$OUT/ftrace.log" 2>&1 &
    echo $! >> "$OUT/followers.pid"
    if command -v stdbuf >/dev/null; then
        nohup stdbuf -oL dmesg -w > "$OUT/dmesg.log" 2>&1 &
    else
        nohup dmesg -w > "$OUT/dmesg.log" 2>&1 &
    fi
    echo $! >> "$OUT/followers.pid"

    snap_proc "$OUT/proc-start"
    do_mark "SOAK: capture started on $(hostname) (out $OUT)"
    echo "armed: ftrace.log + dmesg.log in $OUT"
}

do_mark() {
    local m="${1:-mark}"
    echo "$m" > /dev/kmsg 2>/dev/null
    [ -n "$TRACEFS" ] && [ -w "$TRACEFS/trace_marker" ] && echo "$m" > "$TRACEFS/trace_marker" 2>/dev/null
    return 0
}

do_status() {
    local p alive=0
    [ -f "$OUT/followers.pid" ] || { echo "not started (no $OUT/followers.pid)"; return 1; }
    for p in $(cat "$OUT/followers.pid"); do kill -0 "$p" 2>/dev/null && alive=$((alive+1)); done
    echo "followers alive: $alive/2   out: $OUT"
    echo "dmesg.log:  $(wc -l < "$OUT/dmesg.log" 2>/dev/null) lines"
    echo "ftrace.log: $(grep -c 'signal_generate' "$OUT/ftrace.log" 2>/dev/null) signal_generate, $(grep -c 'signal_deliver' "$OUT/ftrace.log" 2>/dev/null) signal_deliver"
    [ "$alive" = 2 ]
}

do_stop() {
    need_root
    [ -f "$OUT/followers.pid" ] || die "not started (no $OUT/followers.pid)"
    do_mark "SOAK: capture stopping on $(hostname)"
    sleep 1                                  # let the followers drain
    local p
    for p in $(cat "$OUT/followers.pid"); do kill "$p" 2>/dev/null; done
    sleep 0.3
    echo 0 > "$TRACEFS/tracing_on"
    echo '!stacktrace' > "$SIGEV/trigger" 2>/dev/null
    echo 0 > "$SIGEV/enable"; echo 0 > "$DELEV/enable"
    echo > "$SIGEV/filter" 2>/dev/null; echo > "$DELEV/filter" 2>/dev/null
    snap_proc "$OUT/proc-stop"
    dmesg > "$OUT/dmesg-full-at-stop.log" 2>&1       # whatever the ring buffer still has
    rm -f "$OUT/followers.pid"
    local tarball="$OUT.tar.gz"
    tar -C "$(dirname "$OUT")" -czf "$tarball" "$(basename "$OUT")" && echo "collected: $tarball"
    echo "signal events: $(grep -c 'signal_generate' "$OUT/ftrace.log") generate, $(grep -c 'signal_deliver' "$OUT/ftrace.log") deliver"
}

case "$CMD" in
    start)  do_start ;;
    mark)   do_mark "${2:-mark}" ;;
    status) do_status ;;
    stop)   do_stop ;;
    *)      sed -n 2,16p "$0"; exit 1 ;;
esac
