#!/bin/bash
# soak-pingpong.sh - migrate / recall one process again and again with random waits (run as root on the HOME node)
#
#   soak-pingpong.sh -p PID -n NODE_ID [options]
#
#   -p PID       the process to ping-pong (the Mother / main PID of the worker, as in "migrate PID NODE")
#   -n NODE_ID   target node id (as in /proc/mattx/nodes)
#   -r ROUNDS    round trips (forward + back); default 200
#   -m SEC       minimum wait, default 2        -M SEC   maximum wait, default 20   (random, 0.1 s steps)
#   -c PERCENT   chance per wait of a "flip": 0.2-1.0 s instead (races), default 10
#   -t SEC       timeout for one migration to complete, default 240
#   -o OUTDIR    results, default /tmp/mattx-soak-<date>-<pid>
#   -P USER@HOST optional peer (the target node): capture is armed/stopped there over ssh and
#                its logs are fetched at the end. Needs key login; sudo -n if USER is not root.
#   -s SEED      random seed (the same seed gives the same wait sequence)
#   -K           keep going after an anomaly (default: stop at the first one, collect, exit 2)
#   -T           no ftrace/dmesg capture here (only the loop and its checks)
#
# Per round (CSV: OUTDIR/rounds.csv): forward time, wait on the remote node, recall time, wait at home,
# VMA lines (item "stub mappings pile up"), thread count, RSS. After every step the script looks at
#   - /proc/mattx/remote (did the migration / recall complete? did the process end remotely?)
#   - the new dmesg lines here (and on the peer): BUG, Oops, WARNING, Call Trace, REFUSED, FATAL ...
#   - the new ftrace events: SIGABRT / SIGBUS / SIGSEGV generated anywhere (SIGCANCEL 32/33 are only counted)
#   - threads of the process stuck in state T after a recall (the 0046a residual check)
# Ctrl-C ends cleanly (capture stopped, tarball made). Exit codes: 0 all rounds ok, 2 anomaly, 3 usage/setup.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
TRACE=${SOAK_TRACE_SCRIPT:-$HERE/soak-trace.sh}
MATTX_PROC=${MATTX_PROC:-/proc/mattx}
BAD_RE=${SOAK_BAD_RE:-'BUG:|Oops|general protection|WARNING:|Call Trace:|REFUSED|FATAL|segfault at|blocked for more than|soft lockup|rcu.*stall|unable to handle|Kernel panic'}
NOISE_RE=${SOAK_NOISE_RE:-'netlink message: -5|SOAK: '}   # our own markers/ANOMALY lines are not findings

PID=; NODE=; ROUNDS=200; MINW=2; MAXW=20; CHAOS=10; TMO=240; OUT=; PEER=; SEED=; STOP_ON_ANOM=1; NOTRACE=0
usage() { sed -n 2,28p "$0"; exit 3; }
while getopts "p:n:r:m:M:c:t:o:P:s:KTh" o; do
    case $o in
        p) PID=$OPTARG;; n) NODE=$OPTARG;; r) ROUNDS=$OPTARG;; m) MINW=$OPTARG;; M) MAXW=$OPTARG;;
        c) CHAOS=$OPTARG;; t) TMO=$OPTARG;; o) OUT=$OPTARG;; P) PEER=$OPTARG;; s) SEED=$OPTARG;;
        K) STOP_ON_ANOM=0;; T) NOTRACE=1;; *) usage;;
    esac
done
[ -n "$PID" ] && [ -n "$NODE" ] || usage
[ "$(id -u)" = 0 ] || [ -n "${SOAK_NOROOT:-}" ] || { echo "run as root" >&2; exit 3; }
[ -w "$MATTX_PROC/admin" ] || { echo "no $MATTX_PROC/admin (module loaded?)" >&2; exit 3; }
[ -d "/proc/$PID" ] || { echo "PID $PID does not exist" >&2; exit 3; }
[ -z "$SEED" ] || RANDOM=$SEED
OUT=${OUT:-/tmp/mattx-soak-$(date +%Y%m%d-%H%M%S)-pid$PID}
mkdir -p "$OUT"
HOMEDIR=$OUT/home
PEERDIR_REMOTE=/tmp/mattx-soak-peer
LOG=$OUT/soak.log
CSV=$OUT/rounds.csv
echo "round,fwd_s,remote_wait_s,back_s,home_wait_s,vma_lines,threads,rss_kb,sig_6_7_11,sig_32_33" > "$CSV"
ANOMALIES=0

now()  { date +%s.%N; }
el()   { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.2f", b-a}'; }
say()  { local m; m="$(date +%H:%M:%S) $*"; echo "$m" | tee -a "$LOG"; }
mark() {
    [ "$NOTRACE" = 1 ] || SOAK_NOROOT=1 "$TRACE" mark "SOAK: $*" >/dev/null 2>&1
    [ -n "$PEER" ] && peer_run "$PEERDIR_REMOTE/soak-trace.sh mark \"SOAK: $*\"" >/dev/null 2>&1
    return 0
}

# --- peer helpers ---------------------------------------------------------------
SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=auto -o ControlPath=/tmp/soak-ssh-%r@%h:%p -o ControlPersist=600"
peer_run() {
    local sudo=""
    case $PEER in root@*) ;; *) sudo="sudo -n " ;; esac
    # the command travels on stdin: no quoting games with the remote shell
    # shellcheck disable=SC2086
    ssh $SSH_OPTS "$PEER" "${sudo}bash -s" <<< "$1"
}
peer_off=0
peer_scan() {   # new suspicious lines of the peer's dmesg.log -> stdout; sets $peer_off (call it WITHOUT a subshell)
    local out sz
    out=$(peer_run "f=$PEERDIR_REMOTE/dmesg.log; tail -c +$((peer_off+1)) \$f | grep -E \"$BAD_RE\" | grep -vE \"$NOISE_RE\"; echo @@SIZE@@\$(stat -c %s \$f)" 2>/dev/null) || return 0
    sz=$(printf '%s\n' "$out" | sed -n 's/^@@SIZE@@//p' | tail -1)
    [ -n "$sz" ] && peer_off=$sz
    printf '%s\n' "$out" | grep -v '^@@SIZE@@'
    return 0
}

# --- home scans --------------------------------------------------------------------
home_off=0; ft_off=0; sig_bad=0; sig_cancel=0
complete_lines() {  # trim $OUT/.chunk to its last complete line, print the number of bytes kept (a half line is read next time)
    local n part
    n=$(wc -c < "$OUT/.chunk")
    if [ "$n" -gt 0 ] && [ "$(tail -c1 "$OUT/.chunk" | od -An -c | tr -d ' ')" != '\n' ]; then
        part=$(tail -n1 "$OUT/.chunk" | wc -c)          # the unfinished last line
        n=$((n-part))
        head -c "$n" "$OUT/.chunk" > "$OUT/.chunk2" && mv "$OUT/.chunk2" "$OUT/.chunk"
    fi
    echo "$n"
}
home_scan() {   # new suspicious dmesg lines on this node (the offset advances by the bytes really read)
    local f=$HOMEDIR/dmesg.log n
    [ -f "$f" ] || return 0
    tail -c +$((home_off+1)) "$f" > "$OUT/.chunk"
    n=$(complete_lines); home_off=$((home_off+n))
    grep -E "$BAD_RE" "$OUT/.chunk" | grep -vE "$NOISE_RE"
    return 0
}
ftrace_scan() { # counts new signal events, prints the dangerous ones
    local f=$HOMEDIR/ftrace.log n
    [ -f "$f" ] || return 0
    tail -c +$((ft_off+1)) "$f" > "$OUT/.chunk"
    n=$(complete_lines); ft_off=$((ft_off+n))
    grep -E 'signal_generate.*sig=(6|7|11) ' "$OUT/.chunk"
    sig_bad=$((sig_bad + $(grep -cE 'signal_generate.*sig=(6|7|11) ' "$OUT/.chunk")))
    sig_cancel=$((sig_cancel + $(grep -cE 'signal_generate.*sig=(32|33) ' "$OUT/.chunk")))
    return 0
}

anomaly() {
    ANOMALIES=$((ANOMALIES+1))
    say "ANOMALY: $*"
    mark "ANOMALY round ${ROUND:-0}: $*"
}

scan_all() {   # $1 = where (text for the log); returns 1 if something bad was seen
    local bad=0 l tmp="$OUT/.scan"
    home_scan > "$tmp"                                  # redirects, not $( ): the offsets must survive
    while IFS= read -r l; do [ -n "$l" ] && { anomaly "$1: kernel log (home): $l"; bad=1; }; done < "$tmp"
    ftrace_scan > "$tmp"
    while IFS= read -r l; do [ -n "$l" ] && { anomaly "$1: signal event: $l"; bad=1; }; done < "$tmp"
    if [ -n "$PEER" ]; then
        peer_scan > "$tmp"
        while IFS= read -r l; do [ -n "$l" ] && { anomaly "$1: kernel log (peer): $l"; bad=1; }; done < "$tmp"
    fi
    return $bad
}

# --- migration helpers ---------------------------------------------------------------
is_remote() { grep -q "^$PID:" "$MATTX_PROC/remote" 2>/dev/null; }
WAIT_RES=
wait_state() {  # $1 = remote|home: polls until the process is there / gone. Result in $WAIT_RES (seconds, or dead|timeout|anomaly)
    local want=$1 t0 t lastscan
    t0=$(now); lastscan=$t0
    while :; do
        if [ "$want" = remote ]; then is_remote && break; else is_remote || break; fi
        [ -d "/proc/$PID" ] || { WAIT_RES=dead; return 1; }
        t=$(now)
        if awk -v a="$t0" -v b="$t" -v m="$TMO" 'BEGIN{exit !(b-a>m)}'; then WAIT_RES=timeout; return 1; fi
        # while we wait: look at the logs every 5 s, a BUG / Oops must not cost us the whole timeout
        if awk -v a="$lastscan" -v b="$t" 'BEGIN{exit !(b-a>=5)}'; then
            lastscan=$t
            if ! scan_all "waiting for $want"; then
                [ "$STOP_ON_ANOM" = 1 ] && { WAIT_RES=anomaly; return 1; }
            fi
        fi
        sleep 0.2
    done
    WAIT_RES=$(el "$t0" "$(now)")
}
stuck_threads() {  # threads of PID in T / t state
    local s n=0
    for s in /proc/$PID/task/*/stat; do
        [ -r "$s" ] || continue
        case $(awk '{print $3}' "$s" 2>/dev/null) in T|t) n=$((n+1));; esac
    done
    echo $n
}
rnd_wait() {  # random seconds in [MINW, MAXW] with 0.1 s steps; CHAOS percent of the time a short flip
    local lo=$((MINW*10)) hi=$((MAXW*10)) r
    if [ $((RANDOM % 100)) -lt "$CHAOS" ]; then lo=2; hi=10; fi
    [ $hi -lt $lo ] && hi=$lo
    r=$(( lo + ( (RANDOM*32768 + RANDOM) % (hi-lo+1) ) ))
    awk -v r="$r" 'BEGIN{printf "%.1f", r/10}'
}

# --- capture ------------------------------------------------------------------------------
collect() {
    say "collecting ..."
    if [ "$NOTRACE" != 1 ]; then
        SOAK_PID=$PID SOAK_NOROOT=1 "$TRACE" stop "$HOMEDIR" 2>&1 | tee -a "$LOG"
    fi
    if [ -n "$PEER" ]; then
        peer_run "$PEERDIR_REMOTE/soak-trace.sh stop $PEERDIR_REMOTE" 2>&1 | tee -a "$LOG"
        # shellcheck disable=SC2086
        scp $SSH_OPTS "$PEER:$PEERDIR_REMOTE.tar.gz" "$OUT/peer.tar.gz" >/dev/null 2>&1 \
            && say "peer logs: $OUT/peer.tar.gz" || say "WARNING: could not fetch the peer tarball ($PEERDIR_REMOTE.tar.gz on $PEER)"
    fi
    say "stats at the end:"; cat "$MATTX_PROC/stats" 2>/dev/null | tee -a "$LOG"
    tar -C "$(dirname "$OUT")" -czf "$OUT.tar.gz" "$(basename "$OUT")" 2>/dev/null && say "ALL IN ONE: $OUT.tar.gz"
}
finish() {
    trap - INT TERM
    say "stopping after round ${ROUND:-0}: $ANOMALIES anomalies, signals 6/7/11: $sig_bad, 32/33: $sig_cancel"
    if is_remote; then
        if [ "$ANOMALIES" = 0 ]; then
            say "PID $PID is still remote: recalling it before the end"
            echo "migrate $PID home" > "$MATTX_PROC/admin"
            wait_state home
        else
            say "PID $PID is still remote and LEFT THERE for inspection (recall: echo \"migrate $PID home\" > $MATTX_PROC/admin)"
        fi
    fi
    collect
    [ "$ANOMALIES" = 0 ] && exit 0 || exit 2
}
trap 'say "interrupted"; finish' INT TERM

# --- go -------------------------------------------------------------------------------------
say "soak: PID $PID <-> node $NODE, $ROUNDS round trips, waits ${MINW}-${MAXW} s, flips ${CHAOS}%, seed ${SEED:-none}, out $OUT"
say "workload: $(tr '\0' ' ' < /proc/$PID/cmdline | cut -c1-150)"
if [ "$NOTRACE" != 1 ]; then
    SOAK_PID=$PID SOAK_NOROOT=1 "$TRACE" start "$HOMEDIR" 2>&1 | tee -a "$LOG" || { say "capture did not start"; exit 3; }
fi
if [ -n "$PEER" ]; then
    # shellcheck disable=SC2086
    scp $SSH_OPTS "$TRACE" "$PEER:/tmp/soak-trace.sh" >/dev/null 2>&1 || { say "cannot reach the peer $PEER"; exit 3; }
    peer_run "mkdir -p $PEERDIR_REMOTE && cp /tmp/soak-trace.sh $PEERDIR_REMOTE/ && chmod +x $PEERDIR_REMOTE/soak-trace.sh && $PEERDIR_REMOTE/soak-trace.sh start $PEERDIR_REMOTE" 2>&1 | tee -a "$LOG"
    peer_off=$(peer_run "stat -c %s $PEERDIR_REMOTE/dmesg.log" 2>/dev/null || echo 0)
fi
[ -f "$HOMEDIR/dmesg.log" ] && home_off=$(stat -c %s "$HOMEDIR/dmesg.log")
[ -f "$HOMEDIR/ftrace.log" ] && ft_off=$(stat -c %s "$HOMEDIR/ftrace.log")

for ROUND in $(seq 1 "$ROUNDS"); do
    [ -d "/proc/$PID" ] || { anomaly "PID $PID is gone before round $ROUND"; break; }
    if is_remote; then anomaly "PID $PID is still remote at the start of round $ROUND"; break; fi

    # forward
    mark "round $ROUND forward: migrate $PID $NODE"
    t0=$(now)
    echo "migrate $PID $NODE" > "$MATTX_PROC/admin"
    wait_state remote; rc=$?; r=$WAIT_RES
    if [ $rc -ne 0 ]; then
        anomaly "round $ROUND: forward migration $r (PID $PID)"
        scan_all "round $ROUND forward"
        [ "$STOP_ON_ANOM" = 1 ] && break
        continue
    fi
    fwd=$r
    say "round $ROUND/$ROUNDS forward done in ${fwd}s"
    w1=$(rnd_wait)
    # watch during the stay: the process may end remotely, signals may fly
    slept=0
    while awk -v s="$slept" -v w="$w1" 'BEGIN{exit !(s<w)}'; do
        sleep 0.5; slept=$(awk -v s="$slept" 'BEGIN{print s+0.5}')
        is_remote || { anomaly "round $ROUND: PID $PID left the remote list by itself (ended remotely?)"; break 2; }
    done
    scan_all "round $ROUND remote" || { [ "$STOP_ON_ANOM" = 1 ] && break; }

    # back
    mark "round $ROUND back: migrate $PID home (after ${w1}s remote)"
    echo "migrate $PID home" > "$MATTX_PROC/admin"
    wait_state home; rc=$?; r=$WAIT_RES
    if [ $rc -ne 0 ]; then
        anomaly "round $ROUND: recall $r (PID $PID, ${w1}s on the remote node)"
        scan_all "round $ROUND back"
        [ "$STOP_ON_ANOM" = 1 ] && break
        continue
    fi
    back=$r
    sleep 1   # let the threads thaw
    st=$(stuck_threads)
    if [ "$st" != 0 ]; then
        sleep 5; st=$(stuck_threads)
        [ "$st" != 0 ] && { anomaly "round $ROUND: $st thread(s) of $PID still in state T 6 s after the recall"; [ "$STOP_ON_ANOM" = 1 ] && break; }
    fi
    say "round $ROUND/$ROUNDS back done in ${back}s (remote stay ${w1}s)"
    w2=$(rnd_wait)
    sleep "$w2"
    [ -d "/proc/$PID" ] || { anomaly "round $ROUND: PID $PID died at home (during the ${w2}s wait)"; scan_all "round $ROUND home"; break; }
    scan_all "round $ROUND home" || { [ "$STOP_ON_ANOM" = 1 ] && break; }

    vma=$(wc -l < "/proc/$PID/maps" 2>/dev/null || echo -1)
    thr=$(grep -m1 '^Threads:' "/proc/$PID/status" 2>/dev/null | awk '{print $2}')
    rss=$(grep -m1 '^VmRSS:' "/proc/$PID/status" 2>/dev/null | awk '{print $2}')
    echo "$ROUND,$fwd,$w1,$back,$w2,$vma,${thr:-0},${rss:-0},$sig_bad,$sig_cancel" >> "$CSV"
    say "round $ROUND/$ROUNDS ok: maps $vma lines, $thr threads, RSS ${rss} kB, home wait ${w2}s"
done
finish
