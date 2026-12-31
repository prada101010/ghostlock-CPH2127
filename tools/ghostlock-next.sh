#!/system/bin/sh
# Automatically run live by the root child after root acquisition.
echo "=== ghostlock next step $(date) uid=$(id -u) ==="

TMP=/data/local/tmp
LIVE=$TMP/ghostlock_insmod_live.log
NEXTLOG=$TMP/ghostlock_next.log
PREV=$TMP/ramoops_prev.txt
TRACE=$TMP/ksu419_trace.txt
TRACEPREV=$TMP/ksu419_trace_prev.txt
ROOTDIAG=$TMP/ksu419_rootdiag.txt
DIAG=$TMP/ksu419_diag.txt

# First thing: preserve the previous boot's pstore console trace and the
# previous kernel-panic trace file before loading anything new.
{
  echo "=== previous-boot pstore $(date) uptime=$(cat /proc/uptime 2>/dev/null) ==="
  ls -la /sys/fs/pstore 2>&1
  for f in /sys/fs/pstore/*; do
    [ -f "$f" ] || continue
    echo "--- $f ---"
    cat "$f" 2>&1
  done
  if [ -r /proc/last_kmsg ]; then
    echo "--- /proc/last_kmsg ---"
    cat /proc/last_kmsg 2>&1
  fi
} > "$PREV" 2>&1
if [ -s "$TRACE" ]; then
  cp "$TRACE" "$TRACEPREV" 2>/dev/null
fi
sync
echo "[*] previous pstore saved: $PREV ($(wc -c < "$PREV" 2>/dev/null) bytes)"
echo "[*] previous ksu419 trace saved: $TRACEPREV ($(wc -c < "$TRACEPREV" 2>/dev/null) bytes)"

# Root-only preflight: panic/pstore/ramoops configuration and crash leftovers.
{
  echo "=== root preflight $(date) uptime=$(cat /proc/uptime 2>/dev/null) ==="
  echo "--- cmdline ---"
  cat /proc/cmdline 2>&1
  echo "--- panic sysctls ---"
  for f in panic panic_on_oops panic_on_warn panic_on_rcu_stall panic_print dmesg_restrict kptr_restrict; do
    printf '%s=' "/proc/sys/kernel/$f"
    cat "/proc/sys/kernel/$f" 2>&1
  done
  echo "--- ramoops params ---"
  for f in /sys/module/ramoops/parameters/*; do
    [ -e "$f" ] || continue
    printf '%s=' "$(basename "$f")"
    cat "$f" 2>&1
  done
  echo "--- device-tree ramoops ---"
  for d in /proc/device-tree/reserved-memory/ramoops*; do
    [ -d "$d" ] || continue
    echo "NODE $d"
    for f in "$d"/*; do
      printf '  %s=' "$(basename "$f")"
      od -An -tx1 "$f" 2>&1 | tr -d '\n'
      echo
    done
  done
  echo "--- pstore now ---"
  ls -la /sys/fs/pstore 2>&1
  echo "--- last_kmsg ---"
  ls -la /proc/last_kmsg 2>&1
  [ -r /proc/last_kmsg ] && head -c 8192 /proc/last_kmsg 2>&1
  echo "--- dmesg ramoops/pstore/panic ---"
  dmesg 2>/dev/null | grep -iE 'ramoops|pstore|panic|kmsg_dump|watchdog|slub|BUG:' | tail -100
  echo "--- dropbox recent ---"
  ls -lat /data/system/dropbox 2>&1 | head -80
  echo "--- previous trace file ---"
  [ -f "$TRACEPREV" ] && cat "$TRACEPREV" 2>&1
  echo "--- ksu dirs ---"
  ls -la /data/adb 2>&1
  ls -la /data/adb/ksu 2>&1
  find /data/adb/ksu -maxdepth 3 -type f 2>/dev/null | head -60
} > "$ROOTDIAG" 2>&1
chmod 666 "$ROOTDIAG" 2>/dev/null
sync
echo "[*] root preflight saved: $ROOTDIAG ($(wc -c < "$ROOTDIAG" 2>/dev/null) bytes)"

: > "$NEXTLOG"
: > "$DIAG"
: > "$LIVE"
mark() { echo "$*" >> "$NEXTLOG"; echo "$*"; }
kmark() { echo "ghostlock: $*" > /dev/kmsg 2>/dev/null; }

# Keep a real-time kernel log capture alive across insmod, ksu-setup.sh and
# manager startup.  cat /dev/kmsg issues one write(2) per record (no stdio
# buffering) and the sync loop flushes it to /data so the last panic lines
# survive a reboot.
if [ -r /dev/kmsg ]; then
  cat /dev/kmsg >> "$LIVE" 2>/dev/null &
else
  dmesg -w >> "$LIVE" 2>/dev/null &
fi
KLOG_PID=$!
( while :; do sync; sleep 0.5; done ) &
SYNC_PID=$!
kmark "next.sh start"
mark "[*] klog pid=$KLOG_PID sync pid=$SYNC_PID live=$LIVE"

dump_diag() {
  stage=$1
  {
    echo "=== diag $stage $(date) uptime=$(cat /proc/uptime 2>/dev/null) ==="
    echo "--- ksu419 params ---"
    for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err su_lookup su_exec su_exec_ok su_exec_fail su_grant_err su_last_uid su_last_id prof_set_calls prof_set_ok prof_set_err prof_get_calls prof_get_err prof_count prof_set_last_ret prof_set_last_ver prof_set_last_uid prof_set_last_allow; do
      echo "  $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
    done
    echo "  /dev/su=$(ls -l /dev/su 2>/dev/null || echo missing)"
    echo "  prof_set_last_key=$(cat /sys/module/kernelsu/parameters/prof_set_last_key 2>/dev/null)"
    echo "--- modules ---"
    grep -E 'kernelsu|ksu' /proc/modules 2>/dev/null || echo "(none)"
    echo "--- filtered kmsg ---"
    grep -iE 'ksu419|kernelsu|ghostlock:|panic|Oops|Unable to handle|BUG:|Call trace|Internal error' "$LIVE" 2>/dev/null | tail -120
    echo "--- ksu419 trace (runtime dump) ---"
    if [ -w /sys/module/kernelsu/parameters/dump_trace ]; then
      echo 1 > /sys/module/kernelsu/parameters/dump_trace 2>/dev/null
      tail -200 "$TRACE" 2>/dev/null
    else
      echo "(dump_trace param not present)"
    fi
  } >> "$DIAG" 2>&1
  sync
}

OLD_KPTR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
if [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
KLN=$(awk '$3 == "kallsyms_lookup_name" && $1 != "0000000000000000" { print "0x" $1; exit }' /proc/kallsyms)
if [ -n "$OLD_KPTR" ] && [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo "$OLD_KPTR" > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
mark "[*] kptr_restrict=$OLD_KPTR kln=$KLN"

SIG=/sys/module/module/parameters/sig_enforce
if [ -w "$SIG" ]; then
  echo N > "$SIG" 2>/dev/null
fi
echo "[*] sig_enforce=$(cat "$SIG" 2>/dev/null || echo unreadable)"

if [ -d /sys/module/kernelsu ]; then
  echo "[*] kernelsu present -> rmmod for fresh build"
  rmmod kernelsu 2>&1
  echo "[*] rmmod rc=$?"
fi
if [ ! -d /sys/module/kernelsu ]; then
  if [ -z "$KLN" ]; then
    echo "[!] kallsyms_lookup_name address not visible even as root"
    mark "[!] abort: no kallsyms_lookup_name"
    kill "$KLOG_PID" "$SYNC_PID" 2>/dev/null
    sync
    exit 1
  fi
  mark "[*] insmod /data/local/tmp/kernelsu-k419.ko kln=$KLN hide_module=0"
  kmark "insmod begin"
  insmod /data/local/tmp/kernelsu-k419.ko kln="$KLN" hide_module=0
  rc=$?
  kmark "insmod done rc=$rc"
  echo "[*] insmod rc=$rc"
else
  echo "[!] /sys/module/kernelsu still present after rmmod"
  rc=1
fi
echo "[*] status: $(cat /data/local/tmp/ksu419_status 2>/dev/null || echo none)"
echo "[*] sysfs: status=$(cat /sys/module/kernelsu/parameters/status 2>/dev/null || echo none) mgr_uid=$(cat /sys/module/kernelsu/parameters/mgr_uid 2>/dev/null || echo none)"

echo "[*] dmesg tail:"
dmesg 2>/dev/null | tail -80
sync
dump_diag after_insmod

{
  echo "=== RESULT rc=$rc $(date) ==="
  echo "--- full dmesg tail ---"
  dmesg 2>/dev/null | tail -80
  echo "--- filtered kmsg ---"
  grep -iE 'ksu419|kernelsu|insmod|vermagic|Unknown symbol|disagrees|invalid module|Required key|panic|oops|Unable to handle|BUG:' "$LIVE" 2>/dev/null | tail -40
} > /data/local/tmp/ghostlock_insmod.log 2>&1
sync

mark "[*] running ksu-setup.sh (klog stays live in $LIVE) $(date)"
kmark "ksu-setup begin"
sh /data/local/tmp/ksu-setup.sh
SETUP_RC=$?
kmark "ksu-setup done rc=$SETUP_RC"
mark "[*] ksu-setup rc=$SETUP_RC $(date)"
dump_diag after_setup

echo "[*] ksu419 diag (after setup):"
for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err su_lookup su_exec su_exec_ok su_exec_fail su_grant_err su_last_uid su_last_id prof_set_calls prof_set_ok prof_set_err prof_get_calls prof_get_err prof_count prof_set_last_ret prof_set_last_ver prof_set_last_uid prof_set_last_allow; do
  echo "    $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
done

echo "[*] settling 15s for manager/ksud (logs stay live)..."
sleep 15
kmark "settle done"
mark "[*] settle done $(date)"
dump_diag after_settle

echo "[*] ksu419 diag (final):"
for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err su_lookup su_exec su_exec_ok su_exec_fail su_grant_err su_last_uid su_last_id prof_set_calls prof_set_ok prof_set_err prof_get_calls prof_get_err prof_count prof_set_last_ret prof_set_last_ver prof_set_last_uid prof_set_last_allow; do
  echo "    $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
done

logcat -d -v time -t 1000 2>/dev/null | grep -iE 'sukisu|kernelsu|ksu|KsuCli|ksud|driver fd|grant_root|Magica|Natives' | tail -250 > /data/local/tmp/ghostlock_logcat.txt 2>&1
sync
cat "$DIAG" >> "$NEXTLOG" 2>/dev/null
mark "[*] saved: $LIVE $NEXTLOG $DIAG $PREV $ROOTDIAG $TRACE $TRACEPREV /data/local/tmp/ghostlock_logcat.txt"
kmark "next.sh done"

kill "$KLOG_PID" "$SYNC_PID" 2>/dev/null
wait 2>/dev/null
exit 0
