#!/system/bin/sh
# Automatically run live by the root child after root acquisition.
echo "=== ghostlock next step $(date) uid=$(id -u) ==="

TMP=/data/local/tmp
LIVE=$TMP/ghostlock_insmod_live.log
NEXTLOG=$TMP/ghostlock_next.log
PREV=$TMP/ramoops_prev.txt
DIAG=$TMP/ksu419_diag.txt

# First thing: preserve the previous boot's pstore console trace (the panic
# backtrace) before loading anything new.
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
sync
echo "[*] previous pstore saved: $PREV ($(wc -c < "$PREV" 2>/dev/null) bytes)"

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
    for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err; do
      echo "  $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
    done
    echo "--- modules ---"
    grep -E 'kernelsu|ksu' /proc/modules 2>/dev/null || echo "(none)"
    echo "--- filtered kmsg ---"
    grep -iE 'ksu419|kernelsu|ghostlock:|panic|Oops|Unable to handle|BUG:|Call trace|Internal error' "$LIVE" 2>/dev/null | tail -120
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
for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err; do
  echo "    $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
done

echo "[*] settling 15s for manager/ksud (logs stay live)..."
sleep 15
kmark "settle done"
mark "[*] settle done $(date)"
dump_diag after_settle

echo "[*] ksu419 diag (final):"
for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err; do
  echo "    $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
done

logcat -d -v time -t 1000 2>/dev/null | grep -iE 'sukisu|kernelsu|ksu|KsuCli|ksud|driver fd|grant_root|Magica|Natives' | tail -250 > /data/local/tmp/ghostlock_logcat.txt 2>&1
sync
cat "$DIAG" >> "$NEXTLOG" 2>/dev/null
mark "[*] saved: $LIVE $NEXTLOG $DIAG $PREV /data/local/tmp/ghostlock_logcat.txt"
kmark "next.sh done"

kill "$KLOG_PID" "$SYNC_PID" 2>/dev/null
wait 2>/dev/null
exit 0
