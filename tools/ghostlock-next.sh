#!/system/bin/sh
# Automatically run live by the root child after root acquisition.
echo "=== ghostlock next step $(date) uid=$(id -u) ==="

# Record kernel messages BEFORE insmod and sync every second, so the error
# survives even if insmod itself panics the kernel.
LIVE=/data/local/tmp/ghostlock_insmod_live.log
: > "$LIVE"
( dmesg -w >> "$LIVE" 2>/dev/null || cat /dev/kmsg >> "$LIVE" 2>/dev/null ) &
KLOG_PID=$!
( while :; do sync; sleep 1; done ) &
SYNC_PID=$!

OLD_KPTR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
if [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
KLN=$(awk '$3 == "kallsyms_lookup_name" && $1 != "0000000000000000" { print "0x" $1; exit }' /proc/kallsyms)
if [ -n "$OLD_KPTR" ] && [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo "$OLD_KPTR" > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
echo "[*] kptr_restrict=$OLD_KPTR kln=$KLN"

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
    kill "$KLOG_PID" "$SYNC_PID" 2>/dev/null
    sync
    exit 1
  fi
  echo "[*] insmod /data/local/tmp/kernelsu-k419.ko kln=$KLN hide_module=0"
  insmod /data/local/tmp/kernelsu-k419.ko kln="$KLN" hide_module=0
  rc=$?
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
kill "$KLOG_PID" "$SYNC_PID" 2>/dev/null

{
  echo "=== RESULT rc=$rc $(date) ==="
  echo "--- full dmesg tail ---"
  dmesg 2>/dev/null | tail -80
  echo "--- filtered kmsg ---"
  grep -iE 'ksu419|kernelsu|insmod|vermagic|Unknown symbol|disagrees|invalid module|Required key|panic|oops|Unable to handle|BUG:' "$LIVE" 2>/dev/null | tail -40
} > /data/local/tmp/ghostlock_insmod.log 2>&1
sync

sh /data/local/tmp/ksu-setup.sh
echo "[*] ksu-setup rc=$?"
sleep 1
echo "[*] ksu419 diag:"
for f in status mgr_uid ev_reboot ev_setuid ev_exec fd_installed fd_skipped ioctl_count ioctl_last_nr ioctl_last_uid ioctl_last_pid grant_ok grant_err; do
  echo "    $f=$(cat /sys/module/kernelsu/parameters/$f 2>/dev/null)"
done
