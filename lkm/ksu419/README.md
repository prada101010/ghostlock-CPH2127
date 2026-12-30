# ksu419 — clean SukiSU-Nova LKM for 4.19.152-perf+

From-scratch replacement for `lkm/sukisu/` (the 17-patch SukiSU-Nova v3.0.0
port that panicked on device). Same userspace ABI (`KSU_IOCTL_*`,
`KSU_INSTALL_MAGIC1/2`, `kln=`), different implementation.

## Why the old port panicked

`lkm/sukisu/compat/compat419.h:124-128` documents one observed panic: 4.19
stores `policydb.type_attr_map_array` in `flex_array`, while the 5.x headers
SukiSU targets use plain arrays. `flex_array_get()` on that table returned an
ebitmap's first field (NULL), and `ebitmap_init(NULL)` faulted. The old port
also called `kobject_del(&THIS_MODULE->mkobj.kobj)`, which 4.19 `free_module()`
cannot survive (`kernfs_find_ns()` panic), and registered 4.19 fsnotify marks
directly against `inode->i_fsnotify_marks`.

None of those mechanisms exist here.

## Design

- Only exported symbols from `lkm/kallsyms-ksymtab.txt` plus `kln=`-resolved
  pointers; every pointer is checked for NULL at its call site.
- No SELinux policy internals: root credentials get the `u:r:ksu:s0` SID (with
  `u:r:init:s0` fallback) through exported `security_secctx_to_secid()`.
- No `kobject_del()`, no fsnotify marks, no sys_call_table or `.text` patching.
- fd install uses the `sys_enter` tracepoint (`tracepoint_probe_register_prio`)
  plus `task_work_add()`; if unavailable, fd install is disabled cleanly.
- `hide_module=1` (default) unlinks the module from `module_mutex`-protected
  module list at init, hiding it from `/proc/modules`, `/proc/kallsyms`, and
  `/sys/module`. On `rmmod`, the list link is restored first; still prefer
  reboot over `rmmod` (matches the one-escalation-per-boot workflow).
- Manager appid is read from `/data/system/packages.list` for
  `com.sukisu.nova`; `ksud` installs its own root profile via
  `KSU_IOCTL_SET_APP_PROFILE`.

## Build

```sh
tar -xJf ../kheaders.tar.xz -C /data/user/0/ai.antigem/files/home/ghostlock/.tmp/ko-inspect/kheaders
bash build.sh
```

Produces `kernelsu-k419.ko` and runs `check-exports.sh` offline against the
device's `__ksymtab_*` dump. Verified locally with clang 21 / ld.lld 21:
all 45 undefined symbols resolve against the 11,770 device exports.

## Load

```
gl12 sukisu /path/to/kernelsu-k419.ko kln=0x<kallsyms_lookup_name> hide_module=1
sh tools/ksu-setup.sh
```

`tools/ksu-setup.sh` was updated to tolerate the hidden module.

## OPPO anti-root dialog (System Service_1.1.4.apk)

Decompiled with jadx and resources parsed from `resources.arsc`:

- `com.oplus.exsystemservice.b.b` (`OplusAntiRootDialogService`) publishes
  binder `anti_root_dialog` only when `/system_ext/bin/oplus_kevent` exists.
  `IAntiRootDialog.a(int uid)` (`onTransact` code 1) shows the dialog.
- `uid < 10000` -> `antiroot_force_reboot_prompt`, forced `PowerManager.reboot`
  after 15 s with reason `"Milicious app try to root devices"`.
  `uid >= 10000` -> `antiroot_normal_prompt` with "Restart now".
- Strings:
  - `antiroot_dialog_title`: "Security warning"
  - `antiroot_normal_prompt`: "A malicious app attempted to damage your phone system. We have stopped the app from doing this. We recommend restarting your phone and uninstalling the app."
  - `antiroot_force_reboot_prompt`: "A malicious app attempted to damage your phone system. We have stopped the app from doing this. For security purposes, your phone will restart in 15 seconds."
  - `antiroot_reboot_now`: "Restart now", `antiroot_neutral_choice`: "Got it"
- The APK contains no root scanner; the detector is the system-security side
  calling `displayDialog(uid)`. `oplus_kevent` strings in `boot.img`'s kernel
  are a netlink event interface (`oplus_kevent_fb`), not a root check.

Runtime behavior on the phone is unverified: no adb/root access was used.
