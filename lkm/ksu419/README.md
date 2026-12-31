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
  `u:r:system_app:s0` fallback) through exported `security_secctx_to_secid()`.
  Falling back to `u:r:init:s0` is wrong on OPPO: its policy transitions
  `init` to `oppo_shell` on `shell_exec`, and `oppo_shell` cannot find the
  `package`/`display` services needed by libsu's root service. `system_app`
  also has `ctl_default_prop:property_service set`, so `ksud` soft-reboot's
  `stop`/`start` control properties pass the legacy `ctl.<service>` check
  (the old `shell` fallback was denied there).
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
- `GRANT_ROOT` prepares the new credentials in the ioctl handler but commits
  them from task_work on return to user mode. OPPO's syscall wrapper compares
  uid/euid/fsuid before and after every non-set*id syscall and kills the caller
  when they change, so deferring `commit_creds()` past that check avoids both
  the kill and the ColorOS anti-root event.
- The same task_work callback detaches the caller's inherited seccomp filter
  (`put_seccomp_filter` via `kln=`) after `commit_creds()`, matching upstream
  KernelSU's root escape. Without this, root processes spawned from the manager
  inherit the app's zygote filter and die with `SIGSYS` (e.g. `setgid` in
  `RootServerMain`).
- sucompat is implemented in the same `sys_enter` tracepoint (no syscall-table
  patch): allowlisted UIDs see `/system/bin/su` as `/dev/su` for
  `faccessat`/`newfstatat`/`statx`, and `execve`/`execveat` of `/system/bin/su`
  is redirected to the world-executable `/dev/su` copy of ksud installed by
  `tools/ksu-setup.sh`. A task_work callback runs after a successful exec,
  commits root credentials synchronously, clears seccomp and installs the
  non-CLOEXEC driver fd that `ksud root_shell()` claims. Because the redirect
  uses a scratch path below the user stack pointer, no caller memory is
  mutated and the tracepoint never faults or sleeps.

## Build

```sh
tar -xJf ../kheaders.tar.xz -C /data/user/0/ai.antigem/files/home/ghostlock/.tmp/ko-inspect/kheaders
bash build.sh
```

Produces `kernelsu-k419.ko` and runs `check-exports.sh` offline against the
device's `__ksymtab_*` dump. Verified locally with clang 21 / ld.lld 21:
all undefined symbols resolve against the 11,770 device exports.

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
  calling `displayDialog(uid)`.

Runtime dmesg on the phone showed the actual detector is a hidden kernel
syscall wrapper called from `el0_svc_common` (`0x27668` in `boot.img`):

- It snapshots `cred->uid/euid/fsuid` before the syscall, calls the syscall
  handler, then re-reads them afterwards. For syscalls outside the set*id
  range, a changed uid/euid/fsuid while the old uid was non-zero triggers
  `0x26fc8`: it logs `oplus_root_check_succ,payload:...` (including
  `sys_call_number@@29` for `ioctl`) and sends `KEVENT_ROOT_EVENT` through
  `kevent_send_to_user()`. Then `0x27218` logs
  `[OPLUS_ROOT_CHECK]:Kill the process of escalation...` and calls
  `do_group_exit(9)`.
- `oplus_kevent` receives the event and calls binder `anti_root_dialog` ->
  `IAntiRootDialog.a(uid)` -> the "Security warning" dialog.
- Killing ksud right after `GRANT_ROOT` also caused the SukiSU
  "Failed to grant Root!" home warning, because ksud never got to exec its
  root shell. Deferring `commit_creds()` to task_work fixes both symptoms.
