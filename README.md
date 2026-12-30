# ghostlock-CPH2127

GhostLock exploit + clean SukiSU-Nova 4.19 LKM for CPH2127 / `4.19.152-perf+`.

## Contents

- `src/core/` — GhostLock futex PI UAF exploit. On root acquisition
  (`child_root` / `umh_root`) it runs a root-only diagnostic capture
  (`/data/local/tmp/.ghostlock_capture.sh`) and syncs the log before running
  `/data/local/tmp/.ghostlock_next.sh` (if present) and handing over the root shell.
- `lkm/ksu419/` — clean, panic-free SukiSU-Nova compatible `kernelsu.ko`
  written from scratch for 4.19.152-perf+. See `lkm/ksu419/README.md`.
- `lkm/sukisu/` — legacy 17-patch SukiSU port, kept for reference only.
- `lkm/kheaders.tar.xz`, `lkm/kallsyms-ksymtab.txt` — device build headers and
  export table used by `lkm/ksu419/build.sh` for offline symbol verification.
- `tools/ksu-setup.sh`, `tools/run_diag.sh` — post-load setup and diagnostics.

Large device blobs (`boot.img`, `System Service_1.1.4.apk`, `lib/jadx-1.5.7-all.jar`)
are intentionally excluded; keep them locally for analysis.

## Build

CI builds both artifacts on push to `main` and on `workflow_dispatch`:

- `ghostlock` (Android NDK r26d, aarch64)
- `kernelsu-k419.ko` (`lkm/ksu419/build.sh`, export-checked offline)

Locally with an NDK:

```sh
make NDK_ROOT=/path/to/android-ndk-r26d
mkdir -p .tmp/ko-inspect/kheaders
tar -xJf lkm/kheaders.tar.xz -C .tmp/ko-inspect/kheaders
bash lkm/ksu419/build.sh
```

## Load

```
gl12 sukisu /path/to/kernelsu-k419.ko kln=0x<kallsyms_lookup_name> hide_module=1
sh tools/ksu-setup.sh
```
