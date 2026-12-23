# RMX3366 (sm8250 / 4.19.157-perf+) Security-Hardened Kernel & APatch KPM

Automated GitHub Actions build for **realme GT Master Explorer (`RMX3366` / `RE546F`)** running **ColorOS 13.1 / Android 13 (`4.19.157-perf+`)** with **APatch / KernelPatch**.

## Security Fixes Included

### Kernel Patches (`patches/apply_patches.py`)
1. **CVE-2026-43499 (GhostLock)** — `kernel/locking/rtmutex.c` (`3bfdc63936dd`): fixes stack UAF in `remove_waiter()` by operating on `waiter->task` instead of `current`.
2. **CVE-2026-21385 (CISA KEV)** — `drivers/gpu/msm/`: fixes KGSL alignment sign-extension integer overflow (`u32 kgsl_memdesc_get_align()` + `kgsl_get_align()`).
3. **CVE-2023-33106 (CISA KEV)** — `drivers/gpu/msm/kgsl.c`: enforces `KGSL_MAX_SYNCPOINTS` limit in `kgsl_ioctl_gpu_aux_command()`.
4. **CVE-2023-33107 (CISA KEV)** — `drivers/gpu/msm/kgsl_iommu.c`: rejects 64-bit address wrap-around in `iommu_addr_in_svm_ranges()`.
5. **CVE-2024-43047 & CVE-2023-33063 (CISA KEV)** — `drivers/char/adsprpc.c`: adds `ctx_refs` and `dma_handle_refs` tracking to prevent FastRPC/DSP UAF in `put_args` and `fastrpc_internal_munmap`.
6. **CVE-2024-26642** — `drivers/android/binder.c`: enforces offset alignment validation in `binder_get_object()`.
7. **ColorOS-Safe App-Only eBPF Gate** — `kernel/bpf/syscall.c`: blocks `bpf()` for third-party apps (`uid >= 10000`) while preserving `system_server` (`uid 1000` / `liboplusbpf.so`) so ColorOS never crashes.
8. **Safe Default Sysctls** — `dmesg_restrict=1`, `perf_event_paranoid=3`.

### APatch KPM (`kpm/rmx3366_guard.kpm`)
- `fastrpc_gate`: denies `/dev/adsprpc-smd` to third-party apps (`uid >= 10000`) unless allowlisted.
- `bpf_gate`: defense-in-depth `__NR_bpf` gate for `uid >= 10000`.
- `anti_scan_vfs`: for watched UIDs, returns `-ENOENT` on raw `SVC #0` probes to `/data/adb`, `/data/local/chroot`, `/proc/bus/input`, and cross-package `/storage/emulated/*/Android/(data|obb)/*`.
- Runtime `ctl0` commands: `status`, `fastrpc on|off`, `fastrpc_allow <uid>`, `bpf on|off`, `vfs on|off`, `watch_add <uid> [own_pkg]`, `watch_del <uid>`, `watch_clear`.
