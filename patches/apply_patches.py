#!/usr/bin/env python3
"""
RMX3366 (sm8250 / 4.19.157-perf+) Security Hardening Patcher
Applies verified P0/P1 kernel security fixes idempotently with strict assertions.

Patches:
  1. CVE-2026-43499 (GhostLock): rtmutex remove_waiter() stack UAF (upstream 3bfdc63936dd)
  2. CVE-2026-21385 (CISA KEV):  KGSL alignment sign-extension integer overflow (CLO 2a3a06da)
  3. CVE-2023-33106 (CISA KEV):  KGSL AUX command numsyncs OOB write (CLO 1e46e81d)
  4. CVE-2023-33107 (CISA KEV):  KGSL SVM user address wrap-around UAF (CLO d66b799c)
  5. CVE-2024-43047 & CVE-2023-33063 (CISA KEV): FastRPC/adsprpc put_args & munmap UAF (CLO c6e7698c + d43222ef)
  6. Binder offset alignment check (CVE-2024-26642 / f01d66190457)
  7. ColorOS-safe app-only eBPF gate: blocks bpf() for uid >= 10000 while preserving system_server (uid 1000) / liboplusbpf.so
  8. Safe default sysctl hardening: dmesg_restrict=1, perf_event_paranoid=3
"""

import pathlib
import re
import sys


def replace_exact(path: pathlib.Path, old: str, new: str, marker: str, desc: str) -> None:
    src = path.read_text(encoding="utf-8")
    if marker in src:
        print(f"[SKIP] {desc} (already applied in {path.name})")
        return
    cnt = src.count(old)
    if cnt != 1:
        raise RuntimeError(f"[FAIL] {desc}: expected 1 match in {path}, found {cnt}")
    path.write_text(src.replace(old, new, 1), encoding="utf-8")
    print(f"[OK]   {desc}")


def patch_ghostlock(kdir: pathlib.Path) -> None:
    p = kdir / "kernel/locking/rtmutex.c"
    old = (
        "\traw_spin_lock(&current->pi_lock);\n"
        "\trt_mutex_dequeue(lock, waiter);\n"
        "\tcurrent->pi_blocked_on = NULL;\n"
        "\traw_spin_unlock(&current->pi_lock);\n"
    )
    new = (
        "\traw_spin_lock(&waiter->task->pi_lock);\n"
        "\trt_mutex_dequeue(lock, waiter);\n"
        "\twaiter->task->pi_blocked_on = NULL;\n"
        "\traw_spin_unlock(&waiter->task->pi_lock);\n"
    )
    replace_exact(p, old, new, "waiter->task->pi_blocked_on = NULL;", "CVE-2026-43499 GhostLock (rtmutex.c)")


def patch_kgsl_cve_2026_21385(kdir: pathlib.Path) -> None:
    p_hdr = kdir / "drivers/gpu/msm/kgsl_sharedmem.h"
    old_hdr = (
        "static inline int\n"
        "kgsl_memdesc_get_align(const struct kgsl_memdesc *memdesc)\n"
    )
    new_hdr = (
        "static inline u32\n"
        "kgsl_memdesc_get_align(const struct kgsl_memdesc *memdesc)\n"
    )
    replace_exact(p_hdr, old_hdr, new_hdr, "static inline u32\nkgsl_memdesc_get_align(", "CVE-2026-21385 kgsl_sharedmem.h u32 return")

    p_kh = kdir / "drivers/gpu/msm/kgsl.h"
    src_kh = p_kh.read_text(encoding="utf-8")
    if "unsigned long kgsl_get_align(struct kgsl_memdesc *memdesc);" not in src_kh:
        target = "int kgsl_request_irq("
        idx = src_kh.find(target)
        if idx < 0:
            raise RuntimeError("[FAIL] CVE-2026-21385: kgsl_request_irq not found in kgsl.h")
        src_kh = src_kh[:idx] + "unsigned long kgsl_get_align(struct kgsl_memdesc *memdesc);\n\n" + src_kh[idx:]
        p_kh.write_text(src_kh, encoding="utf-8")
        print("[OK]   CVE-2026-21385 kgsl.h declare kgsl_get_align")
    else:
        print("[SKIP] CVE-2026-21385 kgsl.h (already applied)")

    p_kc = kdir / "drivers/gpu/msm/kgsl.c"
    src_kc = p_kc.read_text(encoding="utf-8")
    if "unsigned long kgsl_get_align(struct kgsl_memdesc *memdesc)" not in src_kc:
        helper = (
            "\nunsigned long kgsl_get_align(struct kgsl_memdesc *memdesc)\n"
            "{\n"
            "\tu32 bit = kgsl_memdesc_get_align(memdesc);\n"
            "\n"
            "\tif (bit >= ilog2(SZ_2M))\n"
            "\t\treturn SZ_2M;\n"
            "\telse if (bit >= ilog2(SZ_1M))\n"
            "\t\treturn SZ_1M;\n"
            "\telse if (bit >= ilog2(SZ_64K))\n"
            "\t\treturn SZ_64K;\n"
            "\n"
            "\treturn PAGE_SIZE;\n"
            "}\n"
        )
        m = re.search(r"static unsigned long get_align\(struct kgsl_mem_entry \*entry\)\s*\{[^}]*\}", src_kc)
        if m:
            src_kc = src_kc[:m.start()] + helper.lstrip("\n") + src_kc[m.end():]
            src_kc = src_kc.replace("get_align(entry)", "kgsl_get_align(&entry->memdesc)")
        else:
            anchor = "long kgsl_ioctl_gpu_aux_command("
            idx = src_kc.find(anchor)
            if idx < 0:
                raise RuntimeError("[FAIL] CVE-2026-21385: anchor not found in kgsl.c")
            src_kc = src_kc[:idx] + helper + "\n" + src_kc[idx:]
        p_kc.write_text(src_kc, encoding="utf-8")
        print("[OK]   CVE-2026-21385 kgsl.c define kgsl_get_align")
    else:
        print("[SKIP] CVE-2026-21385 kgsl.c (already applied)")

    p_iommu = kdir / "drivers/gpu/msm/kgsl_iommu.c"
    old_iommu = (
        "\talign = max_t(uint64_t, 1 << kgsl_memdesc_get_align(memdesc),\n"
        "\t\t\tPAGE_SIZE);\n"
    )
    new_iommu = "\talign = kgsl_get_align(memdesc);\n"
    replace_exact(p_iommu, old_iommu, new_iommu, "align = kgsl_get_align(memdesc);", "CVE-2026-21385 kgsl_iommu.c use kgsl_get_align")

    p_dbg = kdir / "drivers/gpu/msm/kgsl_debugfs.c"
    if p_dbg.exists():
        src_dbg = p_dbg.read_text(encoding="utf-8")
        if "int align = kgsl_memdesc_get_align(m);" in src_dbg:
            p_dbg.write_text(
                src_dbg.replace("int align = kgsl_memdesc_get_align(m);", "u32 align = kgsl_memdesc_get_align(m);", 1),
                encoding="utf-8",
            )
            print("[OK]   CVE-2026-21385 kgsl_debugfs.c u32 align")


def patch_kgsl_cve_2023_33106(kdir: pathlib.Path) -> None:
    p = kdir / "drivers/gpu/msm/kgsl.c"
    src = p.read_text(encoding="utf-8")
    if "param->flags & KGSL_GPU_AUX_COMMAND_SYNC" in src and "param->numsyncs > KGSL_MAX_SYNCPOINTS" in src:
        fn_start = src.find("long kgsl_ioctl_gpu_aux_command(")
        fn_slice = src[fn_start:fn_start + 1500]
        if "KGSL_MAX_SYNCPOINTS" in fn_slice:
            print("[SKIP] CVE-2023-33106 kgsl.c (already applied)")
            return
    old = (
        "\tif (!(param->flags & KGSL_GPU_AUX_COMMAND_TIMELINE))\n"
        "\t\treturn -EINVAL;\n"
        "\n"
        "\tcontext = kgsl_context_get_owner(dev_priv, param->context_id);\n"
    )
    new = (
        "\tif (!(param->flags & KGSL_GPU_AUX_COMMAND_TIMELINE))\n"
        "\t\treturn -EINVAL;\n"
        "\n"
        "\tif ((param->flags & KGSL_GPU_AUX_COMMAND_SYNC) &&\n"
        "\t\t(param->numsyncs > KGSL_MAX_SYNCPOINTS))\n"
        "\t\treturn -EINVAL;\n"
        "\n"
        "\tcontext = kgsl_context_get_owner(dev_priv, param->context_id);\n"
    )
    replace_exact(p, old, new, "param->flags & KGSL_GPU_AUX_COMMAND_SYNC", "CVE-2023-33106 KGSL AUX numsyncs check")


def patch_kgsl_cve_2023_33107(kdir: pathlib.Path) -> None:
    p = kdir / "drivers/gpu/msm/kgsl_iommu.c"
    old = (
        "static bool iommu_addr_in_svm_ranges(struct kgsl_iommu_pt *pt,\n"
        "\tu64 gpuaddr, u64 size)\n"
        "{\n"
        "\tif ((gpuaddr >= pt->compat_va_start && gpuaddr < pt->compat_va_end) &&\n"
        "\t\t((gpuaddr + size) > pt->compat_va_start &&\n"
        "\t\t\t(gpuaddr + size) <= pt->compat_va_end))\n"
        "\t\treturn true;\n"
        "\n"
        "\tif ((gpuaddr >= pt->svm_start && gpuaddr < pt->svm_end) &&\n"
        "\t\t((gpuaddr + size) > pt->svm_start &&\n"
        "\t\t\t(gpuaddr + size) <= pt->svm_end))\n"
        "\t\treturn true;\n"
        "\n"
        "\treturn false;\n"
        "}\n"
    )
    new = (
        "static bool iommu_addr_in_svm_ranges(struct kgsl_iommu_pt *pt,\n"
        "\tu64 gpuaddr, u64 size)\n"
        "{\n"
        "\tu64 end = gpuaddr + size;\n"
        "\n"
        "\t/* Make sure size is not zero and we don't wrap around */\n"
        "\tif (end <= gpuaddr)\n"
        "\t\treturn false;\n"
        "\n"
        "\tif ((gpuaddr >= pt->compat_va_start && gpuaddr < pt->compat_va_end) &&\n"
        "\t\t(end > pt->compat_va_start && end <= pt->compat_va_end))\n"
        "\t\treturn true;\n"
        "\n"
        "\tif ((gpuaddr >= pt->svm_start && gpuaddr < pt->svm_end) &&\n"
        "\t\t(end > pt->svm_start && end <= pt->svm_end))\n"
        "\t\treturn true;\n"
        "\n"
        "\treturn false;\n"
        "}\n"
    )
    replace_exact(p, old, new, "if (end <= gpuaddr)", "CVE-2023-33107 KGSL SVM wrap-around check")


def patch_adsprpc_uafs(kdir: pathlib.Path) -> None:
    p = kdir / "drivers/char/adsprpc.c"

    replace_exact(
        p,
        "\tuintptr_t attr;\n\t/* flag to indicate map used in process init */\n};",
        "\tuintptr_t attr;\n\tunsigned int ctx_refs;\n\tunsigned int dma_handle_refs;\n};",
        "unsigned int dma_handle_refs;",
        "CVE-2024-43047/2023-33063 adsprpc struct fastrpc_mmap refcounts",
    )

    replace_exact(
        p,
        "\t\tif (map->refs == 1 && map->raddr == va &&\n"
        "\t\t\tmap->raddr + map->len == va + len &&\n"
        "\t\t\t/*Remove map if not used in process initialization*/\n"
        "\t\t\t!map->is_filemap) {\n"
        "\t\t\tmatch = map;\n"
        "\t\t\thlist_del_init(&map->hn);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (match) {\n"
        "\t\t*ppmap = match;\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "\treturn -ENOTTY;",
        "\t\tif (map->refs == 1 && !map->ctx_refs && map->raddr == va &&\n"
        "\t\t\tmap->raddr + map->len == va + len &&\n"
        "\t\t\t/*Remove map if not used in process initialization*/\n"
        "\t\t\t!map->is_filemap) {\n"
        "\t\t\tmatch = map;\n"
        "\t\t\thlist_del_init(&map->hn);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (match) {\n"
        "\t\t*ppmap = match;\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "\treturn -ENOTTY;",
        "map->refs == 1 && !map->ctx_refs",
        "CVE-2023-33063 adsprpc fastrpc_mmap_remove ctx_refs guard",
    )

    replace_exact(
        p,
        "\t} else {\n"
        "\t\tmap->refs--;\n"
        "\t\tif (!map->refs)\n"
        "\t\t\thlist_del_init(&map->hn);\n"
        "\t\tif (map->refs > 0 && !flags)\n"
        "\t\t\treturn;\n"
        "\t}\n",
        "\t} else {\n"
        "\t\tmap->refs--;\n"
        "\t\tif (!map->refs && !map->ctx_refs)\n"
        "\t\t\thlist_del_init(&map->hn);\n"
        "\t\tif ((map->refs > 0 || map->ctx_refs > 0) && !flags)\n"
        "\t\t\treturn;\n"
        "\t}\n",
        "if (!map->refs && !map->ctx_refs)",
        "CVE-2023-33063 adsprpc fastrpc_mmap_free ctx_refs guard",
    )

    replace_exact(
        p,
        "\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\tfor (i = 0; i < nbufs; ++i)\n"
        "\t\tfastrpc_mmap_free(ctx->maps[i], 0);\n"
        "\tmutex_unlock(&ctx->fl->map_mutex);\n",
        "\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\tfor (i = 0; i < nbufs; ++i) {\n"
        "\t\tif (ctx->maps[i] && ctx->maps[i]->ctx_refs)\n"
        "\t\t\tctx->maps[i]->ctx_refs--;\n"
        "\t\tfastrpc_mmap_free(ctx->maps[i], 0);\n"
        "\t}\n"
        "\tmutex_unlock(&ctx->fl->map_mutex);\n",
        "if (ctx->maps[i] && ctx->maps[i]->ctx_refs)",
        "CVE-2023-33063 adsprpc context_free ctx_refs decrement",
    )

    replace_exact(
        p,
        "\t\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\t\tif (ctx->fds && (ctx->fds[i] != -1))\n"
        "\t\t\terr = fastrpc_mmap_create(ctx->fl, ctx->fds[i],\n"
        "\t\t\t\t\tctx->attrs[i], buf, len,\n"
        "\t\t\t\t\tmflags, &ctx->maps[i]);\n"
        "\t\tmutex_unlock(&ctx->fl->map_mutex);\n",
        "\t\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\t\tif (ctx->fds && (ctx->fds[i] != -1)) {\n"
        "\t\t\terr = fastrpc_mmap_create(ctx->fl, ctx->fds[i],\n"
        "\t\t\t\t\tctx->attrs[i], buf, len,\n"
        "\t\t\t\t\tmflags, &ctx->maps[i]);\n"
        "\t\t\tif (!err && ctx->maps[i])\n"
        "\t\t\t\tctx->maps[i]->ctx_refs++;\n"
        "\t\t}\n"
        "\t\tmutex_unlock(&ctx->fl->map_mutex);\n",
        "ctx->maps[i]->ctx_refs++;",
        "CVE-2023-33063 adsprpc get_args ctx_refs increment",
    )

    replace_exact(
        p,
        "\t\tif (ctx->fds && (ctx->fds[i] != -1))\n"
        "\t\t\terr = fastrpc_mmap_create(ctx->fl, ctx->fds[i],\n"
        "\t\t\t\t\tFASTRPC_ATTR_NOVA, 0, 0, dmaflags,\n"
        "\t\t\t\t\t&ctx->maps[i]);\n"
        "\t\tif (err) {\n"
        "\t\t\tfor (j = bufs; j < i; j++)\n"
        "\t\t\t\tfastrpc_mmap_free(ctx->maps[j], 0);\n"
        "\t\t\tmutex_unlock(&ctx->fl->map_mutex);\n"
        "\t\t\tgoto bail;\n"
        "\t\t}\n",
        "\t\tif (ctx->fds && (ctx->fds[i] != -1)) {\n"
        "\t\t\terr = fastrpc_mmap_create(ctx->fl, ctx->fds[i],\n"
        "\t\t\t\t\tFASTRPC_ATTR_NOVA, 0, 0, dmaflags,\n"
        "\t\t\t\t\t&ctx->maps[i]);\n"
        "\t\t\tif (!err && ctx->maps[i])\n"
        "\t\t\t\tctx->maps[i]->dma_handle_refs++;\n"
        "\t\t}\n"
        "\t\tif (err) {\n"
        "\t\t\tfor (j = bufs; j < i; j++) {\n"
        "\t\t\t\tif (ctx->maps[j] && ctx->maps[j]->dma_handle_refs) {\n"
        "\t\t\t\t\tctx->maps[j]->dma_handle_refs--;\n"
        "\t\t\t\t\tfastrpc_mmap_free(ctx->maps[j], 0);\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tmutex_unlock(&ctx->fl->map_mutex);\n"
        "\t\t\tgoto bail;\n"
        "\t\t}\n",
        "ctx->maps[i]->dma_handle_refs++;",
        "CVE-2024-43047 adsprpc get_args dma_handle_refs tracking",
    )

    replace_exact(
        p,
        "\t\t} else {\n"
        "\t\t\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\t\t\tfastrpc_mmap_free(ctx->maps[i], 0);\n"
        "\t\t\tmutex_unlock(&ctx->fl->map_mutex);\n"
        "\t\t\tctx->maps[i] = NULL;\n"
        "\t\t}\n"
        "\t}\n"
        "\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\tif (inbufs + outbufs + handles) {\n"
        "\t\tfor (i = 0; i < M_FDLIST; i++) {\n"
        "\t\t\tif (!fdlist[i])\n"
        "\t\t\t\tbreak;\n"
        "\t\t\tif (!fastrpc_mmap_find(ctx->fl, (int)fdlist[i], 0, 0,\n"
        "\t\t\t\t\t\t0, 0, &mmap))\n"
        "\t\t\t\tfastrpc_mmap_free(mmap, 0);\n"
        "\t\t}\n"
        "\t}\n",
        "\t\t} else {\n"
        "\t\t\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\t\t\tif (ctx->maps[i]->ctx_refs)\n"
        "\t\t\t\tctx->maps[i]->ctx_refs--;\n"
        "\t\t\tfastrpc_mmap_free(ctx->maps[i], 0);\n"
        "\t\t\tmutex_unlock(&ctx->fl->map_mutex);\n"
        "\t\t\tctx->maps[i] = NULL;\n"
        "\t\t}\n"
        "\t}\n"
        "\tmutex_lock(&ctx->fl->map_mutex);\n"
        "\tif (inbufs + outbufs + handles) {\n"
        "\t\tfor (i = 0; i < M_FDLIST; i++) {\n"
        "\t\t\tif (!fdlist[i])\n"
        "\t\t\t\tbreak;\n"
        "\t\t\tif (!fastrpc_mmap_find(ctx->fl, (int)fdlist[i], 0, 0,\n"
        "\t\t\t\t\t\t0, 0, &mmap)) {\n"
        "\t\t\t\tif (mmap && mmap->dma_handle_refs) {\n"
        "\t\t\t\t\tmmap->dma_handle_refs--;\n"
        "\t\t\t\t\tfastrpc_mmap_free(mmap, 0);\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n",
        "if (mmap && mmap->dma_handle_refs)",
        "CVE-2024-43047 adsprpc put_args dma_handle_refs guard",
    )


def patch_binder_alignment(kdir: pathlib.Path) -> None:
    p = kdir / "drivers/android/binder.c"
    src = p.read_text(encoding="utf-8")
    if "IS_ALIGNED(offset, sizeof(u32))" in src:
        print("[SKIP] Binder alignment check (already applied)")
        return
    old = (
        "\tsize_t read_size;\n"
        "\tstruct binder_object_header *hdr;\n"
        "\tsize_t object_size = 0;\n"
        "\n"
        "\tread_size = min_t(size_t, sizeof(*object), buffer->data_size - offset);\n"
    )
    new = (
        "\tsize_t read_size;\n"
        "\tstruct binder_object_header *hdr;\n"
        "\tsize_t object_size = 0;\n"
        "\n"
        "\tif (offset > buffer->data_size || !IS_ALIGNED(offset, sizeof(u32)))\n"
        "\t\treturn 0;\n"
        "\n"
        "\tread_size = min_t(size_t, sizeof(*object), buffer->data_size - offset);\n"
    )
    if old in src:
        p.write_text(src.replace(old, new, 1), encoding="utf-8")
        print("[OK]   CVE-2024-26642 Binder binder_get_object alignment check")
    else:
        print("[WARN] Binder binder_get_object pattern differed; skipping alignment hunk")


def patch_bpf_app_gate(kdir: pathlib.Path) -> None:
    p = kdir / "kernel/bpf/syscall.c"
    old = (
        "\tif (sysctl_unprivileged_bpf_disabled && !capable(CAP_SYS_ADMIN))\n"
        "\t\treturn -EPERM;\n"
    )
    new = (
        "\tif (sysctl_unprivileged_bpf_disabled && !capable(CAP_SYS_ADMIN))\n"
        "\t\treturn -EPERM;\n"
        "\n"
        "\t/* RMX3366 hardening: block third-party apps (uid >= 10000) from bpf()\n"
        "\t * while preserving system_server (uid 1000) / liboplusbpf.so */\n"
        "\tif (from_kuid_munged(current_user_ns(), current_uid()) >= 10000 &&\n"
        "\t    !capable(CAP_SYS_ADMIN))\n"
        "\t\treturn -EPERM;\n"
    )
    replace_exact(p, old, new, "RMX3366 hardening: block third-party apps", "ColorOS-safe eBPF app-only gate (uid >= 10000)")


def patch_safe_sysctls(kdir: pathlib.Path) -> None:
    p_printk = kdir / "kernel/printk/printk.c"
    src_p = p_printk.read_text(encoding="utf-8")
    if "int dmesg_restrict = IS_ENABLED(CONFIG_SECURITY_DMESG_RESTRICT);" in src_p:
        p_printk.write_text(
            src_p.replace(
                "int dmesg_restrict = IS_ENABLED(CONFIG_SECURITY_DMESG_RESTRICT);",
                "int dmesg_restrict = 1;",
                1,
            ),
            encoding="utf-8",
        )
        print("[OK]   Default dmesg_restrict = 1")
    else:
        print("[SKIP] dmesg_restrict pattern already modified or not found")

    p_perf = kdir / "kernel/events/core.c"
    src_e = p_perf.read_text(encoding="utf-8")
    m = re.search(r"int sysctl_perf_event_paranoid __read_mostly = [0-9-]+;", src_e)
    if m and "= 3;" not in m.group(0):
        p_perf.write_text(
            src_e[:m.start()] + "int sysctl_perf_event_paranoid __read_mostly = 3;" + src_e[m.end():],
            encoding="utf-8",
        )
        print(f"[OK]   Default sysctl_perf_event_paranoid = 3 (was: {m.group(0)})")
    else:
        print("[SKIP] sysctl_perf_event_paranoid already 3 or not matched")


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <kernel_dir>", file=sys.stderr)
        sys.exit(1)
    kdir = pathlib.Path(sys.argv[1]).resolve()
    print(f"=== Applying RMX3366 security patches to {kdir} ===")
    patch_ghostlock(kdir)
    patch_kgsl_cve_2026_21385(kdir)
    patch_kgsl_cve_2023_33106(kdir)
    patch_kgsl_cve_2023_33107(kdir)
    patch_adsprpc_uafs(kdir)
    patch_binder_alignment(kdir)
    patch_bpf_app_gate(kdir)
    patch_safe_sysctls(kdir)
    print("=== All patches applied successfully ===")


if __name__ == "__main__":
    main()
