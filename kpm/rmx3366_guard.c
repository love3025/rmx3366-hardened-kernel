/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * rmx3366_guard.kpm - APatch / KernelPatch Runtime Security Hardening Module
 * Target: realme RMX3366 (sm8250 / kona / Linux 4.19.157-perf+)
 *
 * Features (all dynamically controllable via KPM_CTL0):
 *   1. fastrpc_gate:   Blocks third-party apps (uid >= 10000) from opening
 *                      /dev/adsprpc-smd unless allowlisted (defense-in-depth for
 *                      CVE-2024-43047 / CVE-2023-33063).
 *   2. bpf_gate:       Blocks third-party apps (uid >= 10000) from sys_bpf
 *                      while allowing system_server (uid 1000) / liboplusbpf.so.
 *   3. anti_scan_vfs:  For watched UIDs (configured via ctl0), returns -ENOENT
 *                      on raw SVC probes to /data/adb, /data/local/chroot,
 *                      /proc/bus/input/devices, and cross-package
 *                      /storage/emulated/<n>/Android/(data|obb)/<other_pkg>.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("rmx3366-guard");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("rmx3366-hardening");
KPM_DESCRIPTION("RMX3366 runtime hardening: FastRPC gate, ColorOS-safe BPF gate, and anti-scan VFS filter");

#define MAX_ALLOW_UIDS  32
#define MAX_WATCH_UIDS  32
#define MAX_PKG_LEN     96
#define PATH_BUF_LEN    256

struct watch_entry {
    uid_t uid;
    char own_pkg[MAX_PKG_LEN];
};

static int g_fastrpc_enabled = 1;
static int g_bpf_enabled = 1;
static int g_vfs_enabled = 1;

static uid_t g_fastrpc_allow[MAX_ALLOW_UIDS];
static int g_fastrpc_allow_cnt = 0;

static struct watch_entry g_watch_list[MAX_WATCH_UIDS];
static int g_watch_cnt = 0;

static void *sym_fastrpc_open = 0;
static int g_hooked_fastrpc = 0;
static int g_hooked_bpf = 0;
static int g_hooked_vfs = 0;

static int str_starts_with(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++)
            return 0;
    }
    return 1;
}

static unsigned int parse_u32(const char *s)
{
    unsigned int v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned int)(*s - '0');
        s++;
    }
    return v;
}

static int is_fastrpc_allowed(uid_t uid)
{
    int i;
    if (uid < 10000)
        return 1;
    for (i = 0; i < g_fastrpc_allow_cnt; i++) {
        if (g_fastrpc_allow[i] == uid)
            return 1;
    }
    return 0;
}

static struct watch_entry *find_watch_entry(uid_t uid)
{
    int i;
    if (uid < 10000)
        return 0;
    for (i = 0; i < g_watch_cnt; i++) {
        if (g_watch_list[i].uid == uid)
            return &g_watch_list[i];
    }
    return 0;
}

/* ---------- 1. FastRPC Gate ---------- */
static void before_fastrpc_open(hook_fargs2_t *args, void *udata)
{
    uid_t uid;
    if (!g_fastrpc_enabled)
        return;
    uid = current_uid();
    if (!is_fastrpc_allowed(uid)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(-EACCES);
    }
}

/* ---------- 2. ColorOS-safe BPF Gate (uid >= 10000 only) ---------- */
static void before_sys_bpf(hook_fargs3_t *args, void *udata)
{
    uid_t uid;
    if (!g_bpf_enabled)
        return;
    uid = current_uid();
    if (uid >= 10000) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(-EPERM);
    }
}

/* ---------- 3. Anti-Scan VFS Filter ---------- */
static int should_hide_path(const struct watch_entry *we, const char *path)
{
    const char *p;
    size_t own_len;

    if (!path || path[0] != '/')
        return 0;

    /* Hide root / chroot / input device probes */
    if (str_starts_with(path, "/data/adb") ||
        str_starts_with(path, "/data/local/chroot") ||
        str_starts_with(path, "/proc/bus/input")) {
        return 1;
    }

    /* Hide cross-package /storage/emulated/<user>/Android/(data|obb)/<pkg> */
    if (str_starts_with(path, "/storage/emulated/")) {
        p = path + 18;
        while (*p >= '0' && *p <= '9')
            p++;
        if (str_starts_with(p, "/Android/data/"))
            p += 14;
        else if (str_starts_with(p, "/Android/obb/"))
            p += 13;
        else
            return 0;

        if (*p == '\0')
            return 0;

        /* Allow app's own package directory if configured */
        if (we->own_pkg[0] != '\0') {
            own_len = strlen(we->own_pkg);
            if (!strncmp(p, we->own_pkg, own_len) &&
                (p[own_len] == '\0' || p[own_len] == '/')) {
                return 0;
            }
        }
        return 1;
    }

    /* Also cover /sdcard/Android/(data|obb)/<pkg> */
    if (str_starts_with(path, "/sdcard/Android/data/") ||
        str_starts_with(path, "/sdcard/Android/obb/")) {
        p = str_starts_with(path, "/sdcard/Android/data/") ? (path + 21) : (path + 20);
        if (*p == '\0')
            return 0;
        if (we->own_pkg[0] != '\0') {
            own_len = strlen(we->own_pkg);
            if (!strncmp(p, we->own_pkg, own_len) &&
                (p[own_len] == '\0' || p[own_len] == '/')) {
                return 0;
            }
        }
        return 1;
    }

    return 0;
}

static void filter_at_syscall(hook_fargs4_t *args)
{
    uid_t uid;
    struct watch_entry *we;
    const char __user *filename;
    char kbuf[PATH_BUF_LEN];
    long n;

    if (!g_vfs_enabled || g_watch_cnt == 0)
        return;

    uid = current_uid();
    we = find_watch_entry(uid);
    if (!we)
        return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!filename)
        return;

    n = compat_strncpy_from_user(kbuf, filename, sizeof(kbuf) - 1);
    if (n <= 0)
        return;
    kbuf[sizeof(kbuf) - 1] = '\0';

    if (should_hide_path(we, kbuf)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(-ENOENT);
    }
}

static void before_openat(hook_fargs4_t *args, void *udata)
{
    filter_at_syscall(args);
}

static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    filter_at_syscall(args);
}

static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    filter_at_syscall(args);
}

static void before_statx(hook_fargs5_t *args, void *udata)
{
    uid_t uid;
    struct watch_entry *we;
    const char __user *filename;
    char kbuf[PATH_BUF_LEN];
    long n;

    if (!g_vfs_enabled || g_watch_cnt == 0)
        return;

    uid = current_uid();
    we = find_watch_entry(uid);
    if (!we)
        return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!filename)
        return;

    n = compat_strncpy_from_user(kbuf, filename, sizeof(kbuf) - 1);
    if (n <= 0)
        return;
    kbuf[sizeof(kbuf) - 1] = '\0';

    if (should_hide_path(we, kbuf)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(-ENOENT);
    }
}

/* ---------- KPM Lifecycle & Control ---------- */
static long rmx3366_guard_init(const char *args, const char *event, void *__user reserved)
{
    hook_err_t err;

    pr_info("rmx3366-guard: init (event=%s)\n", event ? event : "null");

    sym_fastrpc_open = (void *)kallsyms_lookup_name("fastrpc_device_open");
    if (sym_fastrpc_open) {
        err = hook_wrap2(sym_fastrpc_open, before_fastrpc_open, 0, 0);
        if (!err) {
            g_hooked_fastrpc = 1;
            pr_info("rmx3366-guard: fastrpc_gate active\n");
        } else {
            pr_err("rmx3366-guard: fastrpc hook failed (%d)\n", err);
        }
    } else {
        pr_warn("rmx3366-guard: fastrpc_device_open symbol not found\n");
    }

    err = fp_hook_syscalln(__NR_bpf, 3, before_sys_bpf, 0, 0);
    if (!err) {
        g_hooked_bpf = 1;
        pr_info("rmx3366-guard: bpf_gate active (uid>=10000)\n");
    } else {
        pr_err("rmx3366-guard: bpf hook failed (%d)\n", err);
    }

    if (!fp_hook_syscalln(__NR_openat, 4, before_openat, 0, 0) &&
        !fp_hook_syscalln(__NR_faccessat, 3, before_faccessat, 0, 0) &&
        !fp_hook_syscalln(__NR3264_fstatat, 4, before_newfstatat, 0, 0) &&
        !fp_hook_syscalln(__NR_statx, 5, before_statx, 0, 0)) {
        g_hooked_vfs = 1;
        pr_info("rmx3366-guard: anti_scan_vfs hooks ready\n");
    } else {
        pr_err("rmx3366-guard: some vfs syscall hooks failed\n");
    }

    return 0;
}

static void reply_user(char *__user out_msg, int outlen, const char *msg)
{
    int len;
    if (!out_msg || outlen <= 0)
        return;
    len = (int)strlen(msg) + 1;
    if (len > outlen)
        len = outlen;
    compat_copy_to_user(out_msg, msg, len);
}

static long rmx3366_guard_ctl0(const char *args, char *__user out_msg, int outlen)
{
    int i;
    uid_t uid;

    if (!args || !args[0] || !strcmp(args, "status")) {
        reply_user(out_msg, outlen, "rmx3366-guard: ok (check dmesg for detailed counts)");
        pr_info("rmx3366-guard status: fastrpc=%d(hook=%d,allow=%d) bpf=%d(hook=%d) vfs=%d(hook=%d,watch=%d)\n",
                g_fastrpc_enabled, g_hooked_fastrpc, g_fastrpc_allow_cnt,
                g_bpf_enabled, g_hooked_bpf,
                g_vfs_enabled, g_hooked_vfs, g_watch_cnt);
        return 0;
    }

    if (!strcmp(args, "fastrpc on")) {
        g_fastrpc_enabled = 1;
        reply_user(out_msg, outlen, "fastrpc_gate=on");
        return 0;
    }
    if (!strcmp(args, "fastrpc off")) {
        g_fastrpc_enabled = 0;
        reply_user(out_msg, outlen, "fastrpc_gate=off");
        return 0;
    }
    if (!strcmp(args, "bpf on")) {
        g_bpf_enabled = 1;
        reply_user(out_msg, outlen, "bpf_gate=on");
        return 0;
    }
    if (!strcmp(args, "bpf off")) {
        g_bpf_enabled = 0;
        reply_user(out_msg, outlen, "bpf_gate=off");
        return 0;
    }
    if (!strcmp(args, "vfs on")) {
        g_vfs_enabled = 1;
        reply_user(out_msg, outlen, "anti_scan_vfs=on");
        return 0;
    }
    if (!strcmp(args, "vfs off")) {
        g_vfs_enabled = 0;
        reply_user(out_msg, outlen, "anti_scan_vfs=off");
        return 0;
    }
    if (str_starts_with(args, "fastrpc_allow ")) {
        uid = (uid_t)parse_u32(args + 14);
        if (uid >= 10000 && g_fastrpc_allow_cnt < MAX_ALLOW_UIDS) {
            g_fastrpc_allow[g_fastrpc_allow_cnt++] = uid;
            reply_user(out_msg, outlen, "fastrpc_allow added");
        } else {
            reply_user(out_msg, outlen, "invalid uid or list full");
        }
        return 0;
    }
    if (str_starts_with(args, "watch_add ")) {
        const char *p = args + 10;
        const char *sp;
        uid = (uid_t)parse_u32(p);
        if (uid < 10000 || g_watch_cnt >= MAX_WATCH_UIDS) {
            reply_user(out_msg, outlen, "invalid uid or watch list full");
            return 0;
        }
        for (i = 0; i < g_watch_cnt; i++) {
            if (g_watch_list[i].uid == uid)
                break;
        }
        if (i == g_watch_cnt)
            g_watch_cnt++;
        g_watch_list[i].uid = uid;
        g_watch_list[i].own_pkg[0] = '\0';
        sp = p;
        while (*sp && *sp != ' ')
            sp++;
        if (*sp == ' ' && sp[1] != '\0') {
            strncpy(g_watch_list[i].own_pkg, sp + 1, MAX_PKG_LEN - 1);
            g_watch_list[i].own_pkg[MAX_PKG_LEN - 1] = '\0';
        }
        reply_user(out_msg, outlen, "watch_add ok");
        return 0;
    }
    if (str_starts_with(args, "watch_del ")) {
        uid = (uid_t)parse_u32(args + 10);
        for (i = 0; i < g_watch_cnt; i++) {
            if (g_watch_list[i].uid == uid) {
                g_watch_list[i] = g_watch_list[--g_watch_cnt];
                reply_user(out_msg, outlen, "watch_del ok");
                return 0;
            }
        }
        reply_user(out_msg, outlen, "uid not found");
        return 0;
    }
    if (!strcmp(args, "watch_clear")) {
        g_watch_cnt = 0;
        reply_user(out_msg, outlen, "watch_list cleared");
        return 0;
    }

    reply_user(out_msg, outlen, "unknown cmd: status|fastrpc on/off|fastrpc_allow <uid>|bpf on/off|vfs on/off|watch_add <uid> [pkg]|watch_del <uid>|watch_clear");
    return -EINVAL;
}

static long rmx3366_guard_exit(void *__user reserved)
{
    if (g_hooked_fastrpc && sym_fastrpc_open)
        unhook(sym_fastrpc_open);
    if (g_hooked_bpf)
        fp_unhook_syscalln(__NR_bpf, before_sys_bpf, 0);
    if (g_hooked_vfs) {
        fp_unhook_syscalln(__NR_openat, before_openat, 0);
        fp_unhook_syscalln(__NR_faccessat, before_faccessat, 0);
        fp_unhook_syscalln(__NR3264_fstatat, before_newfstatat, 0);
        fp_unhook_syscalln(__NR_statx, before_statx, 0);
    }
    pr_info("rmx3366-guard: unloaded cleanly\n");
    return 0;
}

KPM_INIT(rmx3366_guard_init);
KPM_CTL0(rmx3366_guard_ctl0);
KPM_EXIT(rmx3366_guard_exit);
