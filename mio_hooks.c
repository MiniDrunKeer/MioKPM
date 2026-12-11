#include "mio_common.h"

/* 单个 hook 里最多同时判断的路径数量 */
#define MAX_PATHS 4

struct pt_regs {
    unsigned long r[31];
    unsigned long sp;
    unsigned long pc;
    unsigned long ps;
};

/*
 * __arm64_sys_* 的入参就是 pt_regs，syscall 参数从 r[0] 开始。
 * 判断是否写打开必须看 O_ACCMODE(0x3)，O_RDONLY 要放行。
 */
static struct pt_regs *cb_regs(hook_fargs3_t *f) {
    return (struct pt_regs *)(unsigned long)f->arg0;
}

static int read_path(char *dst, const char *user_ptr, int max) {
    return mio_read_user_str(dst, user_ptr, max);
}

static void report_block(const char *op, const char *path) {
    void *t = get_cur();
    char c[16];
    int ok = 0;
    int i;
    for (i = 0; i < 16; i++) c[i] = 0;
    if (kf_gtc) {
        ok = (kf_gtc(c, 16, t) != 0);
        if (!ok) { c[0] = '?'; c[1] = 0; }
    } else {
        c[0] = '?'; c[1] = 0;
    }
    c[15] = 0;
    log_add(c, op, path);
    logke("[bd] BLOCKED: %s op=%s path=%s\n", c, op, path);
}

static void deny(hook_fargs3_t *f) {
    f->skip_origin = 1;
    f->ret = (uint64_t)(-1);
    g_blocked++;
}

/* ===== 模块目录保护 ===== */

#define MOD_ROOT     "/data/adb/"
#define MOD_ROOT_LEN 10

static int is_mod_path(const char *p) {
    int i;
    for (i = 0; i < MOD_ROOT_LEN; i++) {
        if (p[i] != MOD_ROOT[i]) return 0;
    }
    return p[MOD_ROOT_LEN] != 0;
}

/* 命中就拒，并记下第一个动手的进程名给上层轮询 */
static int module_guard(const char *path) {
    void *t;
    char c[16];
    int i;
    if (!g_module_protect) return 0;
    if (!is_mod_path(path)) return 0;
    g_module_blocked++;
    if (g_adb_alert_comm[0] == 0) {
        g_adb_alert = 1;
        for (i = 0; i < 16; i++) c[i] = 0;
        t = get_cur();
        if (kf_gtc) kf_gtc(c, 16, t);
        c[15] = 0;
        for (i = 0; i < 15; i++) g_adb_alert_comm[i] = c[i];
        g_adb_alert_comm[15] = 0;
        logke("[bd] ALERT: %s touched module dir: %s\n", g_adb_alert_comm, path);
    }
    return 1;
}

/* ===== openat / openat2 ===== */

static void openat_common(hook_fargs3_t *f, int path_idx, int flag_idx) {
    struct pt_regs *regs;
    char k[256];
    unsigned long flags;

    if (!bd_active()) return;
    if (!kf_cfu) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[path_idx]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[path_idx], 255)) return;

    flags = regs->r[flag_idx];
    if ((flags & 0x3UL) == 0) return;   /* O_RDONLY */

    if (module_guard(k)) {
        deny(f);
        report_block("mod", k);
        return;
    }
    if (!mio_mask_on(MIO_MASK_WRITE)) return;
    if (match_batch(k) != 0) {
        deny(f);
        report_block("mod", k);
    }
}

/*
 * openat 现在实际走 ufs_cb（挂在 __arm64_sys_openat 符号上），
 * openat_cb 留着做等价实现，换回表项钩法时能直接替换。
 */
__attribute__((unused))
static void openat_cb(hook_fargs3_t *f, void *u) {
    (void)u;
    openat_common(f, 1, 2);   /* sys_openat(dfd, filename, flags, mode) */
}

static void openat2_cb(hook_fargs3_t *f, void *u) {
    (void)u;
    openat_common(f, 1, 2);   /* sys_openat2(dfd, filename, how*, size) */
}

static void ufs_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    unsigned long flags;

    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[1]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[1], 255)) return;

    flags = regs->r[2];
    if ((flags & 0x3UL) == 0) return;

    if (module_guard(k)) {
        deny(f);
        report_block("mod", k);
        return;
    }
    if (!mio_mask_on(MIO_MASK_WRITE)) return;
    if (match_batch(k) != 0) {
        deny(f);
        report_block("mod", k);
    }
}

/* ===== unlinkat / rmdir / mkdirat ===== */

#define AT_REMOVEDIR 0x200

static void unlinkat_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    int is_dir;
    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;

    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[1]) return;

    /* AT_REMOVEDIR 区分删文件还是删目录，掩码是两位 */
    is_dir = ((int)regs->r[2] & AT_REMOVEDIR) != 0;
    if (is_dir) {
        if (!mio_mask_on(MIO_MASK_RMDIR)) return;
    } else {
        if (!mio_mask_on(MIO_MASK_DEL)) return;
    }

    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[1], 255)) return;

    if (module_guard(k)) {
        deny(f);
        report_block(is_dir ? "rmdir" : "del", k);
        return;
    }
    if (match_batch(k) != 0) {
        deny(f);
        report_block(is_dir ? "rmdir" : "del", k);
    }
}

/* sys_rmdir(pathname)：路径在 r[0] */
static void rmdir_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    if (!mio_mask_on(MIO_MASK_RMDIR)) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[0]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[0], 255)) return;

    if (module_guard(k)) {
        deny(f);
        report_block("rmdir", k);
        return;
    }
    if (match_batch(k) != 0) {
        deny(f);
        report_block("rmdir", k);
    }
}

/* sys_mkdirat(dfd, pathname, mode)：模块保护优先于掩码 */
static void mkdirat_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[1]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[1], 255)) return;

    if (module_guard(k)) {
        deny(f);
        report_block("mkdir", k);
        return;
    }
    if (!mio_mask_on(MIO_MASK_MKDIR)) return;
    if (match_batch(k) != 0) {
        deny(f);
        report_block("mkdir", k);
    }
}

/* creat(pathname, mode)：toybox touch 新建时走这条，路径在 r[0] */
static void creat_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[0]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[0], 255)) return;

    if (module_guard(k)) {
        deny(f);
        report_block("mod", k);
        return;
    }
    if (!mio_mask_on(MIO_MASK_WRITE)) return;
    if (match_batch(k) != 0) {
        deny(f);
        report_block("mod", k);
    }
}

/* ===== renameat2 ===== */

/* sys_renameat2(olddfd, oldname, newdfd, newname, flags) */
#define RENAME_NOREPLACE 0x1
#define RENAME_EXCHANGE  0x2

static void rename_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char oldk[256];
    char newk[256];
    int have_old = 0, have_new = 0;

    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    if (!mio_mask_on(MIO_MASK_REN)) return;
    regs = cb_regs(f);
    if (!regs) return;

    memset(oldk, 0, sizeof(oldk));
    memset(newk, 0, sizeof(newk));
    if (regs->r[1]) have_old = read_path(oldk, (const char *)regs->r[1], 255);
    if (regs->r[3]) have_new = read_path(newk, (const char *)regs->r[3], 255);
    if (!have_old && !have_new) return;

    if (have_old && module_guard(oldk)) {
        deny(f);
        report_block("ren", oldk);
        return;
    }
    if (have_new && module_guard(newk)) {
        deny(f);
        report_block("ren", newk);
        return;
    }
    /* 两边都要判：只拦一边可以被 rename 绕过去 */
    if (have_old && match_batch(oldk) != 0) {
        deny(f);
        report_block("ren", oldk);
        return;
    }
    if (have_new && match_batch(newk) != 0) {
        deny(f);
        report_block("ren", newk);
    }
    (void)RENAME_NOREPLACE;
    (void)RENAME_EXCHANGE;
}

/* ===== 其他 ===== */

static void blkopen_cb(hook_fargs3_t *f, void *u) {
    (void)u;
    if (!bd_active()) return;
    f->skip_origin = 1;
    f->ret = (uint64_t)(-1);
    g_blocked++;
}
static void blkwatch_cb(hook_fargs3_t *f, void *u) { (void)u; (void)f; }
static void blkioctl_cb(hook_fargs3_t *f, void *u) { (void)u; (void)f; }
static void symlink_cb(hook_fargs3_t *f, void *u) { (void)f; (void)u; }
static void symlink_cb2(hook_fargs3_t *f, void *u) { (void)f; (void)u; }

/* utimensat(dfd, pathname, times, flags)：touch 已存在文件走这里，路径在 r[1] */
static void utimensat_cb(hook_fargs3_t *f, void *u) {
    struct pt_regs *regs;
    char k[256];
    (void)u;
    if (!bd_active()) return;
    if (!kf_cfu) return;
    if (!g_module_protect) return;
    regs = cb_regs(f);
    if (!regs) return;
    if (!regs->r[1]) return;
    memset(k, 0, sizeof(k));
    if (!read_path(k, (const char *)regs->r[1], 255)) return;
    if (module_guard(k)) {
        deny(f);
        report_block("mod", k);
    }
}

static void kmod_cb(hook_fargs3_t *f, void *u) {
    (void)u;
    if (!bd_active()) return;
    f->skip_origin = 1; f->ret = (uint64_t)(-1); g_blocked++;
}

/* kill(pid, sig)：只盯 pid 1 / -1 加致命信号 */
static void kill_cb(hook_fargs1_t *f, void *u) {
    struct pt_regs *regs;
    (void)u;
    if (!bd_active()) return;
    regs = (struct pt_regs *)(unsigned long)f->arg0;
    if (!regs) return;
    if ((int)regs->r[0] != 1 && (int)regs->r[0] != -1) return;
    if ((int)regs->r[1] != 9 && (int)regs->r[1] != 15 && (int)regs->r[1] != 19) return;
    f->skip_origin = 1; f->ret = (uint64_t)(-1); g_blocked++;
}

/* tgkill(tgid, tid, sig)：sig 在 r[2] */
static void tgkill_cb(hook_fargs1_t *f, void *u) {
    struct pt_regs *regs;
    (void)u;
    if (!bd_active()) return;
    regs = (struct pt_regs *)(unsigned long)f->arg0;
    if (!regs) return;
    if ((int)regs->r[0] != 1 && (int)regs->r[0] != -1) return;
    if ((int)regs->r[2] != 9 && (int)regs->r[2] != 15 && (int)regs->r[2] != 19) return;
    f->skip_origin = 1; f->ret = (uint64_t)(-1); g_blocked++;
}

/* delete_module：只在 VU: 之后 10 秒内放行 */
static void all_block(hook_fargs2_t *f, void *u) {
    (void)u;
    if (g_unloading) return;
    if (bd_unlocked()) return;
    g_blocked++;
    f->skip_origin = 1; f->ret = (uint64_t)(-1);
}

/* load_module：回 -EPERM 比 -EBUSY 合适，也不卡加载器 */
static void mod_guard_cb(hook_fargs2_t *f, void *u) {
    (void)u;
    if (g_unloading) return;
    if (!bd_active()) return;
    f->skip_origin = 1; f->ret = (uint64_t)(-1); g_blocked++;
}

static void find_cb(hook_fargs2_t *f, void *u) {
    (void)u;
    if (g_unloading) return;
    if (!bd_active()) return;
    f->skip_origin = 1; f->ret = 0; g_blocked++;
}

/* ===== 注册和卸载 ===== */

#define NR_openat          56
#define NR_init_module     105
#define NR_finit_module    273
#define NR_kill            129
#define NR_tkill           130
#define NR_tgkill          131
#define NR_delete_module   106
#define NR_symlinkat       36
#define NR_renameat2       276
#define NR_openat2         437
#define NR_unlinkat        35
#define NR_rmdir           78
#define NR_mkdirat         34

static unsigned long g_sct;
static unsigned long g_fp[20];
static unsigned long g_unlinkat_addr;
static unsigned long g_rmdir_addr;
static unsigned long g_mkdirat_addr;
static unsigned long g_utimensat_addr;
static unsigned long g_creat_fp;

/*
 * 一律挂 __arm64_sys_* 符号本身，不换 sys_call_table 槽位。
 * toybox touch 走 NR 56 但不经过表里的槽位，换表项拦不住。
 */
static int hook_syscall(int idx, unsigned long addr, int argc, void *cb, void *after) {
    static const int nr_map[20] = {
        -1, -1, -1, NR_openat,
        NR_init_module, NR_finit_module,
        -1,
        NR_kill, NR_tkill, NR_tgkill,
        -1, -1,
        NR_delete_module,
        -1, -1, -1,
        NR_openat2,
        -1,
        NR_symlinkat, NR_renameat2
    };
    (void)nr_map;
    (void)idx;
    return hook_wrap((void *)addr, argc, cb, after, 0);
}

int mio_hooks_install(void) {
    unsigned long v;
    g_sct = kallsyms_lookup_name("sys_call_table");
    if (!g_sct) logke("[bd] WARN: sys_call_table not found, fallback to symbol hook\n");

    /* blkdev_open 各版本参数个数不同，逐级往上找 */
    g_hk[0] = kln_cfi("blkdev_open");
    if (g_hk[0]) g_hk_argc[0] = 2;
    else {
        g_hk[0] = kln_cfi("blkdev_get");
        if (g_hk[0]) g_hk_argc[0] = 3;
        else { g_hk[0] = kln_cfi("blkdev_get_by_dev"); if (g_hk[0]) g_hk_argc[0] = 4; }
    }
    g_hk[15] = kln_cfi("blkdev_get_by_dev");
    if (g_hk[15] && g_hk[15] != g_hk[0]) g_hk_argc[15] = 4;
    else g_hk[15] = 0;
    g_hk[1] = kln_cfi("blkdev_write_iter"); if (g_hk[1]) g_hk_argc[1] = 2;
    g_hk[2] = kln_cfi("blkdev_ioctl"); if (g_hk[2]) g_hk_argc[2] = 4;
    g_hk[3] = kln_cfi("__arm64_sys_openat"); if (g_hk[3]) g_hk_argc[3] = 1;
    g_hk[4] = kln_cfi("__arm64_sys_init_module"); if (g_hk[4]) g_hk_argc[4] = 1;
    g_hk[5] = kln_cfi("__arm64_sys_finit_module"); if (g_hk[5]) g_hk_argc[5] = 1;
    g_hk[7] = kln_cfi("__arm64_sys_kill"); if (g_hk[7]) g_hk_argc[7] = 1;
    g_hk[8] = kln_cfi("__arm64_sys_tkill"); if (g_hk[8]) g_hk_argc[8] = 1;
    g_hk[9] = kln_cfi("__arm64_sys_tgkill"); if (g_hk[9]) g_hk_argc[9] = 1;
    g_hk[10] = kln_cfi("load_module"); if (g_hk[10]) g_hk_argc[10] = 3;
    g_hk[11] = kln_cfi("find_module"); if (g_hk[11]) g_hk_argc[11] = 1;
    g_hk[12] = kln_cfi("__arm64_sys_delete_module"); if (g_hk[12]) g_hk_argc[12] = 1;
    g_hk[16] = kln_cfi("__arm64_sys_openat2"); if (g_hk[16]) g_hk_argc[16] = 1;
    g_hk[17] = kln_cfi("__arm64_sys_symlink"); if (g_hk[17]) g_hk_argc[17] = 1;
    g_hk[18] = kln_cfi("__arm64_sys_symlinkat"); if (g_hk[18]) g_hk_argc[18] = 1;
    g_hk[19] = kln_cfi("__arm64_sys_renameat2"); if (g_hk[19]) g_hk_argc[19] = 1;

    for (v = 0; v < 20; v++) {
        void *cb;
        if (v == 6 || v == 13 || v == 14) { g_hk_err[v] = 0; continue; }
        if (v == 0) cb = (void *)blkopen_cb;
        else if (v == 1) cb = (void *)blkwatch_cb;
        else if (v == 2) cb = (void *)blkioctl_cb;
        else if (v == 3) cb = (void *)ufs_cb;
        else if (v < 6) cb = (void *)kmod_cb;
        else if (v < 9) cb = (void *)kill_cb;
        else if (v == 9) cb = (void *)tgkill_cb;
        else if (v == 10) cb = (void *)mod_guard_cb;
        else if (v == 11) cb = (void *)find_cb;
        else if (v == 12) cb = (void *)all_block;
        else if (v == 15) cb = (void *)blkopen_cb;
        else if (v == 16) cb = (void *)openat2_cb;
        else if (v == 17) cb = (void *)symlink_cb2;
        else if (v == 18) cb = (void *)symlink_cb;
        else if (v == 19) cb = (void *)rename_cb;
        else cb = 0;
        if (!g_hk[v]) { g_hk_err[v] = 1; continue; }
        if (hook_syscall(v, g_hk[v], g_hk_argc[v], cb, 0) == HOOK_NO_ERR) g_hk_armed[v] = 1;
        else g_hk_err[v] = 2;
    }

    g_unlinkat_addr = kln_cfi("__arm64_sys_unlinkat");
    if (g_unlinkat_addr) {
        if (hook_wrap((void *)g_unlinkat_addr, 1, (void *)unlinkat_cb, 0, 0) == HOOK_NO_ERR) {
            g_unlinkat_ok = 1;
            logki("[bd] unlinkat hook ok\n");
        } else {
            logke("[bd] unlinkat hook FAILED\n");
        }
    } else {
        logke("[bd] WARN: unlinkat not found\n");
    }

    g_rmdir_addr = kln_cfi("__arm64_sys_rmdir");
    if (g_rmdir_addr) {
        if (hook_wrap((void *)g_rmdir_addr, 1, (void *)rmdir_cb, 0, 0) == HOOK_NO_ERR) {
            logki("[bd] rmdir hook ok\n");
        } else {
            logke("[bd] rmdir hook FAILED\n");
        }
    } else {
        logke("[bd] WARN: rmdir not found\n");
    }

    g_mkdirat_addr = kln_cfi("__arm64_sys_mkdirat");
    if (g_mkdirat_addr) {
        if (hook_wrap((void *)g_mkdirat_addr, 1, (void *)mkdirat_cb, 0, 0) == HOOK_NO_ERR) {
            logki("[bd] mkdirat hook ok\n");
        } else {
            logke("[bd] mkdirat hook FAILED\n");
        }
    } else {
        logke("[bd] WARN: mkdirat not found\n");
    }

    /* utimensat：touch 已存在文件时走这里 */
    g_utimensat_addr = kln_cfi("__arm64_sys_utimensat");
    if (g_utimensat_addr) {
        if (hook_wrap((void *)g_utimensat_addr, 1, (void *)utimensat_cb, 0, 0) == HOOK_NO_ERR) {
            logki("[bd] utimensat hook ok\n");
        } else {
            logke("[bd] utimensat hook FAILED\n");
        }
    } else {
        logke("[bd] WARN: utimensat not found\n");
    }

    /* creat：toybox touch 目标不存在时走这条 */
    {
        unsigned long creat_sym = kln_cfi("__arm64_sys_creat");
        if (creat_sym) {
            if (hook_wrap((void *)creat_sym, 1, (void *)creat_cb, 0, 0) == HOOK_NO_ERR) {
                g_creat_fp = creat_sym;
                logki("[bd] creat hook ok\n");
            } else {
                logke("[bd] creat hook FAILED\n");
            }
        } else {
            logke("[bd] WARN: __arm64_sys_creat not found\n");
        }
    }

    return 0;
}

/* cb 指针必须和安装时一致才能对上 */
void mio_hooks_uninstall(void) {
    int i;
    static void *cbs[20];
    cbs[0]  = (void *)blkopen_cb;
    cbs[1]  = (void *)blkwatch_cb;
    cbs[2]  = (void *)blkioctl_cb;
    cbs[3]  = (void *)ufs_cb;
    cbs[4]  = (void *)kmod_cb;
    cbs[5]  = (void *)kmod_cb;
    cbs[7]  = (void *)kill_cb;
    cbs[8]  = (void *)kill_cb;
    cbs[9]  = (void *)tgkill_cb;
    cbs[10] = (void *)mod_guard_cb;
    cbs[11] = (void *)find_cb;
    cbs[12] = (void *)all_block;
    cbs[15] = (void *)blkopen_cb;
    cbs[16] = (void *)openat2_cb;
    cbs[17] = (void *)symlink_cb2;
    cbs[18] = (void *)symlink_cb;
    cbs[19] = (void *)rename_cb;

    for (i = 0; i < 20; i++) {
        if (g_hk_armed[i] && g_hk[i]) {
            if (g_fp[i]) fp_hook_unwrap(g_fp[i], cbs[i], 0);
            else hook_unwrap((void *)g_hk[i], cbs[i], 0);
            g_hk[i] = 0; g_fp[i] = 0; g_hk_armed[i] = 0;
        }
    }
    if (g_unlinkat_ok && g_unlinkat_addr) {
        hook_unwrap((void *)g_unlinkat_addr, (void *)unlinkat_cb, 0);
        g_unlinkat_ok = 0;
    }
    if (g_rmdir_addr) {
        hook_unwrap((void *)g_rmdir_addr, (void *)rmdir_cb, 0);
        g_rmdir_addr = 0;
    }
    if (g_mkdirat_addr) {
        hook_unwrap((void *)g_mkdirat_addr, (void *)mkdirat_cb, 0);
        g_mkdirat_addr = 0;
    }
    if (g_utimensat_addr) {
        hook_unwrap((void *)g_utimensat_addr, (void *)utimensat_cb, 0);
        g_utimensat_addr = 0;
    }
    if (g_creat_fp) {
        fp_hook_unwrap(g_creat_fp, (void *)creat_cb, 0);
        g_creat_fp = 0;
    }
}
