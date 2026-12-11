#include "mio_common.h"

KPM_NAME("MioKPM");
KPM_VERSION(MIO_VERSION);
KPM_LICENSE("GPL-3.0");
KPM_AUTHOR("Mio");
KPM_DESCRIPTION("MioKPM kernel-level directory guard");

gtc_t kf_gtc;
cfu_t kf_cfu;
gtexe_t kf_getexe;
fput_t  kf_fput;
fpath_t kf_fpath;

unsigned int  g_on = 0;
unsigned long long g_unlock_at = 0;
unsigned long long g_last_bad = 0;
unsigned int  g_unloading = 0;
unsigned long g_blocked = 0;
unsigned int g_log_idx = 0;
unsigned int  g_module_protect = 0;
unsigned long g_module_blocked = 0;
int do_unlinkat_cb_installed = 0;
unsigned int  g_adb_alert = 0;
char          g_adb_alert_comm[16] = {0};
unsigned long long g_on_at = 0;
unsigned long long g_kt_ptr = 0;
unsigned int  g_narrow = 0;

unsigned int  g_unlinkat_ok = 0;

/* 下标对应 mio_hooks.c 的 hk_name() */
unsigned long g_hk[20] = {0};
int           g_hk_argc[20] = {0};
unsigned char g_hk_err[20] = {0};   /* 1 找不到符号 2 挂载失败 */
unsigned char g_hk_armed[20] = {0};

struct dyn_wl_entry g_dyn_wl[DYN_WL_MAX] = {0};
struct log_entry g_logs[MAX_LOG_CAP] = {0};
unsigned int g_log_cap = 16;

#define MIO_CTL_BUF_MAX (256 * 1024)
#define MIO_BATCH_MIN   2048

extern unsigned int g_last_hit;

/* 规则改动后重新拼批量表 */
static void rebuild_batch(void) {
    unsigned int i;
    int bl = 0, cap;
    char one[132];
    char *buf;

    cap = (int)(custom_rule_count() + 1) * 132;
    if (cap < MIO_BATCH_MIN) cap = MIO_BATCH_MIN;
    if (cap > MIO_CTL_BUF_MAX) cap = MIO_CTL_BUF_MAX;

    buf = (char *)mio_alloc((unsigned long)cap);
    if (!buf) return;
    memset(buf, 0, (unsigned long)cap);

    for (i = 0; ; i++) {
        int k = 0;
        if (!get_custom_rule(i, one, sizeof(one))) break;
        if (bl > cap - 140) break;
        while (one[k]) buf[bl++] = one[k++];
        buf[bl++] = 0x1f;
    }
    buf[bl] = 0;
    custom_rule_load(buf);
    mio_free(buf);
}

static int mio_check_pass(const char *a, int *consumed) {
    const char *p = MIO_PASS; int i = 0;
    if (!a) return 0;
    while (p[i]) { if (a[i] != p[i]) return 0; i++; }
    if (a[i] != ':') return 0;
    if (consumed) *consumed = i + 1;
    return 1;
}

/* 取冒号前一段，返回长度 */
static int parse_w_arg(const char *p, char *out, int max) {
    int i = 0;
    if (!p || max < 2) return -1;
    while (p[i] && p[i] != ':' && i < max - 1) { out[i] = p[i]; i++; }
    out[i] = 0;
    if (i == 0) return -1;
    return i;
}

static const char *hk_name(int v) {
    switch (v) {
    case 0: return "blkdev-open";
    case 1: return "blkdev-write";
    case 2: return "blkdev-ioctl";
    case 3: return "openat";
    case 4: return "init-module";
    case 5: return "finit-module";
    case 7: return "kill";
    case 8: return "tkill";
    case 9: return "tgkill";
    case 10: return "load-module";
    case 11: return "find-module";
    case 12: return "delete-module";
    case 15: return "blkdev-get";
    case 16: return "openat2";
    case 17: return "symlink";
    case 18: return "symlinkat";
    case 19: return "renameat2";
    }
    return "unknown";
}

/* 十进制输出，返回长度不含 NUL */
static int u2s(char *b, unsigned long long x) {
    char t[24]; int ti = 0, l = 0;
    if (x == 0) { b[l++] = '0'; b[l] = 0; return l; }
    do { t[ti++] = '0' + (x % 10); x /= 10; } while (x);
    while (ti) b[l++] = t[--ti];
    b[l] = 0;
    return l;
}

static long init_fn(const char *a, const char *e, void *__user r) {
    unsigned long v;
    (void)a; (void)e; (void)r;
    logki("[bd] module init (%s)\n", MIO_VERSION);

    if (!kallsyms_lookup_name) { logke("[bd] no kallsyms\n"); return -1; }

    kf_gtc = (gtc_t)kln_cfi("__get_task_comm");
    if (!kf_gtc) logke("[bd] WARN: __get_task_comm not found\n");

    /* 各版本叫法不同，依次试 */
    v = kln_cfi("_copy_from_user");
    if (!v) v = kln_cfi("copy_from_user");
    if (!v) v = kln_cfi("__arch_copy_from_user");
    kf_cfu = (cfu_t)v;
    if (!kf_cfu) logke("[bd] WARN: copy_from_user not found\n");

    g_kt_ptr = (unsigned long long)kln_cfi("ktime_get");
    if (!g_kt_ptr) logke("[bd] WARN: ktime_get not found\n");

    //解析分配器
    mio_alloc_init();

    kf_getexe = (gtexe_t)kallsyms_lookup_name("get_task_exe_file");
    kf_fput = (fput_t)kallsyms_lookup_name("fput");
    kf_fpath = (fpath_t)kallsyms_lookup_name("file_path");
    if (!kf_getexe || !kf_fput || !kf_fpath) logke("[bd] WARN: exe anchor unavailable\n");


    g_narrow = (!kf_cfu) ? 1 : 0;
    if (g_narrow) logke("[bd] DEGRADE: copy_from_user unavailable\n");

    mio_hooks_install();

    g_unloading = 0;
    logki("[bd] hooks loaded\n");
    logki("[bd] awaiting activation\n");
    return 0;
}

static long exit_fn(void *__user r) {
    (void)r;
    if (!bd_unlocked()) bd_panic("[bd] tamper: unload without fresh unlock");
    g_unlock_at = 0;
    g_unloading = 1;
    bd_store_release(&g_on, 0);

    mio_hooks_uninstall();
    custom_rule_clear();
    custom_rule_free_all();

    logki("[bd] module unloaded\n");
    return 0;
}

static long ctl_fn(const char *a, char *__user o, int n) {
    int off = 0;
    const char *cmd = 0;

    if (!a || !a[0]) {
        mio_reply(o, n, g_on ? "on\n" : "off\n", -1);
        return 0;
    }

    //免密码启动
    if (a[0] == 'B' && a[1] == ':') {
        const char *p;
        char upd[128];
        g_module_protect = 1;
        custom_rule_clear();
        if (a[2]) {
            p = a + 2;
            while (*p) {
                const char *st = p;
                while (*p && *p != 0x1f) p++;
                if (p > st && (p - st) < 127) {
                    int k = 0;
                    while (st + k < p && k < 126) { upd[k] = st[k]; k++; }
                    upd[k] = 0;
                    add_custom_rule(upd);
                }
                if (*p == 0x1f) p++;
            }
        }
        if (!bd_on()) {
            g_on_at = bd_now();
            bd_store_release(&g_on, 1);
            logki("[bd] protection ON (auto boot) + module protect\n");
        }
        mio_reply(o, n, "on\n", -1);
        return 0;
    }

    if (!mio_check_pass(a, &off)) {
        unsigned long long now = bd_now();
        /* 5 秒一条，防刷屏 */
        if (!g_last_bad || (long long)(now - g_last_bad) >= 5000000000LL) {
            logke("[bd] AUTH FAIL: bad password\n");
            g_last_bad = now;
        }
        mio_reply(o, n, "deny\n", -1);
        return -1;
    }

    cmd = a + off;

    /* 动态白名单 W: */
    if (cmd[0] == 'W' && cmd[1] == ':') {
        const char *p = cmd + 2;
        if (p[0] == 'A' && p[1] == ':') {
            char comm[16], exe[32], uidbuf[16];
            int alen, blen, clen;
            unsigned int uid = 0xFFFFFFFFu;   /* 不限 uid */
            p += 2;
            alen = parse_w_arg(p, comm, sizeof(comm));
            if (alen < 0) { mio_reply(o, n, "err\n", -1); return -1; }
            p += alen; if (*p == ':') p++;
            blen = parse_w_arg(p, exe, sizeof(exe));
            if (blen < 0) { mio_reply(o, n, "err\n", -1); return -1; }
            p += blen; if (*p == ':') p++;
            clen = parse_w_arg(p, uidbuf, sizeof(uidbuf));
            if (clen > 0) {
                if (uidbuf[0] == '-' && uidbuf[1] == '1') uid = 0xFFFFFFFFu;
                else {
                    unsigned int v = 0; int k = 0;
                    while (uidbuf[k] >= '0' && uidbuf[k] <= '9') { v = v * 10 + (uidbuf[k] - '0'); k++; }
                    uid = v;
                }
            }
            /* "-" 表示该项不参与匹配 */
            if (comm[0] == '-' && comm[1] == 0) comm[0] = 0;
            if (exe[0] == '-' && exe[1] == 0) exe[0] = 0;
            if (dyn_wl_add(comm, exe, uid) == 0) {
                logki("[bd] dynwl add: comm=%s exe=%s uid=%u\n", comm, exe, uid);
                mio_reply(o, n, "ok\n", -1);
                return 0;
            }
            mio_reply(o, n, "full\n", -1);
            return -1;
        }
        if (p[0] == 'D' && p[1] == ':') {
            char comm[16];
            p += 2;
            if (parse_w_arg(p, comm, sizeof(comm)) < 0) { mio_reply(o, n, "err\n", -1); return -1; }
            if (dyn_wl_del(comm) == 0) {
                logki("[bd] dynwl del: %s\n", comm);
                mio_reply(o, n, "ok\n", -1);
                return 0;
            }
            mio_reply(o, n, "none\n", -1);
            return -1;
        }
        if (p[0] == 'Q') {
            char b[768]; int l = 0; int i;
            for (i = 0; i < DYN_WL_MAX; i++) {
                if (!g_dyn_wl[i].used) continue;
                if (l > (int)sizeof(b) - 48) break;
                { int k = 0; while (g_dyn_wl[i].comm[k] && l < (int)sizeof(b) - 32) b[l++] = g_dyn_wl[i].comm[k++]; }
                b[l++] = ',';
                { int k = 0; while (g_dyn_wl[i].exe_base[k] && l < (int)sizeof(b) - 32) b[l++] = g_dyn_wl[i].exe_base[k++]; }
                b[l++] = ',';
                if (g_dyn_wl[i].uid == 0xFFFFFFFFu) { b[l++] = '-'; b[l++] = '1'; }
                else l += u2s(b + l, g_dyn_wl[i].uid);
                b[l++] = '\n';
            }
            b[l] = 0;
            if (!l) { mio_reply(o, n, "ok\n", -1); return 0; }
            mio_reply(o, n, b, l);
            return 0;
        }
        if (p[0] == 'C') {
            dyn_wl_clear();
            logki("[bd] dynwl clear\n");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        mio_reply(o, n, "err\n", -1);
        return -1;
    }

    /* 状态 S */
    if (cmd[0] == 'S' && (cmd[1] == 0 || cmd[1] == 10)) {
        char b[64]; int l = 0;
        b[l++] = g_on ? '1' : '0';
        b[l++] = ',';
        l += u2s(b + l, g_blocked);
        if (g_narrow) { b[l++] = ','; b[l++] = 'D'; }
        b[l] = 0;
        mio_reply(o, n, b, l);
        return 0;
    }

    /* 模块目录保护 M: */
    if (cmd[0] == 'M' && cmd[1] == ':' && cmd[2]) {
        if (cmd[2] == '1') {
            g_module_protect = 1;
            custom_rule_load("");   /* 模块保护走独立路径 */
            logki("[bd] module protect ON\n");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == '0') {
            g_module_protect = 0;
            g_adb_alert = 0;
            logki("[bd] module protect OFF\n");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'Q') {
            char b[64]; int l = 0;
            b[l++] = g_module_protect ? '1' : '0';
            b[l++] = ',';
            l += u2s(b + l, g_module_blocked);
            b[l] = 0;
            mio_reply(o, n, b, l);
            return 0;
        }
    }

    /* 告警 A: */
    if (cmd[0] == 'A' && cmd[1] == ':' && cmd[2]) {
        if (cmd[2] == 'Q') {
            char b[80]; int l = 0;
            b[l++] = g_adb_alert ? '1' : '0';
            b[l++] = ',';
            if (g_adb_alert && g_adb_alert_comm[0]) {
                int ci = 0;
                while (ci < 15 && g_adb_alert_comm[ci] && l < (int)sizeof(b) - 4) b[l++] = g_adb_alert_comm[ci++];
            } else {
                b[l++] = '-';
            }
            b[l] = 0;
            mio_reply(o, n, b, l);
            return 0;
        }
        if (cmd[2] == 'R') {
            g_adb_alert = 0;
            g_adb_alert_comm[0] = 0;
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
    }

    /* 版本 V:Q */
    if (cmd[0] == 'V' && cmd[1] == ':' && cmd[2] == 'Q') {
        mio_reply(o, n, MIO_VERSION "\n", -1);
        return 0;
    }

    /* hook 状态 F:Q，只报挂不上的 */
    if (cmd[0] == 'F' && cmd[1] == ':' && cmd[2] == 'Q') {
        char b[768]; int l = 0; int v;
        for (v = 0; v < 20; v++) {
            const char *nm;
            if (v == 17) continue;
            if (!g_hk_err[v]) continue;
            nm = hk_name(v);
            if (l > (int)sizeof(b) - 32) break;
            while (*nm && l < (int)sizeof(b) - 8) b[l++] = *nm++;
            b[l++] = ',';
            b[l++] = '0' + g_hk_err[v];
            b[l++] = '\n';
        }
        /* unlinkat 单独记账 */
        if (!g_unlinkat_ok && l < (int)sizeof(b) - 16) {
            const char *nm = "unlinkat";
            while (*nm && l < (int)sizeof(b) - 8) b[l++] = *nm++;
            b[l++] = ',';
            b[l++] = '1';
            b[l++] = '\n';
        }

        if (!g_hk_armed[12] && l < (int)sizeof(b) - 24) {
            const char *nm = "delete-module";
            while (*nm && l < (int)sizeof(b) - 8) b[l++] = *nm++;
            b[l++] = ','; b[l++] = '1'; b[l++] = '\n';
        }
        if (!l) { mio_reply(o, n, "ok\n", -1); return 0; }
        b[l] = 0;
        mio_reply(o, n, b, l);
        return 0;
    }

    /* 拦截记录 R: */
    if (cmd[0] == 'R' && cmd[1] == ':' && cmd[2]) {
        if (cmd[2] == 'C') {
            log_clear();
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'S' && cmd[3] == ':') {
            int v = 0; int k = 4;
            while (cmd[k] >= '0' && cmd[k] <= '9') { v = v * 10 + (cmd[k] - '0'); k++; }
            if (v < 1) v = 16;
            log_set_cap((unsigned int)v);
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'Q') {
            char b[2048];
            int l;
            memset(b, 0, sizeof(b));
            l = log_dump(b, sizeof(b) - 1);
            if (l <= 0) { mio_reply(o, n, "ok\n", -1); return 0; }
            b[l] = 0;
            mio_reply(o, n, b, l);
            return 0;
        }
    }

    /* 主防护 VT: VD: VU: */
    if (cmd[0] == 'V' && (cmd[1] == 'T' || cmd[1] == 'U' || cmd[1] == 'D') && cmd[2] == ':') {
        if (cmd[1] == 'U') {
            g_unlock_at = bd_now();
            logki("[bd] unlock ok (10s window)\n");
            mio_reply(o, n, "unlock\n", -1);
            return 0;
        }
        if (cmd[1] == 'D') {
            g_unlock_at = 0;
            bd_store_release(&g_on, 0);
            g_adb_alert = 0;
            logki("[bd] protection OFF\n");
            mio_reply(o, n, "off\n", -1);
            return 0;
        }
        g_unlock_at = 0;
        if (!bd_on()) {
            g_on_at = bd_now();
            bd_store_release(&g_on, 1);
            logki("[bd] protection ON (drain 5s, blocked=%lu)\n", g_blocked);
        }
        logki("[bd] activation ok\n");
        mio_reply(o, n, "on\n", -1);
        return 0;
    }

    /* 自定义目录 D: */
    if (cmd[0] == 'D' && cmd[1] == ':') {
        if (cmd[2] == '1') {
            g_storage_protect = 1;
            mio_reply(o, n, "on\n", -1);
            return 0;
        }
        if (cmd[2] == '0') {
            g_storage_protect = 0;
            mio_reply(o, n, "off\n", -1);
            return 0;
        }
        if (cmd[2] == 'A' && cmd[3] == ':') {
            int rc = add_custom_rule(cmd + 4);
            if (rc < 0) {
                mio_reply(o, n, "err\n", -1);
                return -1;
            }
            rebuild_batch();
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'D' && cmd[3] == ':') {
            del_custom_rule(cmd + 4);
            rebuild_batch();
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'C') {
            custom_rule_clear();
            custom_rule_load("");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'L') {
            //列出全部规则
            char *b;
            char one[132];
            int l = 0, cap;
            unsigned int i;
            cap = (int)(custom_rule_count() + 1) * 132;
            if (cap > MIO_CTL_BUF_MAX) cap = MIO_CTL_BUF_MAX;
            b = (char *)mio_alloc((unsigned long)cap);
            if (!b) { mio_reply(o, n, "err\n", -1); return -1; }
            memset(b, 0, (unsigned long)cap);
            for (i = 0; ; i++) {
                if (!get_custom_rule(i, one, sizeof(one))) break;
                if (l > cap - 140) break;
                { int k = 0; while (one[k]) b[l++] = one[k++]; }
                b[l++] = '\n';
            }
            b[l] = 0;
            mio_reply(o, n, l ? b : "ok\n", l ? l : -1);
            mio_free(b);
            return 0;
        }
        if (cmd[2] == 'Q') {
            /* 首行 开关,条数 */
            char *b;
            char one[132];
            int l = 0, cap;
            unsigned int i;
            cap = (int)(custom_rule_count() + 2) * 132;
            if (cap > MIO_CTL_BUF_MAX) cap = MIO_CTL_BUF_MAX;
            b = (char *)mio_alloc((unsigned long)cap);
            if (!b) { mio_reply(o, n, "err\n", -1); return -1; }
            memset(b, 0, (unsigned long)cap);
            b[l++] = g_storage_protect ? '1' : '0';
            b[l++] = ',';
            l += u2s(b + l, custom_rule_count());
            b[l++] = '\n';
            for (i = 0; ; i++) {
                if (!get_custom_rule(i, one, sizeof(one))) break;
                if (l > cap - 140) break;
                { int k = 0; while (one[k]) b[l++] = one[k++]; }
                b[l++] = '\n';
            }
            b[l] = 0;
            mio_reply(o, n, b, l);
            mio_free(b);
            return 0;
        }

        if (cmd[2] == 'B' && cmd[3] == ':') {
            const char *p = cmd + 4;
            int bl = 0, cap;
            char *buf;

            cap = (int)strlen(cmd + 4) + 16;
            if (cap < MIO_BATCH_MIN) cap = MIO_BATCH_MIN;
            if (cap > MIO_CTL_BUF_MAX) cap = MIO_CTL_BUF_MAX;

            buf = (char *)mio_alloc((unsigned long)cap);
            if (!buf) { mio_reply(o, n, "err\n", -1); return -1; }
            memset(buf, 0, (unsigned long)cap);
            custom_rule_clear();

            while (*p && bl < cap - 8) {
                const char *st = p;
                while (*p && *p != 0x1f) p++;
                if (p > st && (p - st) < 127) {
                    int k = 0;
                    while (st + k < p && bl < cap - 2) buf[bl++] = st[k++];
                    buf[bl++] = 0x1f;
                }
                if (*p == 0x1f) p++;
            }
            buf[bl] = 0;
            custom_rule_load(buf);
            mio_free(buf);
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
    }

    /* 掩码 E: */
    if (cmd[0] == 'E' && cmd[1] == ':' && cmd[2]) {
        if (cmd[2] == 'Q') {
            char b[16]; int l = 0;
            unsigned int m = g_storage_mask;
            char t[8]; int ti = 0;
            do { int d = m & 0xF; t[ti++] = (char)(d < 10 ? '0' + d : 'a' + (d - 10)); m >>= 4; } while (m);
            while (ti) b[l++] = t[--ti];
            b[l] = 0;
            mio_reply(o, n, b, l);
            return 0;
        }
        if (cmd[2] == 'O') {
            g_storage_mask = 0;
            logki("[bd] storage mask = 0 (all off)\n");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'A') {
            g_storage_mask = MIO_MASK_ALL;
            logki("[bd] storage mask = 0x1F (all on)\n");
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
        if (cmd[2] == 'S' && cmd[3] == ':') {
            unsigned int mask = 0;
            int i = 4;
            int digits = 0;
            if (cmd[i] == '0' && (cmd[i + 1] == 'x' || cmd[i + 1] == 'X')) i += 2;   /* 0x 可省 */
            while (cmd[i]) {
                int d;
                if (cmd[i] >= '0' && cmd[i] <= '9') d = cmd[i] - '0';
                else if (cmd[i] >= 'a' && cmd[i] <= 'f') d = 10 + (cmd[i] - 'a');
                else if (cmd[i] >= 'A' && cmd[i] <= 'F') d = 10 + (cmd[i] - 'A');
                else break;
                mask = (mask << 4) | (unsigned int)d;
                digits++;
                i++;
            }
            if (!digits) { mio_reply(o, n, "err\n", -1); return -1; }   /* 别把空串当 0 */
            if (mask & ~MIO_MASK_ALL) mask &= MIO_MASK_ALL;
            g_storage_mask = mask;
            logki("[bd] storage mask = 0x%x\n", mask);
            mio_reply(o, n, "ok\n", -1);
            return 0;
        }
    }

    {
        unsigned long long now = bd_now();
        if (!g_last_bad || (long long)(now - g_last_bad) >= 5000000000LL) {
            logke("[bd] rejected unknown ctl\n");
            g_last_bad = now;
        }
    }
    mio_reply(o, n, "err\n", -1);
    return -1;
}

KPM_INIT(init_fn); KPM_CTL0(ctl_fn); KPM_EXIT(exit_fn);
