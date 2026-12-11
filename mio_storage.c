#include "mio_common.h"

//拦截
#define DANGER_COUNT 38
#define ROOT_ONLY 1
#define DANGER 0

static const struct {
    char path[24];
    unsigned char kind;
} DANGER_TABLE[DANGER_COUNT] = {
    { "/",                     DANGER },
    { "/system",               DANGER },
    { "/system_ext",           DANGER },
    { "/vendor",               DANGER },
    { "/vendor_dlkm",          DANGER },
    { "/odm",                  DANGER },
    { "/odm_dlkm",             DANGER },
    { "/product",              DANGER },
    { "/apex",                 DANGER },
    { "/data",                 ROOT_ONLY },
    { "/data/adb",             DANGER },
    { "/data/app",             DANGER },
    { "/data/dalvik-cache",    DANGER },
    { "/data/misc",            DANGER },
    { "/data/system",          DANGER },
    { "/data/data",            DANGER },
    { "/data/user",            DANGER },
    { "/data/user_de",         DANGER },
    { "/data/media/0/Android", DANGER },
    { "/storage",              ROOT_ONLY },
    { "/storage/emulated",     ROOT_ONLY },
    { "/storage/emulated/0",   ROOT_ONLY },
    { "/data/media/0",         ROOT_ONLY },
    { "/sdcard",               ROOT_ONLY },
    { "/mnt",                  DANGER },
    { "/proc",                 DANGER },
    { "/sys",                  DANGER },
    { "/dev",                  DANGER },
    { "/root",                 DANGER },
    { "/config",               DANGER },
    { "/cust",                 DANGER },
    { "/my_product",           DANGER },
    { "/my_heytap",            DANGER },
    { "/metadata",             DANGER },
    { "/lost+found",           DANGER },
    { "/acct",                 DANGER },
    { "/tmp",                  DANGER },
    { "/bootstrap",            DANGER }
};

struct custom_rule { char prefix[128]; unsigned int used; };

static struct custom_rule *g_rules = 0;
static unsigned int g_rule_cap = 0;     /* 已分配槽位 */
static unsigned int g_rule_used = 0;    /* 用到哪，中间可能有空洞 */

#define RULE_CHUNK_MIN 16

unsigned int g_storage_protect = 0;
unsigned int g_storage_mask = 0x0F;  /* 默认开写/删文件/删目录/重命名 */
unsigned int g_last_hit = 0;         /* 诊断：最近命中哪条危险规则 */

/* 需要时扩容，一次翻倍，上限防呆 */
static int rule_reserve(void) {
    struct custom_rule *nr;
    unsigned int ncap, i;

    if (g_rule_used < g_rule_cap) return 0;

    ncap = (g_rule_cap == 0) ? RULE_CHUNK_MIN : g_rule_cap * 2;
    if (ncap > 65536u) return -1;

    if (g_rules == 0) {
        nr = (struct custom_rule *)mio_alloc((unsigned long)ncap * sizeof(struct custom_rule));
    } else {
        nr = (struct custom_rule *)mio_realloc(g_rules,
                (unsigned long)g_rule_cap * sizeof(struct custom_rule),
                (unsigned long)ncap * sizeof(struct custom_rule));
    }
    if (!nr) {
        logke("[bd] rule alloc failed (cap=%u)\n", ncap);
        return -1;
    }
    for (i = g_rule_cap; i < ncap; i++) {
        memset(&nr[i], 0, sizeof(struct custom_rule));
    }
    g_rules = nr;
    g_rule_cap = ncap;
    logki("[bd] rule table grown to %u\n", ncap);
    return 0;
}

/* p 是否等于 t 或在 t 之下；volatile 读防止编译器合并/重排 */
static int match_root(const char *p, const char *t) {
    const volatile char *vp = (const volatile char *)p;
    const volatile char *vt = (const volatile char *)t;
    int k;
    int diff = 0;
    for (k = 0; k < 23; k++) {
        int tc = vt[k];
        if (diff == 0) {
            unsigned char a = (unsigned char)vp[k];
            unsigned char b = (unsigned char)tc;
            if (b == 0) {
                diff = (a == 0 || a == '/') ? 0 : 1;
            } else if (a != b) {
                diff = 1;
            }
        }
        if (tc == 0) break;
    }
    return diff == 0;
}

/*
 * DANGER 整棵子树都不许加，ROOT_ONLY 只拒它自己。
 * 例：/data 不能整个保护，但 /data/local/tmp 可以。
 */
static int is_critical_path(const char *p) {
    int i;
    int plen = 0;
    int root_only_hit = 0;
    int exact_hit = 0;

    if (!p || p[0] != '/') return 1;
    if (p[1] == 0) return 1;
    while (p[plen]) plen++;

    for (i = 0; i < DANGER_COUNT; i++) {
        const char *t = DANGER_TABLE[i].path;
        int kind = DANGER_TABLE[i].kind;
        int tl = 0;
        if (t[0] == '/' && t[1] == 0) continue;
        if (!match_root(p, t)) continue;
        g_last_hit = (unsigned int)i;
        while (t[tl]) tl++;
        if (kind == DANGER) return 1;
        if (plen == tl) exact_hit = 1;
        else root_only_hit = 1;
    }

    if (exact_hit) return 1;
    if (root_only_hit) return 0;
    return 0;
}

/* 折叠重复 '/'，去掉末尾 '/'，返回长度，0 表示非法 */
static int normalize(const char *src, char *dst, int max) {
    int i = 0, j = 0;
    if (!src || !dst || max < 4) return 0;
    if (src[0] != '/') return 0;
    while (src[i] && j < max - 1) {
        if (src[i] == '/' && src[i + 1] == '/') { i++; continue; }
        dst[j++] = src[i++];
    }
    dst[j] = 0;
    while (j > 1 && dst[j - 1] == '/') dst[--j] = 0;
    if (j <= 1) return 0;
    return j;
}

int add_custom_rule(const char *path) {
    char norm[128];
    int n, rc;
    unsigned int i;

    n = normalize(path, norm, sizeof(norm));
    if (n == 0) return -1;
    if (is_critical_path(norm)) {
        logke("[bd] refuse critical path: %s\n", norm);
        return -1;
    }

    /* 已存在算成功，保持幂等 */
    for (i = 0; i < g_rule_used; i++) {
        if (g_rules[i].used && strcmp(g_rules[i].prefix, norm) == 0) return 0;
    }
    /* 先填空洞，避免下标一直涨 */
    for (i = 0; i < g_rule_used; i++) {
        if (!g_rules[i].used) {
            memcpy(g_rules[i].prefix, norm, (unsigned long)n + 1);
            g_rules[i].used = 1;
            logki("[bd] Custom rule added (slot %u): %s\n", i, norm);
            return 0;
        }
    }

    rc = rule_reserve();
    if (rc != 0) return -2;

    memcpy(g_rules[g_rule_used].prefix, norm, (unsigned long)n + 1);
    g_rules[g_rule_used].used = 1;
    logki("[bd] Custom rule added (slot %u): %s\n", g_rule_used, norm);
    g_rule_used++;
    return 0;
}

int del_custom_rule(const char *path) {
    char norm[128];
    unsigned int i;
    int found = 0;
    if (normalize(path, norm, sizeof(norm)) == 0) return -1;
    for (i = 0; i < g_rule_used; i++) {
        if (g_rules[i].used && strcmp(g_rules[i].prefix, norm) == 0) {
            g_rules[i].used = 0;
            g_rules[i].prefix[0] = 0;
            logki("[bd] Custom rule removed: %s\n", norm);
            found = 1;
        }
    }
    /* 尾部空槽一起收掉 */
    while (g_rule_used > 0 && !g_rules[g_rule_used - 1].used) {
        g_rule_used--;
    }
    return found ? 0 : -1;
}

void custom_rule_clear(void) {
    unsigned int i;
    for (i = 0; i < g_rule_used; i++) {
        g_rules[i].used = 0;
        g_rules[i].prefix[0] = 0;
    }
    g_rule_used = 0;
}

unsigned int custom_rule_count(void) {
    unsigned int i, c = 0;
    for (i = 0; i < g_rule_used; i++) if (g_rules[i].used) c++;
    return c;
}

int get_custom_rule(unsigned int idx, char *out, int max) {
    unsigned int i, seen = 0;
    int j;
    if (!out || max < 4) return 0;
    for (i = 0; i < g_rule_used; i++) {
        if (!g_rules[i].used) continue;
        if (seen++ != idx) continue;
        for (j = 0; g_rules[i].prefix[j] && j < max - 1; j++) out[j] = g_rules[i].prefix[j];
        out[j] = 0;
        return 1;
    }
    return 0;
}

/* 线性前缀匹配，hook 路径上走下面的哈希版 */
int match_storage(const char *path) {
    unsigned int i;
    if (!g_storage_protect) return -1;
    if (!path || path[0] != '/') return -1;
    for (i = 0; i < g_rule_used; i++) {
        int j = 0;
        if (!g_rules[i].used) continue;
        while (g_rules[i].prefix[j] && path[j] == g_rules[i].prefix[j]) j++;
        if (g_rules[i].prefix[j] == 0 && (path[j] == 0 || path[j] == '/')) return (int)i;
    }
    return -1;
}

/*
 * 批量匹配：规则拼成 0x1f 分隔的串放进哈希表，
 * 判断时把路径一级级往上削着查，一次 syscall 要判多条路径也不至于太慢。
 */

#define BATCH_MAGIC 0x4D494F42u  /* "MIOB" */
#define BK_MIN_BITS 10           /* 起步 1024 桶 */
#define BK_MAX_BITS 16           /* 上限 65536 桶 */

struct bkey { unsigned long hash; unsigned int len; unsigned int used; };

static struct bkey *g_bk = 0;
static unsigned int g_bk_bits = 0;   /* 桶数 log2，0 表示未分配 */
static unsigned long g_bk_magic = 0;
static unsigned int g_bk_gen = 0;

static unsigned int bk_mask(void) {
    return (1u << g_bk_bits) - 1u;
}

/* FNV-1a 64 */
unsigned long mio_hash(const char *s, unsigned long len) {
    unsigned long h = 1469598103934665603UL;
    unsigned long i;
    for (i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 1099511628211UL;
    }
    return h;
}

/* 按条目数选桶数，负载因子 0.5 */
static int bk_reserve(unsigned int entries) {
    unsigned int need_bits = BK_MIN_BITS;
    unsigned int cap;

    while ((1u << need_bits) < entries * 2u && need_bits < BK_MAX_BITS) need_bits++;

    if (g_bk && g_bk_bits == need_bits) return 0;

    cap = 1u << need_bits;
    {
        struct bkey *nb;
        if (g_bk == 0) {
            nb = (struct bkey *)mio_alloc((unsigned long)cap * sizeof(struct bkey));
        } else {
            nb = (struct bkey *)mio_realloc(g_bk,
                    (unsigned long)(1u << g_bk_bits) * sizeof(struct bkey),
                    (unsigned long)cap * sizeof(struct bkey));
        }
        if (!nb) {
            /* 失败就留旧表，宁可少认几条 */
            logke("[bd] bk alloc failed (cap=%u)\n", cap);
            return -1;
        }
        g_bk = nb;
    }
    memset(g_bk, 0, (unsigned long)cap * sizeof(struct bkey));
    g_bk_bits = need_bits;
    return 0;
}

static void bk_insert(unsigned long h, unsigned int len) {
    unsigned int mask = bk_mask();
    struct bkey *k = &g_bk[h & mask];
    unsigned int tries = 0;
    while (k->used && tries < mask) {
        if (k->hash == h && k->len == len) return;
        k = &g_bk[(h + (++tries)) & mask];
    }
    if (k->used) return;
    k->hash = h;
    k->len = len;
    k->used = 1;
    g_bk_gen++;
}

int custom_rule_load(const char *packed) {
    unsigned int i = 0, start = 0, entries = 0;

    if (!packed) return -1;
    g_bk_magic = 0;
    g_bk_gen = 0;

    /* 先数条目，一次分配到位 */
    while (packed[i]) {
        if (packed[i] == 0x1f) entries++;
        i++;
        if (i > (256u * 1024u)) break;
    }
    entries++;

    if (bk_reserve(entries) != 0) return -1;
    memset(g_bk, 0, ((unsigned long)1u << g_bk_bits) * sizeof(struct bkey));

    i = 0;
    start = 0;
    while (1) {
        if (packed[i] == 0x1f || packed[i] == 0) {
            unsigned int len = i - start;
            if (len > 1) bk_insert(mio_hash(packed + start, len), len);
            start = i + 1;
            if (packed[i] == 0) break;
        }
        i++;
        if (i > (256u * 1024u)) break;
    }
    g_bk_magic = BATCH_MAGIC;
    logki("[bd] batch rules compiled: %u (bits=%u)\n", g_bk_gen, g_bk_bits);
    return (int)g_bk_gen;
}

int match_batch(const char *path) {
    unsigned long plen, h;
    unsigned int mask, tries;

    if (!g_storage_protect) return 0;
    if (!path || path[0] != '/') return 0;
    if (g_bk_magic != BATCH_MAGIC || !g_bk) return 0;

    mask = bk_mask();
    plen = strlen(path);
    while (plen >= 1) {
        h = mio_hash(path, plen);
        for (tries = 0; tries < 8; tries++) {
            struct bkey *k = &g_bk[(h + tries) & mask];
            if (!k->used) break;
            if (k->hash == h && k->len == plen) return 1;
        }
        while (plen > 1 && path[plen - 1] != '/') plen--;
        if (plen <= 1) break;
        plen--;
    }
    return 0;
}

/* 规则表和哈希表的堆都得还，exit 时不调会漏 */
void custom_rule_free_all(void) {
    g_bk_magic = 0;
    g_bk_gen = 0;
    if (g_bk) {
        mio_free(g_bk);
        g_bk = 0;
    }
    g_bk_bits = 0;
    if (g_rules) {
        mio_free(g_rules);
        g_rules = 0;
    }
    g_rule_cap = 0;
    g_rule_used = 0;
}
