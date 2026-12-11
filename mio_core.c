#include "mio_common.h"

/* 哨兵：长度比规则短，内容也不像路径，避免误判成空串匹配 */
static const char MIO_GUARD[] = "!mio-guard-empty!";
#define MIO_GUARD_LEN (sizeof(MIO_GUARD) - 1)

/* KPM 里没有 libc */
void *memcpy(void *dst, const void *src, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (unsigned long i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memset(void *dst, int c, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    for (unsigned long i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}
int strcmp(const char *s1, const char *s2) {
    while (*s1 && *s1 == *s2) { s1++; s2++; }
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}
char *strstr(const char *haystack, const char *needle) {
    if (!*needle) return (char *)haystack;
    for (; *haystack; haystack++) {
        const char *h = haystack, *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return (char *)haystack;
    }
    return 0;
}
unsigned long strlen(const char *s) {
    unsigned long n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

/* 内核态 sp_el0 就是当前 task_struct */
void *get_cur(void){void *t;__asm__("mrs %0,sp_el0":"=r"(t));return t;}
void bd_mb(void){ __asm__ __volatile__("dmb ish" ::: "memory"); }
void bd_store_release(unsigned int *p, unsigned int v){ bd_mb(); *(volatile unsigned int *)p = v; }
unsigned int bd_load_acquire(unsigned int *p){ unsigned int v = *(volatile unsigned int *)p; bd_mb(); return v; }
long long bd_now(void){ if (!g_kt_ptr) return 0; return ((long long (*)(void))g_kt_ptr)(); }
int bd_on(void){ return bd_load_acquire(&g_on) != 0; }

/* 5 秒排水期，ktime_get 是纳秒 */
int bd_active(void){
    if (!bd_on()) return 0;
    if (g_kt_ptr && g_on_at && (long long)(bd_now() - g_on_at) < 5000000000LL) return 0;
    return 1;
}
/* VU: 之后 10 秒内允许卸载 */
int bd_unlocked(void){
    long long d;
    if (!g_kt_ptr || !g_unlock_at) return 0;
    d = (long long)(bd_now() - g_unlock_at);
    return d >= 0 && d < 10000000000LL;
}
int bd_iserr(const void *p){ return (unsigned long)p >= (unsigned long)-4095UL; }
int bd_is_kthread(void *t){
    if (!t || task_struct_offset.mm_offset < 0) return 0;
    return *(void **)((unsigned char *)t + task_struct_offset.mm_offset) == 0;
}
unsigned int bd_task_uid(void *t){
    void *cred;
    if (!t || task_struct_offset.real_cred_offset < 0) return ~0u;
    cred = *(void **)((unsigned char *)t + task_struct_offset.real_cred_offset);
    if (!cred || cred_offset.uid_offset < 0) return ~0u;
    return *(unsigned int *)((unsigned char *)cred + cred_offset.uid_offset);
}
void bd_zero_after_nul(char *k) {
    int z = 0;
    while (z < 31 && k[z]) z++;
    for (; z < 32; z++) k[z] = 0;
}

/*
 * copy_from_user 返回剩余字节数，0 才算成功。
 * 有些内核上直接判返回值语义会反，导致整段防护静默失效，
 * 所以先填哨兵再拷，确认被覆盖才算成功。
 */
int mio_read_user_str(char *dst, const char *user_ptr, int max) {
    int i;
    if (!dst || !user_ptr || max < 2) return 0;
    memcpy(dst, MIO_GUARD, MIO_GUARD_LEN);
    if (dst[max - 1] != 0) { dst[max - 1] = 0; }
    if (dst[0] != MIO_GUARD[0]) return 0;
    if (kf_cfu(dst, user_ptr, max - 1) != 0) return 0;
    for (i = 0; i < max - 1; i++) {
        if (dst[i] == 0) break;
    }
    if (i >= max - 1) dst[max - 1] = 0;
    else if (dst[i] != 0) dst[i] = 0;
    return 1;
}

void log_clear(void) { memset(g_logs, 0, sizeof(g_logs)); g_log_idx = 0; g_blocked = 0; }
void log_set_cap(unsigned int n) { if (n < 1) n = 1; if (n > MAX_LOG_CAP) n = MAX_LOG_CAP; log_clear(); g_log_cap = n; }
void log_add(const char *comm, const char *op, const char *path) {
    unsigned long long sec = 0;
    void (*kt_real)(void *) = (void *)kallsyms_lookup_name("ktime_get_real_ts64");
    if (kt_real) { struct { long long tv_sec; long long tv_nsec; } ts; kt_real(&ts); sec = ts.tv_sec; }
    struct log_entry *e;
    if (g_log_cap == 0) g_log_cap = 16;
    e = &g_logs[g_log_idx % g_log_cap];
    e->ts = sec;
    int i = 0;
    if (comm) { while (comm[i] && i < 15) { e->comm[i] = comm[i]; i++; } }
    e->comm[i] = 0;
    i = 0; if (op) { while (op[i] && i < 7) { e->op[i] = op[i]; i++; } } e->op[i] = 0;
    i = 0; if (path) { while (path[i] && i < 127) { e->path[i] = path[i]; i++; } } e->path[i] = 0;
    e->used = 1; g_log_idx++;
}

/* 环形缓冲按旧到新导出 */
int log_dump(char *buf, int bufsz) {
    int l = 0;
    unsigned int i, n, start;
    if (!buf || bufsz < 4) return 0;
    n = (g_log_idx < g_log_cap) ? g_log_idx : g_log_cap;
    start = (g_log_idx < g_log_cap) ? 0 : (g_log_idx % g_log_cap);
    for (i = 0; i < n; i++) {
        struct log_entry *e = &g_logs[(start + i) % g_log_cap];
        unsigned long long x;
        char t[24]; int ti = 0;
        if (!e->used) continue;
        if (l > bufsz - 200) break;
        x = e->ts;
        if (x == 0) t[ti++] = '0';
        else { do { t[ti++] = '0' + (x % 10); x /= 10; } while (x && ti < 20); }
        while (ti) buf[l++] = t[--ti];
        buf[l++] = ',';
        { int k = 0; while (e->comm[k] && l < bufsz - 6) buf[l++] = e->comm[k++]; }
        buf[l++] = ',';
        { int k = 0; while (e->op[k] && l < bufsz - 6) buf[l++] = e->op[k++]; }
        buf[l++] = ',';
        { int k = 0; while (e->path[k] && l < bufsz - 6) buf[l++] = e->path[k++]; }
        buf[l++] = '\n';
    }
    return l;
}

int dyn_wl_match(const char *comm, const char *exe, unsigned int uid) {
    int i;
    for (i = 0; i < DYN_WL_MAX; i++) {
        if (!g_dyn_wl[i].used) continue;
        if (g_dyn_wl[i].uid != 0xFFFFFFFFu && g_dyn_wl[i].uid != uid) continue;
        if (g_dyn_wl[i].comm[0] && strcmp(g_dyn_wl[i].comm, comm ? comm : "") != 0) continue;
        if (g_dyn_wl[i].exe_base[0] && strcmp(g_dyn_wl[i].exe_base, exe ? exe : "") != 0) continue;
        if (!g_dyn_wl[i].comm[0] && !g_dyn_wl[i].exe_base[0]) continue;
        return 1;
    }
    return 0;
}
int dyn_wl_add(const char *comm, const char *exe, unsigned int uid) {
    int i;
    if ((!comm || !comm[0]) && (!exe || !exe[0])) return -1;
    for (i = 0; i < DYN_WL_MAX; i++) {
        if (g_dyn_wl[i].used) continue;
        memset(&g_dyn_wl[i], 0, sizeof(g_dyn_wl[i]));
        { int j = 0; while (comm && comm[j] && j < 15) { g_dyn_wl[i].comm[j] = comm[j]; j++; } g_dyn_wl[i].comm[j] = 0; }
        { int j = 0; while (exe && exe[j] && j < 31) { g_dyn_wl[i].exe_base[j] = exe[j]; j++; } g_dyn_wl[i].exe_base[j] = 0; }
        g_dyn_wl[i].uid = uid; g_dyn_wl[i].used = 1;
        return 0;
    }
    return -1;
}
int dyn_wl_del(const char *comm) {
    int i, found = 0;
    if (!comm) return -1;
    for (i = 0; i < DYN_WL_MAX; i++) {
        if (!g_dyn_wl[i].used) continue;
        if (strcmp(g_dyn_wl[i].comm, comm) == 0) { g_dyn_wl[i].used = 0; found = 1; }
    }
    return found ? 0 : -1;
}
void dyn_wl_clear(void) { memset(g_dyn_wl, 0, sizeof(g_dyn_wl)); }

/* 开了 CFI 的内核符号名带 $hash 后缀，查不到就拼一次 */
#define BD_CFI_HASH "0f2941ad0af6714e50bee7b4b00db14e"
unsigned long kln_cfi(const char *name) {
    unsigned long addr = kallsyms_lookup_name(name);
    if (!addr) {
        char buf[128]; int i;
        for (i = 0; name[i] && i < 99; i++) buf[i] = name[i];
        buf[i++] = '$';
        { const char *s = BD_CFI_HASH; while (*s && i < 127) buf[i++] = *s++; }
        buf[i] = 0;
        addr = kallsyms_lookup_name(buf);
        if (addr) logki("[bd] CFI: %s\n", buf);
    }
    return addr;
}

void bd_panic(const char *msg) {
    unsigned long p;
    logke("[bd] PANIC: %s\n", msg);
    p = kln_cfi("panic");
    if (p) ((void (*)(const char *, ...))(unsigned long)p)("%s", msg);
    *(volatile unsigned long *)0 = 0xdeadUL;
}

/* 写回用户态，长度按内容+NUL 算，绝不越过 n */
void mio_reply(char *__user o, int n, const char *s, int len) {
    int need;
    if (!o || n <= 0 || !s) return;
    if (len < 0) len = (int)strlen(s);
    need = len + 1;
    if (need > n) {
        len = n - 1;
        if (len < 0) return;
        need = n;
    }
    compat_copy_to_user(o, s, need);
}

/*
 * 堆分配。
 * kp_malloc / tlsf_* 不在内核 kallsyms 里，用了加载直接 255，
 * 这版内核也没导出 vmalloc，所以走 __kmalloc_noprof。
 */
#define MIO_GFP_KERNEL 0xCC0u

typedef void *(*kmalloc_t)(unsigned long size, unsigned int flags);
typedef void (*free_t)(const void *addr);

static kmalloc_t kf_kmalloc = 0;
static free_t    kf_kfree = 0;

void mio_alloc_init(void) {
    if (!kf_kmalloc) kf_kmalloc = (kmalloc_t)kln_cfi("__kmalloc_noprof");
    if (!kf_kmalloc) kf_kmalloc = (kmalloc_t)kln_cfi("__kmalloc");
    if (!kf_kmalloc) kf_kmalloc = (kmalloc_t)kln_cfi("kmalloc_trace");
    if (!kf_kfree) kf_kfree = (free_t)kln_cfi("kfree");
    if (!kf_kmalloc || !kf_kfree) {
        logke("[bd] WARN: kmalloc/kfree unavailable, rule table stays at minimum\n");
    } else {
        logki("[bd] heap ready\n");
    }
}

int mio_alloc_ready(void) {
    return (kf_kmalloc && kf_kfree) ? 1 : 0;
}

void *mio_alloc(unsigned long size) {
    if (!kf_kmalloc || size == 0) return 0;
    return kf_kmalloc(size, MIO_GFP_KERNEL);
}

void mio_free(void *p) {
    if (!kf_kfree || !p) return;
    kf_kfree(p);
}

/* kmalloc 没有 realloc，新开+拷贝+释放 */
void *mio_realloc(void *old, unsigned long old_size, unsigned long new_size) {
    void *n;
    if (new_size == 0) { mio_free(old); return 0; }
    if (!kf_kmalloc) return 0;
    n = kf_kmalloc(new_size, MIO_GFP_KERNEL);
    if (!n) return 0;
    if (old) {
        unsigned long cpy = (old_size < new_size) ? old_size : new_size;
        memcpy(n, old, cpy);
        mio_free(old);
    }
    return n;
}
