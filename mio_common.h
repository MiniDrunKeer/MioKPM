#ifndef MIO_COMMON_H
#define MIO_COMMON_H

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <common.h>
#include <log.h>
#include <kputils.h>
#include <linux/sched.h>
#include <linux/cred.h>

#define MIO_VERSION "v2.02"
#define MIO_PASS "Mio520" //因为原kpm没加密过 很容易被搞出来 所以这里直接提供原密码qwq
#define BD_OBS_SLOTS 16
#define DYN_WL_MAX 32
#define MAX_LOG_CAP 64
#define MIO_MAX_BATCH 32

typedef char *(*gtc_t)(char *, unsigned long, void *);
typedef unsigned long (*cfu_t)(void *, const void *, unsigned long);
typedef struct file *(*gtexe_t)(struct task_struct *);
typedef void (*fput_t)(struct file *);
typedef char *(*fpath_t)(struct file *, char *, int);

extern gtc_t kf_gtc;
extern cfu_t kf_cfu;
extern gtexe_t kf_getexe;
extern fput_t kf_fput;
extern fpath_t kf_fpath;
extern int do_unlinkat_cb_installed;
extern unsigned int g_on;
extern unsigned int g_log_idx;
extern unsigned long long g_unlock_at;
extern unsigned long long g_last_bad;
extern unsigned int g_unloading;
extern unsigned long g_blocked;
extern unsigned int g_module_protect;
extern unsigned long g_module_blocked;
extern unsigned int g_adb_alert;
extern char g_adb_alert_comm[16];
extern unsigned long long g_on_at;
extern unsigned long long g_kt_ptr;
extern unsigned int g_narrow;
extern unsigned int g_storage_protect;
extern unsigned int g_unlinkat_ok;

extern unsigned long g_hk[20];
extern int g_hk_argc[20];
extern unsigned char g_hk_err[20];
extern unsigned char g_hk_armed[20];
extern unsigned int g_storage_mask;

#define MIO_MASK_WRITE   0x01
#define MIO_MASK_DEL     0x02
#define MIO_MASK_RMDIR   0x04
#define MIO_MASK_REN     0x08
#define MIO_MASK_MKDIR   0x10
#define MIO_MASK_ALL     0x1F

static inline int mio_mask_on(unsigned int bit) { return (g_storage_mask & bit) != 0; }

struct dyn_wl_entry {
    char comm[16];
    char exe_base[32];
    unsigned int uid;
    unsigned int used;
};
extern struct dyn_wl_entry g_dyn_wl[DYN_WL_MAX];

struct log_entry {
    unsigned long long ts;
    char comm[16];
    char op[8];
    char path[128];
    unsigned int used;
};
extern struct log_entry g_logs[MAX_LOG_CAP];
extern unsigned int g_log_cap;

void *memcpy(void *dst, const void *src, unsigned long n);
void *memset(void *dst, int c, unsigned long n);
int strcmp(const char *s1, const char *s2);
char *strstr(const char *haystack, const char *needle);
unsigned long strlen(const char *s);

void *get_cur(void);
void bd_mb(void);
void bd_store_release(unsigned int *p, unsigned int v);
unsigned int bd_load_acquire(unsigned int *p);
long long bd_now(void);
int bd_on(void);
int bd_active(void);
int bd_unlocked(void);
int bd_iserr(const void *p);
int bd_is_kthread(void *t);
unsigned int bd_task_uid(void *t);
void bd_zero_after_nul(char *k);

/* 拷用户态路径，成功返回 1 */
int mio_read_user_str(char *dst, const char *user_ptr, int max);

void log_clear(void);
void log_set_cap(unsigned int n);
void log_add(const char *comm, const char *op, const char *path);
int log_dump(char *buf, int bufsz);

int add_custom_rule(const char *path);
int del_custom_rule(const char *path);
void custom_rule_clear(void);
/* exit 时必须调，否则每次 load 漏一块堆 */
void custom_rule_free_all(void);
int match_storage(const char *path);
/* 返回 0 表示没有下一条，可直接当循环结束条件 */
int get_custom_rule(unsigned int idx, char *out, int max);
unsigned int custom_rule_count(void);

int custom_rule_load(const char *packed);
int match_batch(const char *path);
unsigned long mio_hash(const char *s, unsigned long len);

int dyn_wl_match(const char *comm, const char *exe, unsigned int uid);
int dyn_wl_add(const char *comm, const char *exe, unsigned int uid);
int dyn_wl_del(const char *comm);
void dyn_wl_clear(void);

unsigned long kln_cfi(const char *name);
void bd_panic(const char *msg);

/* kp_malloc 在内核 kallsyms 里查不到，实际走 __kmalloc_noprof */
void *mio_alloc(unsigned long size);
void *mio_realloc(void *old, unsigned long old_size, unsigned long new_size);
void mio_free(void *p);
int  mio_alloc_ready(void);
void mio_alloc_init(void);

/* 回用户态，长度自己算，不会越界 */
void mio_reply(char *__user o, int n, const char *s, int len);

int  mio_hooks_install(void);
void mio_hooks_uninstall(void);

#endif
