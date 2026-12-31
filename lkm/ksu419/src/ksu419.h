/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU419_INTERNAL_H
#define __KSU419_INTERNAL_H

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/mutex.h>
#include <linux/syscalls.h>
#include <linux/kallsyms.h>
#include <linux/tracepoint.h>
#include <linux/task_work.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/sync_core.h>

#include "uapi/supercall.h"

#define KSU419_VERSION 32513
#define KSU419_VERSION_FULL "v3.0.0-k419"
#define KSU419_PACKAGE "com.sukisu.nova"
#define KSU419_MAX_PROFILES 256
#define KSU419_MAGIC1 0xDEADBEEF
#define KSU419_MAGIC2 0xCAFEBABE

/* kallsyms_lookup_name address handed over by gl12 via kln= */
unsigned long ksu419_kln(const char *name);

/* Resolved optional symbols; NULL means "feature off", never a panic. */
extern int (*ksu419_p_task_work_add)(struct task_struct *, struct callback_head *, bool);
extern struct user_struct *(*ksu419_p_alloc_uid)(kuid_t);
extern void (*ksu419_p_free_uid)(struct user_struct *);
extern void (*ksu419_p_put_seccomp_filter)(struct task_struct *);
extern struct tracepoint *ksu419_tp_sys_enter;
extern unsigned long *ksu419_sys_call_table;
extern int (*ksu419_p_set_memory_rw)(unsigned long, int);
extern int (*ksu419_p_set_memory_ro)(unsigned long, int);
struct srcu_struct;
extern void (*ksu419_p_synchronize_srcu)(struct srcu_struct *);
extern struct srcu_struct *ksu419_tp_srcu;

void ksu419_resolve_init(void);
void ksu419_status(const char *fmt, ...);
extern int ksu419_fd_registered;

/* trace.c */
void ksu419_trace(const char *fmt, ...);
int ksu419_trace_init(void);
void ksu419_trace_exit(void);

/* policy.c */
struct profile_entry {
	struct list_head list;
	struct app_profile profile;
};
extern struct list_head ksu419_profiles_head;
int ksu419_policy_init(void);
void ksu419_policy_exit(void);
u32 ksu419_get_manager_appid(void);
bool ksu419_uid_granted_root(u32 uid);
bool ksu419_uid_should_umount(u32 uid);
int ksu419_get_app_profile(struct app_profile __user *up);
int ksu419_set_app_profile(const struct app_profile __user *up);
int ksu419_set_manager_appid(u32 appid);

/* cred.c */
int ksu419_grant_root(const struct root_profile *rp);
int ksu419_grant_root_now(const struct root_profile *rp);

/* supercall.c */
int ksu419_supercall_init(void);
void ksu419_supercall_exit(void);

#endif
