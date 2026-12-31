/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kallsyms resolution through the address gl12 passes as kln=.
 *
 * We do NOT define symbols with the same names as unexported kernel symbols:
 * that collides with the kernel's own symbol table and makes ABI mismatches
 * invisible. Every resolved address lives in a typed pointer below and is
 * checked for NULL at its call site.
 */
#include "ksu419.h"
#include <linux/srcu.h>
#include <stdarg.h>

static unsigned long ksu419_kln_addr;
module_param_named(kln, ksu419_kln_addr, ulong, 0);

int (*ksu419_p_task_work_add)(struct task_struct *, struct callback_head *, bool);
struct user_struct *(*ksu419_p_alloc_uid)(kuid_t);
void (*ksu419_p_free_uid)(struct user_struct *);
void (*ksu419_p_put_seccomp_filter)(struct task_struct *);
struct tracepoint *ksu419_tp_sys_enter;
unsigned long *ksu419_sys_call_table;
int (*ksu419_p_set_memory_rw)(unsigned long, int);
int (*ksu419_p_set_memory_ro)(unsigned long, int);
void (*ksu419_p_synchronize_srcu)(struct srcu_struct *);
struct srcu_struct *ksu419_tp_srcu;

unsigned long ksu419_kln(const char *name)
{
	static unsigned long (*fn)(const char *);

	if (unlikely(!ksu419_kln_addr))
		return 0;
	if (unlikely(!fn))
		fn = (void *)ksu419_kln_addr;
	return fn ? fn(name) : 0;
}

#define RESOLVE(ptr, sym)                                                       \
	do {                                                                    \
		(ptr) = (typeof(ptr))ksu419_kln(sym);                            \
		pr_alert("ksu419: %-28s %s\n", sym, (ptr) ? "ok" : "missing");   \
	} while (0)

void ksu419_resolve_init(void)
{
	RESOLVE(ksu419_p_task_work_add, "task_work_add");
	RESOLVE(ksu419_p_alloc_uid, "alloc_uid");
	RESOLVE(ksu419_p_free_uid, "free_uid");
	RESOLVE(ksu419_p_put_seccomp_filter, "put_seccomp_filter");
	RESOLVE(ksu419_tp_sys_enter, "__tracepoint_sys_enter");
	RESOLVE(ksu419_sys_call_table, "sys_call_table");
	RESOLVE(ksu419_p_set_memory_rw, "set_memory_rw");
	RESOLVE(ksu419_p_set_memory_ro, "set_memory_ro");
	RESOLVE(ksu419_p_synchronize_srcu, "synchronize_srcu");
	RESOLVE(ksu419_tp_srcu, "tracepoint_srcu");
	ksu419_trace("resolve tw=%lx alloc_uid=%lx free_uid=%lx putseccomp=%lx tp=%lx\n",
		     (unsigned long)ksu419_p_task_work_add,
		     (unsigned long)ksu419_p_alloc_uid,
		     (unsigned long)ksu419_p_free_uid,
		     (unsigned long)ksu419_p_put_seccomp_filter,
		     (unsigned long)ksu419_tp_sys_enter);
}

/* Write a small human-readable status file so init state is visible even on
 * kernels that suppress module printk output. */
void ksu419_status(const char *fmt, ...)
{
	struct file *f;
	char buf[512];
	va_list ap;
	loff_t pos = 0;
	mm_segment_t old_fs;
	ssize_t n;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	f = filp_open("/data/local/tmp/ksu419_status",
		      O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f)) {
		pr_alert("ksu419: status filp_open failed %ld\n", PTR_ERR(f));
		return;
	}
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	n = kernel_write(f, buf, strlen(buf), &pos);
	set_fs(old_fs);
	if (n < 0)
		pr_alert("ksu419: status kernel_write failed %zd\n", n);
	filp_close(f, NULL);
}
