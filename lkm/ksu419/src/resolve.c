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

static unsigned long ksu419_kln_addr;
module_param_named(kln, ksu419_kln_addr, ulong, 0);

int (*ksu419_p_task_work_add)(struct task_struct *, struct callback_head *, bool);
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
	RESOLVE(ksu419_tp_sys_enter, "__tracepoint_sys_enter");
	RESOLVE(ksu419_sys_call_table, "sys_call_table");
	RESOLVE(ksu419_p_set_memory_rw, "set_memory_rw");
	RESOLVE(ksu419_p_set_memory_ro, "set_memory_ro");
	RESOLVE(ksu419_p_synchronize_srcu, "synchronize_srcu");
	RESOLVE(ksu419_tp_srcu, "tracepoint_srcu");
}
