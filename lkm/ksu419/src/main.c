/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SukiSU-Nova v3.0.0 compatible LKM for 4.19.152-perf+ (k419).
 *
 * Written from scratch to stay panic-free on 4.19:
 *   - no SELinux policydb / avtab / flex_array manipulation;
 *   - no kobject_del(&THIS_MODULE->mkobj.kobj);
 *   - no fsnotify marks;
 *   - no sys_call_table or kernel .text patching;
 *   - no symbol-name collisions with unexported kernel symbols.
 *
 * Optional symbols are looked up once and fail soft. A missing symbol
 * disables only the feature that needs it, never the module load itself.
 */
#include "ksu419.h"

extern struct mutex module_mutex;

static int hide_module_param = 0;
module_param_named(hide_module, hide_module_param, int, 0);
MODULE_PARM_DESC(hide_module, "unlink from /proc/modules, /proc/kallsyms and /sys/module");

static bool module_hidden;

static void hide_self(void)
{
	if (!hide_module_param)
		return;
	mutex_lock(&module_mutex);
	list_del(&THIS_MODULE->list);
	module_hidden = true;
	mutex_unlock(&module_mutex);
	pr_alert("ksu419: unlinked from kernel module list\n");
}

static void restore_self(void)
{
	struct list_head *head;

	if (!module_hidden)
		return;
	head = (void *)ksu419_kln("modules");
	mutex_lock(&module_mutex);
	if (head)
		list_add_tail(&THIS_MODULE->list, head);
	module_hidden = false;
	mutex_unlock(&module_mutex);
}

static int __init ksu419_init(void)
{
	pr_alert("ksu419: SukiSU " KSU419_VERSION_FULL " initializing\n");
	ksu419_resolve_init();
	ksu419_policy_init();
	ksu419_supercall_init();
	hide_self();
	ksu419_status(
		"ksu419 ver=%d uapi=%d tp=%lx tw=%lx fd_registered=%d manager=%u hidden=%d\n",
		KSU419_VERSION, KERNEL_SU_UAPI_VERSION,
		(unsigned long)ksu419_tp_sys_enter,
		(unsigned long)ksu419_p_task_work_add,
		ksu419_fd_registered, ksu419_get_manager_appid(),
		(int)module_hidden);
	pr_alert("ksu419: ready\n");
	return 0;
}

static void __exit ksu419_exit(void)
{
	restore_self();
	ksu419_supercall_exit();
	ksu419_policy_exit();
	pr_alert("ksu419: unloaded\n");
}

module_init(ksu419_init);
module_exit(ksu419_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SukiSU-Nova / k419 clean port");
MODULE_DESCRIPTION("SukiSU-compatible 4.19 kernel module");
MODULE_VERSION(KSU419_VERSION_FULL);
