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

/* Readable from /sys/module/kernelsu/parameters/ even if printk is suppressed.
 * 1 = fd install registered, 2 = tp/task_work unresolved, 3 = tp register failed,
 * -1 = init never reached the end. */
static int init_status = -1;
module_param_named(status, init_status, int, 0444);
static unsigned int init_manager_uid;
module_param_named(mgr_uid, init_manager_uid, uint, 0444);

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

static int __init ksu419_init(void)
{
	pr_alert("ksu419: SukiSU " KSU419_VERSION_FULL " initializing\n");
	ksu419_resolve_init();
	ksu419_trace_init();
	ksu419_trace("init enter\n");
	ksu419_policy_init();
	ksu419_trace("init policy done mgr=%u\n", ksu419_get_manager_appid());
	ksu419_supercall_init();
	ksu419_trace("init supercall done fd_registered=%d\n",
		     ksu419_fd_registered);
	hide_self();
	init_manager_uid = ksu419_get_manager_appid();
	init_status = ksu419_fd_registered ? 1
		    : (!ksu419_tp_sys_enter || !ksu419_p_task_work_add ? 2 : 3);
	ksu419_status(
		"ksu419 ver=%d uapi=%d tp=%lx tw=%lx fd_registered=%d manager=%u hidden=%d status=%d\n",
		KSU419_VERSION, KERNEL_SU_UAPI_VERSION,
		(unsigned long)ksu419_tp_sys_enter,
		(unsigned long)ksu419_p_task_work_add,
		ksu419_fd_registered, init_manager_uid,
		(int)module_hidden, init_status);
	ksu419_trace("init done status=%d mgr=%u\n", init_status,
		     init_manager_uid);
	pr_alert("ksu419: ready status=%d\n", init_status);
	return 0;
}

static void __exit ksu419_exit(void)
{
	ksu419_supercall_exit();
	ksu419_policy_exit();
	ksu419_trace("exit\n");
	ksu419_trace_exit();
	pr_alert("ksu419: unloaded\n");
}

module_init(ksu419_init);
module_exit(ksu419_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SukiSU-Nova / k419 clean port");
MODULE_DESCRIPTION("SukiSU-compatible 4.19 kernel module");
MODULE_VERSION(KSU419_VERSION_FULL);
