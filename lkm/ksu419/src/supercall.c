/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SukiSU-compatible supercall driver over an anon inode fd.
 *
 * fd installation uses the sys_enter tracepoint (exported
 * tracepoint_probe_register_prio, no kprobe and no sys_call_table patching)
 * plus task_work_add(). If either symbol is absent the driver simply does not
 * install fds; the module still loads cleanly.
 */
#include "ksu419.h"
#include <linux/compat.h>
#include <linux/irqflags.h>
#include <linux/preempt.h>

int ksu419_fd_registered;

struct ksu419_install_tw {
	struct callback_head cb;
	int __user *outp;
	bool cloexec;
	bool check_dup;
};

/* Runtime diagnostics exposed under /sys/module/kernelsu/parameters/. */
static unsigned long diag_ev_reboot;
static unsigned long diag_ev_setuid;
static unsigned long diag_ev_exec;
static unsigned long diag_fd_installed;
static unsigned long diag_fd_skipped;
static unsigned long diag_ioctl_count;
static unsigned int diag_ioctl_last_nr;
static unsigned int diag_ioctl_last_uid;
static unsigned int diag_ioctl_last_pid;
static unsigned long diag_grant_ok;
static unsigned long diag_grant_err;
static unsigned long diag_su_lookup;
static unsigned long diag_su_exec;
static unsigned long diag_su_exec_ok;
static unsigned long diag_su_exec_fail;
static unsigned long diag_su_grant_err;
static unsigned int diag_su_last_uid;
static unsigned int diag_su_last_id;

module_param_named(ev_reboot, diag_ev_reboot, ulong, 0444);
module_param_named(ev_setuid, diag_ev_setuid, ulong, 0444);
module_param_named(ev_exec, diag_ev_exec, ulong, 0444);
module_param_named(fd_installed, diag_fd_installed, ulong, 0444);
module_param_named(fd_skipped, diag_fd_skipped, ulong, 0444);
module_param_named(ioctl_count, diag_ioctl_count, ulong, 0444);
module_param_named(ioctl_last_nr, diag_ioctl_last_nr, uint, 0444);
module_param_named(ioctl_last_uid, diag_ioctl_last_uid, uint, 0444);
module_param_named(ioctl_last_pid, diag_ioctl_last_pid, uint, 0444);
module_param_named(grant_ok, diag_grant_ok, ulong, 0444);
module_param_named(grant_err, diag_grant_err, ulong, 0444);
module_param_named(su_lookup, diag_su_lookup, ulong, 0444);
module_param_named(su_exec, diag_su_exec, ulong, 0444);
module_param_named(su_exec_ok, diag_su_exec_ok, ulong, 0444);
module_param_named(su_exec_fail, diag_su_exec_fail, ulong, 0444);
module_param_named(su_grant_err, diag_su_grant_err, ulong, 0444);
module_param_named(su_last_uid, diag_su_last_uid, uint, 0444);
module_param_named(su_last_id, diag_su_last_id, uint, 0444);

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
	/* No heap state is attached to the anon inode; the priv argument is
	 * NULL, so there is nothing to free here. */
	return 0;
}

static long anon_ksu_ioctl_inner(struct file *filp, unsigned int cmd,
				 unsigned long arg)
{
	void __user *up = (void __user *)arg;
	struct ksu_get_info_cmd info;
	struct ksu_get_info_legacy_cmd legacy;
	struct ksu_get_full_version_cmd fullver;
	struct ksu_hook_type_cmd hook;
	struct ksu_check_safemode_cmd safe;
	struct ksu_get_manager_appid_cmd mgr;
	struct ksu_uid_granted_root_cmd granted;
	struct ksu_uid_should_umount_cmd umount;
	struct ksu_new_get_allow_list_cmd allow;
	struct ksu_set_spoof_version_cmd spoof;
	struct ksu_lookup_symbols_cmd lookup;
	struct ksu_report_event_cmd event;
	struct app_profile profile;
	u32 uid = from_kuid_munged(current_user_ns(), current->cred->uid);

	diag_ioctl_count++;
	diag_ioctl_last_nr = _IOC_NR(cmd);
	diag_ioctl_last_uid = uid;
	diag_ioctl_last_pid = current->pid;

	switch (cmd) {
	case KSU_IOCTL_GRANT_ROOT: {
		int ret;

		if (!ksu419_uid_granted_root(uid)) {
			diag_grant_err++;
			ksu419_trace("GRANT_ROOT denied uid=%u pid=%d\n",
				     uid, current->pid);
			pr_info("ksu419: GRANT_ROOT denied uid=%u pid=%d\n",
				uid, current->pid);
			return -EPERM;
		}
		ksu419_trace("GRANT_ROOT enter uid=%u pid=%d comm=%s\n",
			     uid, current->pid, current->comm);
		pr_info("ksu419: GRANT_ROOT enter uid=%u pid=%d\n",
			uid, current->pid);
		ret = ksu419_grant_root(NULL);
		ksu419_trace("GRANT_ROOT ret=%d uid=%u pid=%d\n",
			     ret, uid, current->pid);
		pr_info("ksu419: GRANT_ROOT ret=%d uid=%u pid=%d\n",
			ret, uid, current->pid);
		if (ret)
			diag_grant_err++;
		else
			diag_grant_ok++;
		return ret;
	}

	case KSU_IOCTL_GET_INFO:
		memset(&info, 0, sizeof(info));
		info.version = KSU419_VERSION;
		info.flags = KSU_GET_INFO_FLAG_LKM;
		if (ksu419_get_manager_appid() &&
		    uid == ksu419_get_manager_appid())
			info.flags |= KSU_GET_INFO_FLAG_MANAGER;
		if (current->pid != 1)
			info.flags |= KSU_GET_INFO_FLAG_LATE_LOAD;
		info.features = 0;
		info.uapi_version = KERNEL_SU_UAPI_VERSION;
		return copy_to_user(up, &info, sizeof(info)) ? -EFAULT : 0;

	case KSU_IOCTL_GET_INFO_LEGACY:
		memset(&legacy, 0, sizeof(legacy));
		legacy.version = KSU419_VERSION;
		legacy.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
		return copy_to_user(up, &legacy, sizeof(legacy)) ? -EFAULT : 0;

	case KSU_IOCTL_GET_FULL_VERSION:
		memset(&fullver, 0, sizeof(fullver));
		strlcpy(fullver.version_full, KSU419_VERSION_FULL,
			sizeof(fullver.version_full));
		return copy_to_user(up, &fullver, sizeof(fullver)) ? -EFAULT : 0;

	case KSU_IOCTL_HOOK_TYPE:
		memset(&hook, 0, sizeof(hook));
		strlcpy(hook.hook_type, "tracepoint", sizeof(hook.hook_type));
		return copy_to_user(up, &hook, sizeof(hook)) ? -EFAULT : 0;

	case KSU_IOCTL_SET_SPOOF_VERSION:
		/* Without text patching we cannot spoof UTS; accept and no-op. */
		return copy_from_user(&spoof, up, sizeof(spoof)) ? -EFAULT : 0;

	case KSU_IOCTL_CHECK_SAFEMODE:
		safe.in_safe_mode = 0;
		return copy_to_user(up, &safe, sizeof(safe)) ? -EFAULT : 0;

	case KSU_IOCTL_REPORT_EVENT:
		return copy_from_user(&event, up, sizeof(event)) ? -EFAULT : 0;

	case KSU_IOCTL_SET_SEPOLICY:
		/* Deliberately no-op: touching 4.19 policydb internals panics. */
		return 0;

	case KSU_IOCTL_GET_MANAGER_APPID:
		mgr.appid = ksu419_get_manager_appid();
		return copy_to_user(up, &mgr, sizeof(mgr)) ? -EFAULT : 0;

	case KSU_IOCTL_UID_GRANTED_ROOT:
		if (copy_from_user(&granted, up, sizeof(granted)))
			return -EFAULT;
		granted.granted = ksu419_uid_granted_root(granted.uid);
		return copy_to_user(up, &granted, sizeof(granted)) ? -EFAULT : 0;

	case KSU_IOCTL_UID_SHOULD_UMOUNT:
		if (copy_from_user(&umount, up, sizeof(umount)))
			return -EFAULT;
		umount.should_umount = ksu419_uid_should_umount(umount.uid);
		return copy_to_user(up, &umount, sizeof(umount)) ? -EFAULT : 0;

	case KSU_IOCTL_NEW_GET_ALLOW_LIST:
	case KSU_IOCTL_NEW_GET_DENY_LIST: {
		u16 want, i = 0;
		struct profile_entry *e;

		if (cmd == KSU_IOCTL_NEW_GET_DENY_LIST)
			return -ENOENT;
		if (copy_from_user(&allow, up, sizeof(allow)))
			return -EFAULT;
		want = min_t(u16, allow.count, 128);
		rcu_read_lock();
		list_for_each_entry_rcu(e, &ksu419_profiles_head, list) {
			if (i >= want)
				break;
			if (e->profile.allow_su && e->profile.curr_uid > 0) {
				u32 uid_val = (u32)e->profile.curr_uid;
				if (copy_to_user((u32 __user *)(up + offsetof(
							      struct ksu_new_get_allow_list_cmd,
							      uids)) + i,
						 &uid_val, sizeof(uid_val))) {
					rcu_read_unlock();
					return -EFAULT;
				}
				i++;
			}
		}
		rcu_read_unlock();
		allow.count = i;
		allow.total_count = i;
		return copy_to_user(up, &allow, sizeof(allow)) ? -EFAULT : 0;
	}

	case KSU_IOCTL_GET_APP_PROFILE:
		return ksu419_get_app_profile(up);

	case KSU_IOCTL_SET_APP_PROFILE:
		return ksu419_set_app_profile(up);

	case KSU_IOCTL_GET_FEATURE: {
		struct ksu_get_feature_cmd feat;

		if (copy_from_user(&feat, up, sizeof(feat)))
			return -EFAULT;
		feat.supported = 0;
		feat.value = 0;
		return copy_to_user(up, &feat, sizeof(feat)) ? -EFAULT : 0;
	}

	case KSU_IOCTL_SET_FEATURE:
		return -ENOSYS;

	case KSU_IOCTL_MANAGE_MARK: {
		struct ksu_manage_mark_cmd mark;

		if (copy_from_user(&mark, up, sizeof(mark)))
			return -EFAULT;
		mark.result = 0;
		return copy_to_user(up, &mark, sizeof(mark)) ? -EFAULT : 0;
	}

	case KSU_IOCTL_LOOKUP_SYMBOLS: {
		char __user *__user *names;
		u64 __user *addrs;
		u32 i, found = 0;

		if (copy_from_user(&lookup, up, sizeof(lookup)))
			return -EFAULT;
		if (lookup.count > KSU_LOOKUP_SYMBOLS_MAX || lookup.flags)
			return -EINVAL;
		if (!lookup.count)
			return 0;
		names = kcalloc(lookup.count, sizeof(*names), GFP_KERNEL);
		addrs = kcalloc(lookup.count, sizeof(*addrs), GFP_KERNEL);
		if (!names || !addrs) {
			kfree(names);
			kfree(addrs);
			return -ENOMEM;
		}
		if (copy_from_user(names, (void __user *)(uintptr_t)lookup.names,
				   lookup.count * sizeof(*names)) ||
		    copy_from_user(addrs, (void __user *)(uintptr_t)lookup.addrs,
				   lookup.count * sizeof(*addrs))) {
			kfree(names);
			kfree(addrs);
			return -EFAULT;
		}
		for (i = 0; i < lookup.count; i++) {
			char name[128];
			unsigned long addr;

			if (!names[i] || strncpy_from_user(name, names[i], sizeof(name)) <= 0)
				continue;
			addr = ksu419_kln(name);
			addrs[i] = addr;
			if (addr)
				found++;
		}
		if (copy_to_user((void __user *)(uintptr_t)lookup.addrs, addrs,
				 lookup.count * sizeof(*addrs))) {
			kfree(names);
			kfree(addrs);
			return -EFAULT;
		}
		kfree(names);
		kfree(addrs);
		return (int)found;
	}

	default:
		return -ENOSYS;
	}
}

/* Read-only ioctls polled in hot loops (the manager's DefaultDispatch calls
 * UID_SHOULD_UMOUNT continuously). Keep them out of the 160-slot trace ring
 * so grant/profile/su events are not evicted. Counters still record them. */
static bool ioctl_trace_skip(unsigned int cmd)
{
	unsigned int nr = _IOC_NR(cmd);

	return nr == _IOC_NR(KSU_IOCTL_GET_INFO) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_INFO_LEGACY) ||
	       nr == _IOC_NR(KSU_IOCTL_CHECK_SAFEMODE) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_ALLOW_LIST) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_DENY_LIST) ||
	       nr == _IOC_NR(KSU_IOCTL_NEW_GET_ALLOW_LIST) ||
	       nr == _IOC_NR(KSU_IOCTL_NEW_GET_DENY_LIST) ||
	       nr == _IOC_NR(KSU_IOCTL_UID_GRANTED_ROOT) ||
	       nr == _IOC_NR(KSU_IOCTL_UID_SHOULD_UMOUNT) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_MANAGER_APPID) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_APP_PROFILE) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_FEATURE) ||
	       nr == _IOC_NR(KSU_IOCTL_GET_FULL_VERSION) ||
	       nr == _IOC_NR(KSU_IOCTL_HOOK_TYPE);
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd,
			   unsigned long arg)
{
	u32 uid = from_kuid_munged(current_user_ns(), current->cred->uid);
	bool trace = !ioctl_trace_skip(cmd);
	long ret;

	if (trace)
		ksu419_trace("ioctl enter nr=%u cmd=%x uid=%u pid=%d comm=%s arg=%lx\n",
			     _IOC_NR(cmd), cmd, uid, current->pid,
			     current->comm, arg);
	ret = anon_ksu_ioctl_inner(filp, cmd, arg);
	if (trace)
		ksu419_trace("ioctl exit nr=%u uid=%u pid=%d ret=%ld\n",
			     _IOC_NR(cmd), uid, current->pid, ret);
	return ret;
}

static const struct file_operations anon_ksu_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = anon_ksu_ioctl,
	.compat_ioctl = anon_ksu_ioctl,
	.release = anon_ksu_release,
};

static bool task_has_driver_fd(void)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	unsigned int i;
	bool found = false;

	if (!files)
		return false;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	for (i = 0; i < fdt->max_fds; i++) {
		struct file *f = rcu_dereference_raw(fdt->fd[i]);

		if (f && f->f_op == &anon_ksu_fops) {
			found = true;
			break;
		}
	}
	spin_unlock(&files->file_lock);
	return found;
}

static int install_ksu_fd(bool cloexec)
{
	struct file *filp;
	int fd;

	fd = get_unused_fd_flags(cloexec ? O_CLOEXEC : 0);
	if (fd < 0)
		return fd;

	filp = anon_inode_getfile("[ksu_driver]", &anon_ksu_fops, NULL,
				  O_RDWR);
	if (IS_ERR(filp)) {
		put_unused_fd(fd);
		return PTR_ERR(filp);
	}
	fd_install(fd, filp);
	return fd;
}

static void install_fd_tw_func(struct callback_head *cb)
{
	struct ksu419_install_tw *tw =
		container_of(cb, struct ksu419_install_tw, cb);
	int fd = -1;
	int reply = 0;

	ksu419_trace("tw enter pid=%d comm=%s exiting=%d files=%lx irqs=%d pc=%x cloexec=%d dup=%d outp=%lx\n",
		     current->pid, current->comm,
		     !!(current->flags & PF_EXITING),
		     (unsigned long)current->files,
		     irqs_disabled(), preempt_count(),
		     tw->cloexec, tw->check_dup,
		     (unsigned long)tw->outp);

	/* do_exit() runs exit_files() before exit_task_work(), so a task that
	 * exits with this callback still queued has current->files == NULL.
	 * Calling get_unused_fd_flags() in that state would dereference NULL. */
	if ((current->flags & PF_EXITING) || !current->files) {
		diag_fd_skipped++;
		ksu419_trace("tw skip exiting pid=%d files=%lx\n",
			     current->pid, (unsigned long)current->files);
		pr_info("ksu419: fd install skipped on exiting task pid=%d\n",
			current->pid);
		if (tw->outp)
			reply = copy_to_user(tw->outp, &fd, sizeof(fd));
		ksu419_trace("tw skip exiting reply=%d\n", reply);
		kfree(tw);
		return;
	}

	if (tw->check_dup && task_has_driver_fd()) {
		diag_fd_skipped++;
		ksu419_trace("tw skip dup pid=%d\n", current->pid);
		kfree(tw);
		return;
	}

	fd = install_ksu_fd(tw->cloexec);
	if (fd >= 0)
		diag_fd_installed++;
	else
		pr_warn_ratelimited("ksu419: fd install failed: %d\n", fd);

	if (tw->outp) {
		reply = copy_to_user(tw->outp, &fd, sizeof(fd));
		if (reply)
			pr_alert("ksu419: fd reply copy failed\n");
	}
	ksu419_trace("tw done pid=%d fd=%d reply=%d installed=%lu skipped=%lu\n",
		     current->pid, fd, reply, diag_fd_installed,
		     diag_fd_skipped);
	kfree(tw);
}

static int queue_fd_install(int __user *outp, bool cloexec, bool check_dup)
{
	struct ksu419_install_tw *tw;
	int ret;

	if (!ksu419_p_task_work_add) {
		ksu419_trace("queue skip pid=%d no task_work_add\n",
			     current->pid);
		return -ENOSYS;
	}
	if ((current->flags & PF_EXITING) || !current->files) {
		ksu419_trace("queue skip pid=%d exiting=%d files=%lx\n",
			     current->pid,
			     !!(current->flags & PF_EXITING),
			     (unsigned long)current->files);
		return -EINVAL;
	}
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw) {
		ksu419_trace("queue fail pid=%d ENOMEM\n", current->pid);
		return -ENOMEM;
	}
	tw->outp = outp;
	tw->cloexec = cloexec;
	tw->check_dup = check_dup;
	tw->cb.func = install_fd_tw_func;
	ret = ksu419_p_task_work_add(current, &tw->cb, true);
	if (ret)
		kfree(tw);
	ksu419_trace("queue pid=%d comm=%s ret=%d cloexec=%d dup=%d\n",
		     current->pid, current->comm, ret, cloexec, check_dup);
	return ret;
}

/* arm64 pt_regs syscall arguments (x0..x5) */
#define KSU419_PARM1(r) ((r)->regs[0])
#define KSU419_PARM2(r) ((r)->regs[1])
#define KSU419_PARM3(r) ((r)->regs[2])
#define KSU419_PARM4(r) ((r)->regs[3])

/*
 * sucompat: allowlisted apps (Termux and any manager-granted app) expect
 * /system/bin/su to exist. The stock OPPO image has no su binary and this
 * module does not patch the syscall table, so intercept the path at the
 * sys_enter tracepoint:
 *   - faccessat/newfstatat/statx see /dev/su (a world-executable copy of
 *     ksud installed by tools/ksu-setup.sh);
 *   - execve/execveat of /system/bin/su run /dev/su instead, and a task_work
 *     callback commits root credentials + installs the driver fd after the
 *     exec completes but before the new program runs. That deferral keeps
 *     OPPO's syscall-exit root check from killing the task.
 *
 * The tracepoint runs under preempt_disable(), so no faulting/sleeping
 * helpers, no path lookups and no GFP_KERNEL allocations here. The temporary
 * path string lives below the caller's user stack pointer; on exec success
 * the old mm is gone, and on failure the pointer lives in scratch stack space
 * that the syscall ABI lets the kernel clobber.
 */
#define KSU419_SU_PATH "/system/bin/su"
#define KSU419_SU_REDIRECT "/dev/su"

struct ksu419_su_tw {
	struct callback_head cb;
	struct mm_struct *old_mm;
	u32 uid;
};

static bool su_uid_allowed(u32 uid)
{
	/* uid 0 needs no escalation; avoid touching root/init paths. */
	return uid != 0 && ksu419_uid_granted_root(uid);
}

static bool su_user_path_matches(unsigned long ptr)
{
	char path[32];
	unsigned long copied = 0;
	unsigned long max = sizeof(path) - 1;

	if (!ptr || !current->mm)
		return false;
	memset(path, 0, sizeof(path));
	/* Never let a single copy cross a page boundary: a pathname ending at
	 * the end of a mapped page would otherwise fail the whole copy. */
	while (copied < max) {
		unsigned long page_left =
			PAGE_SIZE - ((ptr + copied) & (PAGE_SIZE - 1));
		unsigned long chunk =
			min_t(unsigned long, max - copied, page_left);

		if (!access_ok(VERIFY_READ,
			       (const void __user *)(ptr + copied), chunk))
			return false;
		if (__copy_from_user_inatomic(path + copied,
					      (const void __user *)(ptr + copied),
					      chunk))
			return false;
		if (memchr(path + copied, '\0', chunk))
			break;
		copied += chunk;
	}
	path[sizeof(path) - 1] = '\0';
	return strcmp(path, KSU419_SU_PATH) == 0;
}

/* Writes the redirect path below the user stack pointer; no allocation. */
static const char __user *su_stack_redirect(struct pt_regs *regs)
{
	static const char redirect[] = KSU419_SU_REDIRECT;
	unsigned long len = sizeof(redirect);
	unsigned long sp, addr;

	if (!regs || !current->mm)
		return NULL;
	sp = regs->sp;
	if (sp < len + 64)
		return NULL;
	addr = (sp - len - 16) & ~0xFUL;
	if (!access_ok(VERIFY_WRITE, (void __user *)addr, len))
		return NULL;
	if (__copy_to_user_inatomic((void __user *)addr, redirect, len))
		return NULL;
	return (const char __user *)addr;
}

static void sucompat_lookup(struct pt_regs *regs, long id, unsigned long path)
{
	u32 uid = from_kuid_munged(current_user_ns(), current->cred->uid);
	const char __user *redirect;

	if (!su_uid_allowed(uid))
		return;
	if (!su_user_path_matches(path))
		return;
	redirect = su_stack_redirect(regs);
	if (!redirect)
		return;
	/* arg1 is dfd for faccessat/newfstatat/statx; arg2 is pathname. */
	regs->regs[1] = (unsigned long)redirect;
	diag_su_lookup++;
	diag_su_last_uid = uid;
	diag_su_last_id = (u32)id;
	ksu419_trace("su lookup id=%ld uid=%u pid=%d comm=%s\n",
		     id, uid, current->pid, current->comm);
}

static void su_exec_tw_func(struct callback_head *cb)
{
	struct ksu419_su_tw *tw =
		container_of(cb, struct ksu419_su_tw, cb);
	struct mm_struct *old_mm = tw->old_mm;
	u32 uid = tw->uid;
	int fd, ret;

	kfree(tw);
	if (current->flags & PF_EXITING) {
		ksu419_trace("su tw skip exiting pid=%d\n", current->pid);
		return;
	}
	if (current->mm == old_mm) {
		diag_su_exec_fail++;
		ksu419_trace("su tw exec failed pid=%d uid=%u\n",
			     current->pid, uid);
		return;
	}
	diag_su_exec_ok++;
	ksu419_trace("su tw exec ok pid=%d uid=%u comm=%s\n",
		     current->pid, uid, current->comm);
	ret = ksu419_grant_root_now(NULL);
	if (ret) {
		diag_su_grant_err++;
		ksu419_trace("su tw grant failed ret=%d pid=%d\n",
			     ret, current->pid);
		return;
	}
	if (current->files && !task_has_driver_fd()) {
		fd = install_ksu_fd(false);
		if (fd >= 0)
			diag_fd_installed++;
		ksu419_trace("su tw fd=%d pid=%d\n", fd, current->pid);
	} else {
		ksu419_trace("su tw fd skipped existing=%d files=%lx pid=%d\n",
			     current->files != NULL ? task_has_driver_fd() : 1,
			     (unsigned long)current->files, current->pid);
	}
	pr_info("ksu419: sucompat root committed pid=%d uid=%u ret=%d\n",
		current->pid, uid, ret);
}

static void sucompat_exec(struct pt_regs *regs, long id, unsigned long path)
{
	u32 uid = from_kuid_munged(current_user_ns(), current->cred->uid);
	const char __user *redirect;
	struct ksu419_su_tw *tw;
	int ret;

	if (!su_uid_allowed(uid))
		return;
	if (!su_user_path_matches(path))
		return;
	if (!ksu419_p_task_work_add)
		return;
	if ((current->flags & PF_EXITING) || !current->files || !current->mm)
		return;
	redirect = su_stack_redirect(regs);
	if (!redirect)
		return;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw) {
		ksu419_trace("su exec tw alloc failed pid=%d\n", current->pid);
		return;
	}
	tw->old_mm = current->mm;
	tw->uid = uid;
	tw->cb.func = su_exec_tw_func;
	ret = ksu419_p_task_work_add(current, &tw->cb, true);
	if (ret) {
		ksu419_trace("su exec tw queue failed ret=%d pid=%d\n",
			     ret, current->pid);
		kfree(tw);
		return;
	}
	if (id == __NR_execve)
		regs->regs[0] = (unsigned long)redirect;
	else
		regs->regs[1] = (unsigned long)redirect;
	diag_su_exec++;
	diag_su_last_uid = uid;
	diag_su_last_id = (u32)id;
	ksu419_trace("su exec id=%ld uid=%u pid=%d comm=%s path=%lx\n",
		     id, uid, current->pid, current->comm, path);
}

static void ksu419_sys_enter_probe(void *data, struct pt_regs *regs, long id)
{
	u32 mgr;

	if (!regs || is_compat_task())
		return;

	switch (id) {
	case __NR_reboot:
		if ((u32)KSU419_PARM1(regs) != KSU419_MAGIC1 ||
		    (u32)KSU419_PARM2(regs) != KSU419_MAGIC2)
			return;
		diag_ev_reboot++;
		ksu419_trace("probe reboot pid=%d comm=%s outp=%lx\n",
			     current->pid, current->comm,
			     (unsigned long)KSU419_PARM4(regs));
		queue_fd_install((int __user *)KSU419_PARM4(regs), true, false);
		return;

	case __NR_setresuid:
		mgr = ksu419_get_manager_appid();
		if (!mgr ||
		    ((u32)KSU419_PARM1(regs) != mgr &&
		     (u32)KSU419_PARM2(regs) != mgr &&
		     (u32)KSU419_PARM3(regs) != mgr))
			return;
		diag_ev_setuid++;
		ksu419_trace("probe setresuid pid=%d comm=%s args=%x/%x/%x uid=%u\n",
			     current->pid, current->comm,
			     (u32)KSU419_PARM1(regs),
			     (u32)KSU419_PARM2(regs),
			     (u32)KSU419_PARM3(regs),
			     from_kuid_munged(current_user_ns(),
					      current->cred->uid));
		queue_fd_install(NULL, false, true);
		return;

	case __NR_setuid:
		mgr = ksu419_get_manager_appid();
		if (!mgr || (u32)KSU419_PARM1(regs) != mgr)
			return;
		diag_ev_setuid++;
		ksu419_trace("probe setuid pid=%d comm=%s arg=%x uid=%u\n",
			     current->pid, current->comm,
			     (u32)KSU419_PARM1(regs),
			     from_kuid_munged(current_user_ns(),
					      current->cred->uid));
		queue_fd_install(NULL, false, true);
		return;

	case __NR_setreuid:
		mgr = ksu419_get_manager_appid();
		if (!mgr ||
		    ((u32)KSU419_PARM1(regs) != mgr &&
		     (u32)KSU419_PARM2(regs) != mgr))
			return;
		diag_ev_setuid++;
		ksu419_trace("probe setreuid pid=%d comm=%s args=%x/%x uid=%u\n",
			     current->pid, current->comm,
			     (u32)KSU419_PARM1(regs),
			     (u32)KSU419_PARM2(regs),
			     from_kuid_munged(current_user_ns(),
					      current->cred->uid));
		queue_fd_install(NULL, false, true);
		return;

	case __NR_faccessat:
	case __NR_newfstatat:
	case __NR_statx:
		sucompat_lookup(regs, id, (unsigned long)KSU419_PARM2(regs));
		return;

	case __NR_execve:
	case __NR_execveat: {
		u32 uid = from_kuid_munged(current_user_ns(),
					   current->cred->uid);
		unsigned long path = (id == __NR_execve) ?
			(unsigned long)KSU419_PARM1(regs) :
			(unsigned long)KSU419_PARM2(regs);

		mgr = ksu419_get_manager_appid();
		if (mgr && uid == mgr) {
			diag_ev_exec++;
			ksu419_trace("probe exec pid=%d comm=%s id=%ld arg0=%lx arg1=%lx\n",
				     current->pid, current->comm, id,
				     (unsigned long)KSU419_PARM1(regs),
				     (unsigned long)KSU419_PARM2(regs));
			queue_fd_install(NULL, false, true);
		}
		/* The manager also needs the sucompat redirect if it invokes
		 * /system/bin/su instead of its own bundled ksud. */
		sucompat_exec(regs, id, path);
		return;
	}

	default:
		return;
	}
}

int ksu419_supercall_init(void)
{
	int rc;

	if (!ksu419_tp_sys_enter || !ksu419_p_task_work_add) {
		pr_alert("ksu419: fd install disabled (tracepoint/task_work unavailable)\n");
		return 0;
	}
	rc = tracepoint_probe_register_prio(ksu419_tp_sys_enter,
					    ksu419_sys_enter_probe, NULL,
					    INT_MIN);
	if (rc) {
		pr_err("ksu419: tracepoint register failed: %d\n", rc);
		return 0;
	}
	ksu419_fd_registered = 1;
	pr_alert("ksu419: fd install registered\n");
	return 0;
}

void ksu419_supercall_exit(void)
{
	if (ksu419_tp_sys_enter) {
		tracepoint_probe_unregister(ksu419_tp_sys_enter,
					    ksu419_sys_enter_probe, NULL);
		if (ksu419_p_synchronize_srcu && ksu419_tp_srcu)
			ksu419_p_synchronize_srcu(ksu419_tp_srcu);
		else
			synchronize_sched();
	}
}
