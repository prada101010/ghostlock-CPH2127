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

int ksu419_fd_registered;

struct ksu419_fd_ctx {
	unsigned int flags;
};

struct ksu419_install_tw {
	struct callback_head cb;
	int __user *outp;
};

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
	kfree(filp->private_data);
	return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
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

	switch (cmd) {
	case KSU_IOCTL_GRANT_ROOT:
		if (!ksu419_uid_granted_root(uid))
			return -EPERM;
		return ksu419_grant_root(NULL);

	case KSU_IOCTL_GET_INFO:
		memset(&info, 0, sizeof(info));
		info.version = KSU419_VERSION;
		info.flags = KSU_GET_INFO_FLAG_LKM;
		if (ksu419_get_manager_appid())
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

static const struct file_operations anon_ksu_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = anon_ksu_ioctl,
	.compat_ioctl = anon_ksu_ioctl,
	.release = anon_ksu_release,
};

static int install_ksu_fd(int __user *outp)
{
	struct ksu419_fd_ctx *ctx;
	struct file *filp;
	int fd;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		kfree(ctx);
		return fd;
	}

	filp = anon_inode_getfile("[ksu_driver]", &anon_ksu_fops, ctx, O_RDWR);
	if (IS_ERR(filp)) {
		put_unused_fd(fd);
		kfree(ctx);
		return PTR_ERR(filp);
	}
	fd_install(fd, filp);
	return fd;
}

static void install_fd_tw_func(struct callback_head *cb)
{
	struct ksu419_install_tw *tw =
		container_of(cb, struct ksu419_install_tw, cb);
	int fd = install_ksu_fd(tw->outp);

	if (copy_to_user(tw->outp, &fd, sizeof(fd)))
		pr_alert("ksu419: fd reply copy failed\n");
	kfree(tw);
}

/* arm64 pt_regs syscall arguments (x0..x5) */
#define KSU419_PARM1(r) ((r)->regs[0])
#define KSU419_PARM2(r) ((r)->regs[1])
#define KSU419_PARM4(r) ((r)->regs[3])

static void ksu419_sys_enter_probe(void *data, struct pt_regs *regs, long id)
{
	struct ksu419_install_tw *tw;

	if (is_compat_task() || !regs || id != __NR_reboot)
		return;
	if ((u32)KSU419_PARM1(regs) != KSU419_MAGIC1 ||
	    (u32)KSU419_PARM2(regs) != KSU419_MAGIC2)
		return;
	if (!ksu419_p_task_work_add)
		return;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	tw->outp = (int __user *)KSU419_PARM4(regs);
	tw->cb.func = install_fd_tw_func;
	if (ksu419_p_task_work_add(current, &tw->cb, true))
		kfree(tw);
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
