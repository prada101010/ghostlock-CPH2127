/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Root credential grant over the SukiSU supercall interface.
 *
 * SELinux policy internals (policydb / avtab / flex_array) are deliberately
 * never touched: 4.19's flex_array layout differs from the 5.x headers SukiSU
 * targets and dereferencing a NULL ebitmap is what panicked the old port.
 * Instead we resolve the target domain's SID through the exported
 * security_secctx_to_secid() and update only the sid field of cred->security.
 */
#include "ksu419.h"
#include <linux/seccomp.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>

/* 4.19 group_info stores kgid_t gid[0] (no nblocks member) */
#define GROUP_AT(gi, i) ((gi)->gid[(i)])

/* 4.19 task_security_struct layout (security/selinux/include/objsec.h) */
struct ksu419_task_security {
	u32 osid;
	u32 sid;
	u32 exec_sid;
	u32 create_sid;
	u32 keycreate_sid;
	u32 sockcreate_sid;
};

struct ksu419_grant_tw {
	struct callback_head cb;
	struct cred *new;
	struct task_struct *fake;
};

static unsigned long diag_grant_queued;
static unsigned long diag_grant_committed;
static unsigned long diag_grant_tw_skipped;

module_param_named(grant_queued, diag_grant_queued, ulong, 0444);
module_param_named(grant_committed, diag_grant_committed, ulong, 0444);
module_param_named(grant_tw_skipped, diag_grant_tw_skipped, ulong, 0444);

/*
 * Root shells spawned by the manager inherit the app's seccomp filter. The
 * filter blocks setgid etc. and kills RootServerMain with SIGSYS while it is
 * starting. Clear the filter the same way upstream KernelSU disables seccomp
 * on root escape: copy current into a throwaway task_struct, detach the
 * filter under sighand->siglock, then drop the detached reference through
 * put_seccomp_filter() and free the throwaway task.
 *
 * fake is allocated before task_work is queued so this never allocates on the
 * syscall-return path. If it is unavailable the filter is still detached and
 * only its last reference is leaked, which is safe and keeps root usable.
 */
static void ksu419_disable_seccomp(struct task_struct *fake)
{
	unsigned long flags;
	struct seccomp_filter *old_filter;
	bool had_seccomp = test_thread_flag(TIF_SECCOMP) ||
			    current->seccomp.mode != SECCOMP_MODE_DISABLED ||
			    current->seccomp.filter != NULL;

	if (!had_seccomp) {
		kfree(fake);
		return;
	}
	if (!current->sighand) {
		ksu419_trace("disable seccomp no sighand pid=%d\n", current->pid);
		kfree(fake);
		return;
	}

	spin_lock_irqsave(&current->sighand->siglock, flags);
	clear_thread_flag(TIF_SECCOMP);
	if (fake)
		memcpy(fake, current, sizeof(*fake));
	old_filter = current->seccomp.filter;
	current->seccomp.mode = SECCOMP_MODE_DISABLED;
	current->seccomp.filter = NULL;
	spin_unlock_irqrestore(&current->sighand->siglock, flags);

	if (fake && ksu419_p_put_seccomp_filter) {
		ksu419_p_put_seccomp_filter(fake);
		ksu419_trace("disable seccomp freed pid=%d old=%lx\n",
			     current->pid, (unsigned long)old_filter);
	} else {
		ksu419_trace("disable seccomp leaked pid=%d old=%lx fake=%d put=%d\n",
			     current->pid, (unsigned long)old_filter,
			     fake != NULL,
			     ksu419_p_put_seccomp_filter != NULL);
	}
	kfree(fake);
}

/*
 * OPPO's syscall wrapper compares uid/euid/fsuid before and after every
 * non-set*id syscall and kills the caller (plus sends KEVENT_ROOT_EVENT to
 * ColorOS) when a process gains root inside an ioctl. Committing the cred in
 * task_work runs on return to user mode, after that syscall-exit check.
 */
static void grant_root_tw_func(struct callback_head *cb)
{
	struct ksu419_grant_tw *tw =
		container_of(cb, struct ksu419_grant_tw, cb);
	struct cred *new = tw->new;
	struct task_struct *fake = tw->fake;
	int ret;

	kfree(tw);
	if (current->flags & PF_EXITING) {
		diag_grant_tw_skipped++;
		ksu419_trace("grant tw skip exiting pid=%d\n", current->pid);
		kfree(fake);
		abort_creds(new);
		return;
	}
	ret = commit_creds(new);
	diag_grant_committed++;
	ksu419_trace("grant tw committed ret=%d cred=%lx uid=%u euid=%u\n",
		     ret, (unsigned long)current->cred,
		     from_kuid_munged(current_user_ns(), current->cred->uid),
		     from_kuid_munged(current_user_ns(), current->cred->euid));
	ksu419_disable_seccomp(fake);
	pr_info("ksu419: GRANT_ROOT committed pid=%d ret=%d\n", current->pid,
		ret);
}

static kernel_cap_t cap_from_u64(u64 mask)
{
	kernel_cap_t c;

	c.val[0] = (u32)mask;
	c.val[1] = (u32)(mask >> 32);
	return c;
}

static void set_selinux_sid(struct cred *cred, const char *domain)
{
	u32 sid = 0;
	struct ksu419_task_security *tsec;
	int rc;

	if (!domain || !*domain) {
		ksu419_trace("selinux sid skip: empty domain\n");
		return;
	}
	if (!cred->security) {
		ksu419_trace("selinux sid skip: cred->security NULL\n");
		return;
	}

	ksu419_trace("selinux secctx domain=%s sec=%lx\n", domain,
		     (unsigned long)cred->security);
	rc = security_secctx_to_secid(domain, strlen(domain), &sid);
	if ((rc || !sid) && strcmp(domain, "u:r:system_app:s0")) {
		/*
		 * Stock policy lacks the ksu domain. Do not fall back to init:
		 * OPPO policy has type_transition init shell_exec:process
		 * oppo_shell, and oppo_shell is denied service_manager find for
		 * package/display, which kills libsu's RootServerMain before it
		 * can broadcast its binder.
		 *
		 * Fall back to system_app instead of shell: system_app can
		 * execute shell_exec/toolbox_exec, find the package/display
		 * services, and has property_service set on ctl_default_prop.
		 * shell has no ctl.default allow, so ksud soft-reboot's
		 * `stop`/`start` (ctl.start/ctl.stop legacy check resolves to
		 * ctl_default_prop) is denied from a shell root domain.
		 */
		domain = "u:r:system_app:s0";
		ksu419_trace("selinux fallback to system_app\n");
		rc = security_secctx_to_secid(domain, strlen(domain), &sid);
	}
	if (rc || !sid) {
		ksu419_trace("selinux secctx failed rc=%d sid=%u\n", rc, sid);
		pr_warn("ksu419: secctx_to_secid failed: %d\n", rc);
		return;
	}
	tsec = cred->security;
	ksu419_trace("selinux tsec=%lx old_sid=%u new_sid=%u\n",
		     (unsigned long)tsec, tsec->sid, sid);
	tsec->sid = sid;
}

static struct cred *ksu419_build_root_cred(const struct root_profile *rp)
{
	struct cred *new;
	struct user_struct *new_user;
	struct group_info *gi;
	u32 i, n;

	ksu419_trace("grant enter pid=%d comm=%s rp=%d\n",
		     current->pid, current->comm, rp != NULL);
	new = prepare_creds();
	if (!new) {
		ksu419_trace("grant prepare_creds failed\n");
		return ERR_PTR(-ENOMEM);
	}
	ksu419_trace("grant cred new=%lx usage=%d old_uid=%u old_euid=%u\n",
		     (unsigned long)new, atomic_read(&new->usage),
		     from_kuid_munged(new->user_ns, new->uid),
		     from_kuid_munged(new->user_ns, new->euid));

	new->uid = make_kuid(new->user_ns, rp ? rp->uid : 0);
	new->gid = make_kgid(new->user_ns, rp ? rp->gid : 0);
	new->suid = new->uid;
	new->sgid = new->gid;
	new->euid = new->uid;
	new->egid = new->gid;
	new->fsuid = new->uid;
	new->fsgid = new->gid;
	new->securebits = 0;
	ksu419_trace("grant ids set uid=%u euid=%u gid=%u\n",
		     from_kuid_munged(new->user_ns, new->uid),
		     from_kuid_munged(new->user_ns, new->euid),
		     from_kgid_munged(new->user_ns, new->gid));

	if (ksu419_p_alloc_uid && ksu419_p_free_uid) {
		new_user = ksu419_p_alloc_uid(new->uid);
		ksu419_trace("grant alloc_uid -> %lx old_user=%lx\n",
			     (unsigned long)new_user,
			     (unsigned long)new->user);
		if (new_user) {
			ksu419_p_free_uid(new->user);
			new->user = new_user;
			ksu419_trace("grant user switched\n");
		} else {
			ksu419_trace("grant alloc_uid NULL\n");
		}
	} else {
		ksu419_trace("grant alloc_uid unavailable\n");
	}

	if (rp && rp->groups_count > 0) {
		n = min_t(u32, rp->groups_count, KSU_MAX_GROUPS);
		ksu419_trace("grant groups alloc n=%u\n", n);
		gi = groups_alloc(n);
		if (gi) {
			for (i = 0; i < n; i++)
				GROUP_AT(gi, i) = make_kgid(new->user_ns, rp->groups[i]);
			ksu419_trace("grant set_groups gi=%lx\n",
				     (unsigned long)gi);
			set_groups(new, gi);
			put_group_info(gi);
			ksu419_trace("grant groups done\n");
		} else {
			ksu419_trace("grant groups_alloc failed\n");
		}
	} else {
		ksu419_trace("grant groups alloc empty\n");
		gi = groups_alloc(0);
		if (!gi) {
			ksu419_trace("grant abort_creds (empty groups failed)\n");
			abort_creds(new);
			return ERR_PTR(-ENOMEM);
		}
		set_groups(new, gi);
		put_group_info(gi);
		ksu419_trace("grant groups empty done\n");
	}

	if (rp) {
		new->cap_inheritable = cap_from_u64(rp->capabilities.inheritable);
		new->cap_permitted = cap_from_u64(rp->capabilities.permitted);
		new->cap_effective = cap_from_u64(rp->capabilities.effective);
		new->cap_bset = KSU419_CAP_FULL;
		new->cap_ambient = KSU419_CAP_FULL;
	} else {
		new->cap_inheritable = KSU419_CAP_FULL;
		new->cap_permitted = KSU419_CAP_FULL;
		new->cap_effective = KSU419_CAP_FULL;
		new->cap_bset = KSU419_CAP_FULL;
		new->cap_ambient = KSU419_CAP_FULL;
	}
	ksu419_trace("grant caps set eff=%x/%x amb=%x/%x\n",
		     new->cap_effective.val[0], new->cap_effective.val[1],
		     new->cap_ambient.val[0], new->cap_ambient.val[1]);

	set_selinux_sid(new, (rp && rp->selinux_domain[0]) ? rp->selinux_domain
							  : "u:r:ksu:s0");
	return new;
}

/*
 * Synchronous root commit for callers that are already past OPPO's syscall
 * exit check, such as the sucompat exec task_work. Callers must not hold
 * spinlocks and must allow GFP_KERNEL.
 */
int ksu419_grant_root_now(const struct root_profile *rp)
{
	struct cred *new;
	struct task_struct *fake = NULL;
	int ret;

	new = ksu419_build_root_cred(rp);
	if (IS_ERR(new))
		return PTR_ERR(new);
	if (ksu419_p_put_seccomp_filter && current->seccomp.filter)
		fake = kmalloc(sizeof(*fake), GFP_KERNEL);
	ret = commit_creds(new);
	ksu419_disable_seccomp(fake);
	ksu419_trace("grant now committed ret=%d cred=%lx uid=%u euid=%u\n",
		     ret, (unsigned long)current->cred,
		     from_kuid_munged(current_user_ns(), current->cred->uid),
		     from_kuid_munged(current_user_ns(), current->cred->euid));
	return ret;
}

int ksu419_grant_root(const struct root_profile *rp)
{
	struct cred *new;
	int ret;

	new = ksu419_build_root_cred(rp);
	if (IS_ERR(new))
		return PTR_ERR(new);

	ksu419_trace("grant prepare done new=%lx usage=%d tw=%lx\n",
		     (unsigned long)new, atomic_read(&new->usage),
		     (unsigned long)ksu419_p_task_work_add);
	if (ksu419_p_task_work_add) {
		struct ksu419_grant_tw *tw;
		struct task_struct *fake = NULL;

		if (ksu419_p_put_seccomp_filter && current->seccomp.filter)
			fake = kmalloc(sizeof(*fake), GFP_KERNEL);
		tw = kzalloc(sizeof(*tw), GFP_KERNEL);
		if (!tw) {
			ksu419_trace("grant tw alloc failed\n");
			kfree(fake);
			abort_creds(new);
			return -ENOMEM;
		}
		tw->new = new;
		tw->fake = fake;
		tw->cb.func = grant_root_tw_func;
		ret = ksu419_p_task_work_add(current, &tw->cb, true);
		if (ret) {
			ksu419_trace("grant tw queue failed ret=%d\n", ret);
			kfree(tw);
			kfree(fake);
			abort_creds(new);
			return ret;
		}
		diag_grant_queued++;
		ksu419_trace("grant tw queued pid=%d new=%lx seccomp_fake=%lx\n",
			     current->pid, (unsigned long)new,
			     (unsigned long)fake);
		return 0;
	}

	/* Fallback when task_work_add is unavailable (triggers OPPO check). */
	ksu419_trace("grant direct commit new=%lx usage=%d\n",
		     (unsigned long)new, atomic_read(&new->usage));
	ret = commit_creds(new);
	ksu419_disable_seccomp(NULL);
	ksu419_trace("grant committed ret=%d cred=%lx uid=%u euid=%u\n",
		     ret, (unsigned long)current->cred,
		     from_kuid_munged(current_user_ns(), current->cred->uid),
		     from_kuid_munged(current_user_ns(), current->cred->euid));
	return ret;
}
