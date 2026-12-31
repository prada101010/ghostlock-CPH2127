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
	if ((rc || !sid) && strcmp(domain, "u:r:init:s0")) {
		/* ksu domain may not exist on stock policy; init is broad enough. */
		domain = "u:r:init:s0";
		ksu419_trace("selinux fallback to init\n");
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

int ksu419_grant_root(const struct root_profile *rp)
{
	struct cred *new;
	struct user_struct *new_user;
	struct group_info *gi;
	u32 i, n;
	int ret;

	ksu419_trace("grant enter pid=%d comm=%s rp=%d\n",
		     current->pid, current->comm, rp != NULL);
	new = prepare_creds();
	if (!new) {
		ksu419_trace("grant prepare_creds failed\n");
		return -ENOMEM;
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
			return -ENOMEM;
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

	ksu419_trace("grant commit new=%lx usage=%d\n",
		     (unsigned long)new, atomic_read(&new->usage));
	ret = commit_creds(new);
	ksu419_trace("grant committed ret=%d cred=%lx uid=%u euid=%u\n",
		     ret, (unsigned long)current->cred,
		     from_kuid_munged(current_user_ns(), current->cred->uid),
		     from_kuid_munged(current_user_ns(), current->cred->euid));
	return ret;
}
