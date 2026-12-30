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

	if (!domain || !*domain || !cred->security)
		return;

	rc = security_secctx_to_secid(domain, strlen(domain), &sid);
	if ((rc || !sid) && strcmp(domain, "u:r:init:s0")) {
		/* ksu domain may not exist on stock policy; init is broad enough. */
		domain = "u:r:init:s0";
		rc = security_secctx_to_secid(domain, strlen(domain), &sid);
	}
	if (rc || !sid) {
		pr_warn("ksu419: secctx_to_secid failed: %d\n", rc);
		return;
	}
	tsec = cred->security;
	tsec->sid = sid;
}

int ksu419_grant_root(const struct root_profile *rp)
{
	struct cred *new;
	struct group_info *gi;
	u32 i;

	new = prepare_creds();
	if (!new)
		return -ENOMEM;

	new->uid = make_kuid(new->user_ns, rp ? rp->uid : 0);
	new->gid = make_kgid(new->user_ns, rp ? rp->gid : 0);
	new->suid = new->uid;
	new->sgid = new->gid;
	new->euid = new->uid;
	new->egid = new->gid;
	new->fsuid = new->uid;
	new->fsgid = new->gid;
	new->securebits = 0;

	if (ksu419_p_alloc_uid && ksu419_p_free_uid) {
		struct user_struct *new_user = ksu419_p_alloc_uid(new->uid);

		if (new_user) {
			ksu419_p_free_uid(new->user);
			new->user = new_user;
		}
	}

	if (rp && rp->groups_count > 0) {
		u32 n = min_t(u32, rp->groups_count, KSU_MAX_GROUPS);

		gi = groups_alloc(n);
		if (gi) {
			for (i = 0; i < n; i++)
				GROUP_AT(gi, i) = make_kgid(new->user_ns, rp->groups[i]);
			set_groups(new, gi);
			put_group_info(gi);
		}
	} else {
		gi = groups_alloc(0);
		if (!gi) {
			abort_creds(new);
			return -ENOMEM;
		}
		set_groups(new, gi);
		put_group_info(gi);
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

	set_selinux_sid(new, (rp && rp->selinux_domain[0]) ? rp->selinux_domain
							  : "u:r:ksu:s0");

	return commit_creds(new);
}
