/* SPDX-License-Identifier: GPL-2.0 */
/*
 * In-memory SukiSU policy: manager app ID, allow/deny UIDs and app profiles.
 *
 * The manager is crowned by package name from /data/system/packages.list at
 * module init; ksud then installs its own root profile through
 * KSU_IOCTL_SET_APP_PROFILE. All structures are freed only after
 * synchronize_rcu(), so no in-flight ioctl can touch released memory.
 */
#include "ksu419.h"
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/stat.h>
#include <linux/fcntl.h>

LIST_HEAD(ksu419_profiles_head);
static DEFINE_MUTEX(profiles_lock);
static u32 manager_appid;
static int profile_count;

/* Profile ioctl diagnostics exposed under /sys/module/kernelsu/parameters/. */
static unsigned long diag_prof_set_calls;
static unsigned long diag_prof_set_ok;
static unsigned long diag_prof_set_err;
static unsigned long diag_prof_get_calls;
static unsigned long diag_prof_get_err;
static int diag_prof_count;
static int diag_prof_set_last_ret;
static unsigned int diag_prof_set_last_ver;
static int diag_prof_set_last_uid;
static int diag_prof_set_last_allow;
static char diag_prof_set_last_key[64];

module_param_named(prof_set_calls, diag_prof_set_calls, ulong, 0444);
module_param_named(prof_set_ok, diag_prof_set_ok, ulong, 0444);
module_param_named(prof_set_err, diag_prof_set_err, ulong, 0444);
module_param_named(prof_get_calls, diag_prof_get_calls, ulong, 0444);
module_param_named(prof_get_err, diag_prof_get_err, ulong, 0444);
module_param_named(prof_count, diag_prof_count, int, 0444);
module_param_named(prof_set_last_ret, diag_prof_set_last_ret, int, 0444);
module_param_named(prof_set_last_ver, diag_prof_set_last_ver, uint, 0444);
module_param_named(prof_set_last_uid, diag_prof_set_last_uid, int, 0444);
module_param_named(prof_set_last_allow, diag_prof_set_last_allow, int, 0444);
module_param_string(prof_set_last_key, diag_prof_set_last_key,
		    sizeof(diag_prof_set_last_key), 0444);

static void record_set_profile_key(const struct app_profile *p)
{
	size_t len = strnlen(p->key, sizeof(p->key));

	if (len >= sizeof(diag_prof_set_last_key))
		len = sizeof(diag_prof_set_last_key) - 1;
	memcpy(diag_prof_set_last_key, p->key, len);
	diag_prof_set_last_key[len] = '\0';
	diag_prof_set_last_ver = p->version;
	diag_prof_set_last_uid = p->curr_uid;
	diag_prof_set_last_allow = p->allow_su ? 1 : 0;
}

static struct profile_entry *find_profile_locked(const char *key)
{
	struct profile_entry *e;

	list_for_each_entry(e, &ksu419_profiles_head, list) {
		if (!strcmp(e->profile.key, key))
			return e;
	}
	return NULL;
}

u32 ksu419_get_manager_appid(void)
{
	return READ_ONCE(manager_appid);
}

int ksu419_set_manager_appid(u32 appid)
{
	if (appid < 10000)
		return -EINVAL;
	WRITE_ONCE(manager_appid, appid);
	ksu419_trace("manager appid=%u\n", appid);
	pr_info("ksu419: manager appid=%u\n", appid);
	return 0;
}

bool ksu419_uid_granted_root(u32 uid)
{
	struct profile_entry *e;
	bool granted = false;

	if (uid == 0)
		return true;
	if (uid == READ_ONCE(manager_appid))
		return true;

	rcu_read_lock();
	list_for_each_entry_rcu(e, &ksu419_profiles_head, list) {
		if (e->profile.allow_su && e->profile.curr_uid == (s32)uid) {
			granted = true;
			break;
		}
	}
	rcu_read_unlock();
	return granted;
}

bool ksu419_uid_should_umount(u32 uid)
{
	return false;
}

int ksu419_get_app_profile(struct app_profile __user *up)
{
	struct app_profile req;
	struct profile_entry *e;
	int ret = -ENOENT;

	diag_prof_get_calls++;
	if (copy_from_user(&req, up, sizeof(req))) {
		diag_prof_get_err++;
		return -EFAULT;
	}

	mutex_lock(&profiles_lock);
	e = find_profile_locked(req.key);
	if (e) {
		if (copy_to_user(up, &e->profile, sizeof(e->profile)))
			ret = -EFAULT;
		else
			ret = 0;
	}
	mutex_unlock(&profiles_lock);
	if (ret)
		diag_prof_get_err++;
	return ret;
}

int ksu419_set_app_profile(const struct app_profile __user *up)
{
	struct app_profile p = {0};
	struct profile_entry *e;
	int ret;

	diag_prof_set_calls++;
	if (copy_from_user(&p, up, sizeof(p))) {
		ret = -EFAULT;
		goto fail;
	}
	record_set_profile_key(&p);
	if (p.version != KSU_APP_PROFILE_VER) {
		ret = -EINVAL;
		goto fail;
	}
	if (p.curr_uid < 10000 && p.curr_uid != 0) {
		ret = -EINVAL;
		goto fail;
	}

	mutex_lock(&profiles_lock);
	e = find_profile_locked(p.key);
	if (e) {
		e->profile = p;
	} else {
		if (profile_count >= KSU419_MAX_PROFILES) {
			mutex_unlock(&profiles_lock);
			ret = -ENOSPC;
			goto fail;
		}
		e = kzalloc(sizeof(*e), GFP_KERNEL);
		if (!e) {
			mutex_unlock(&profiles_lock);
			ret = -ENOMEM;
			goto fail;
		}
		e->profile = p;
		list_add_rcu(&e->list, &ksu419_profiles_head);
		profile_count++;
	}
	if (p.allow_su && p.curr_uid > 0 && !strcmp(p.key, KSU419_PACKAGE))
		WRITE_ONCE(manager_appid, (u32)p.curr_uid);
	diag_prof_count = profile_count;
	mutex_unlock(&profiles_lock);

	diag_prof_set_ok++;
	diag_prof_set_last_ret = 0;
	ksu419_trace("set_profile ok key=%.64s uid=%d allow=%d ver=%u total=%d\n",
		     p.key, p.curr_uid, p.allow_su, p.version, profile_count);
	pr_info("ksu419: profile %s uid=%d allow_su=%d\n", p.key,
		p.curr_uid, p.allow_su);
	return 0;

fail:
	diag_prof_set_err++;
	diag_prof_set_last_ret = ret;
	ksu419_trace("set_profile fail key=%.64s uid=%d allow=%d ver=%u ret=%d\n",
		     diag_prof_set_last_key, p.curr_uid, p.allow_su,
		     p.version, ret);
	return ret;
}

/*
 * Fallback crown: /data/user/0/<package> is owned by the app UID. This path
 * does not depend on parsing packages.list and works when file reads from
 * kernel context return unexpected data.
 */
static bool crown_manager_by_data_dir(void)
{
	struct path path;
	struct kstat st;
	const char *dir = "/data/user/0/" KSU419_PACKAGE;
	int rc;

	rc = kern_path(dir, LOOKUP_FOLLOW, &path);
	if (rc) {
		ksu419_trace("crown fallback kern_path err=%d\n", rc);
		return false;
	}
	rc = vfs_getattr(&path, &st, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	path_put(&path);
	if (rc) {
		ksu419_trace("crown fallback vfs_getattr err=%d\n", rc);
		return false;
	}
	if (st.uid.val < 10000) {
		ksu419_trace("crown fallback uid=%u invalid\n", st.uid.val);
		return false;
	}
	ksu419_set_manager_appid((u32)st.uid.val);
	return true;
}

/*
 * Returns 1 when line is the manager entry with a parsed uid, 0 when the line
 * is unrelated, -1 when the prefix matched but the uid could not be parsed.
 */
static int parse_manager_line(const char *line, unsigned long *uid)
{
	size_t off = sizeof(KSU419_PACKAGE);

	if (strncmp(line, KSU419_PACKAGE " ", off))
		return 0;
	while (line[off] == ' ' || line[off] == '\t')
		off++;
	return kstrtoul(line + off, 10, uid) == 0 ? 1 : -1;
}

/*
 * Read /data/system/packages.list in small order-0 chunks and pick the manager
 * line. A 64 KiB single allocation (order-4) can fail at insmod time under
 * memory fragmentation, which left manager_appid = 0 and disabled all hooks.
 */
static int crown_manager(void)
{
	struct file *f;
	char *buf;
	char line[64];
	size_t linelen = 0;
	loff_t pos = 0;
	ssize_t n;
	int ret = 0;
	bool found = false;
	u64 total = 0;
	bool logged_first = false;

	f = filp_open("/data/system/packages.list", O_RDONLY, 0);
	if (IS_ERR(f)) {
		ksu419_trace("crown open failed err=%ld\n", PTR_ERR(f));
		return PTR_ERR(f);
	}

	buf = kmalloc(1024, GFP_KERNEL);
	if (!buf) {
		ksu419_trace("crown kmalloc(1024) failed\n");
		filp_close(f, NULL);
		return -ENOMEM;
	}

	for (;;) {
		ssize_t i;

		n = kernel_read(f, buf, 1024, &pos);
		if (n < 0) {
			ret = (int)n;
			ksu419_trace("crown read failed err=%zd\n", n);
			break;
		}
		if (n == 0) {
			if (linelen) {
				unsigned long uid;
				int pr;

				line[linelen] = '\0';
				pr = parse_manager_line(line, &uid);
				if (pr > 0) {
					found = true;
					ksu419_set_manager_appid((u32)uid);
				} else if (pr < 0) {
					ksu419_trace("crown prefix parse failed: %.32s\n",
						     line);
				}
			}
			break;
		}
		if (!logged_first) {
			logged_first = true;
			ksu419_trace("crown first n=%zd: %*phN\n", n, 24, buf);
		}
		total += n;

		for (i = 0; i < n; i++) {
			char c = buf[i];

			if (c != '\n') {
				if (linelen < sizeof(line) - 1)
					line[linelen++] = c;
				continue;
			}
			if (linelen) {
				unsigned long uid;
				int pr;

				line[linelen] = '\0';
				pr = parse_manager_line(line, &uid);
				if (pr > 0) {
					found = true;
					ksu419_set_manager_appid((u32)uid);
					goto out;
				}
				if (pr < 0)
					ksu419_trace("crown prefix parse failed: %.32s\n",
						     line);
			}
			linelen = 0;
		}
	}

out:
	if (!found) {
		ksu419_trace("crown: %s not found (err=%d bytes=%llu)\n",
			     KSU419_PACKAGE, ret, total);
		found = crown_manager_by_data_dir();
	}
	kfree(buf);
	filp_close(f, NULL);
	return ret;
}

int ksu419_policy_init(void)
{
	int rc = crown_manager();

	if (rc && rc != -ENOENT)
		pr_warn("ksu419: packages.list read failed: %d\n", rc);
	return 0;
}

void ksu419_policy_exit(void)
{
	struct profile_entry *e, *tmp;
	LIST_HEAD(to_free);

	mutex_lock(&profiles_lock);
	list_for_each_entry_safe(e, tmp, &ksu419_profiles_head, list) {
		list_del_rcu(&e->list);
		list_add(&e->list, &to_free);
		profile_count--;
	}
	diag_prof_count = profile_count;
	mutex_unlock(&profiles_lock);
	synchronize_rcu();
	list_for_each_entry_safe(e, tmp, &to_free, list) {
		list_del(&e->list);
		kfree(e);
	}
}
