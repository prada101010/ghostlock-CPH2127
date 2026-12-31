/* SPDX-License-Identifier: GPL-2.0 */
/*
 * In-memory diagnostic ring buffer with a panic notifier dump.
 *
 * The last KSU419_TRACE_SLOTS events are kept in a fixed ring (no allocation,
 * safe from tracepoints and IRQ-disabled context). On panic the notifier prints
 * the ring with pr_emerg (captured by pstore/console) and writes it to the
 * pre-opened trace file, then fsyncs. The same ring can be flushed on demand
 * by writing to /sys/module/kernelsu/parameters/dump_trace.
 */
#include "ksu419.h"
#include <linux/notifier.h>
#include <linux/jiffies.h>
#include <linux/moduleparam.h>
#include <stdarg.h>

#define KSU419_TRACE_SLOTS 160
#define KSU419_TRACE_LEN 192

struct ksu419_trace_rec {
	u64 seq;
	u64 jiffies;
	char text[KSU419_TRACE_LEN];
};

static struct ksu419_trace_rec trace_ring[KSU419_TRACE_SLOTS];
static DEFINE_RAW_SPINLOCK(trace_lock);
static u64 trace_seq;
static unsigned int trace_head;
static unsigned int trace_count;

static struct file *trace_fp;
static bool trace_nb_registered;
static bool trace_dumping;
static struct notifier_block ksu419_panic_nb;

void ksu419_trace(const char *fmt, ...)
{
	char buf[KSU419_TRACE_LEN];
	va_list ap;
	unsigned long flags;
	unsigned int i;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	buf[sizeof(buf) - 1] = '\0';

	raw_spin_lock_irqsave(&trace_lock, flags);
	i = trace_head;
	trace_seq++;
	trace_ring[i].seq = trace_seq;
	trace_ring[i].jiffies = jiffies;
	memcpy(trace_ring[i].text, buf, sizeof(buf));
	trace_head = (i + 1) % KSU419_TRACE_SLOTS;
	if (trace_count < KSU419_TRACE_SLOTS)
		trace_count++;
	raw_spin_unlock_irqrestore(&trace_lock, flags);
}

static void trace_dump_ring(bool in_panic, unsigned long action)
{
	unsigned int head = READ_ONCE(trace_head);
	unsigned int count = READ_ONCE(trace_count);
	unsigned int n = count > KSU419_TRACE_SLOTS ? KSU419_TRACE_SLOTS : count;
	unsigned int start = (head + KSU419_TRACE_SLOTS - n) % KSU419_TRACE_SLOTS;
	mm_segment_t old_fs;
	struct file *f = NULL;
	loff_t pos = 0;
	unsigned int i;

	if (in_panic) {
		if (trace_dumping)
			return;
		trace_dumping = true;
		pr_emerg("ksu419: PANIC action=%lu trace entries=%u\n",
			 action, n);
		f = trace_fp;
	} else {
		f = filp_open("/data/local/tmp/ksu419_trace.txt",
			      O_WRONLY | O_CREAT | O_TRUNC, 0666);
		if (IS_ERR(f)) {
			pr_warn("ksu419: trace dump open failed: %ld\n",
				PTR_ERR(f));
			f = NULL;
		}
	}

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	for (i = 0; i < n; i++) {
		unsigned int idx = (start + i) % KSU419_TRACE_SLOTS;
		struct ksu419_trace_rec rec;
		char hdr[64];
		int hl;

		memcpy(&rec, &trace_ring[idx], sizeof(rec));
		rec.text[KSU419_TRACE_LEN - 1] = '\0';
		hl = scnprintf(hdr, sizeof(hdr), "[%llu j=%llu] ",
			       (unsigned long long)rec.seq,
			       (unsigned long long)rec.jiffies);
		if (in_panic)
			pr_emerg("ksu419: %s%s", hdr, rec.text);
		if (f) {
			kernel_write(f, hdr, hl, &pos);
			kernel_write(f, rec.text, strlen(rec.text), &pos);
		}
	}
	if (in_panic)
		pr_emerg("ksu419: === trace dump end ===\n");
	if (f) {
		static const char tail[] = "=== trace dump end ===\n";

		kernel_write(f, tail, sizeof(tail) - 1, &pos);
		vfs_fsync(f, 0);
	}
	set_fs(old_fs);

	if (!in_panic && f)
		filp_close(f, NULL);
	if (in_panic)
		trace_dumping = false;
}

static int ksu419_panic_notify(struct notifier_block *nb,
			       unsigned long action, void *data)
{
	trace_dump_ring(true, action);
	return NOTIFY_OK;
}

static int trace_dump_param_set(const char *val,
				const struct kernel_param *kp)
{
	trace_dump_ring(false, 0);
	return 0;
}

static const struct kernel_param_ops trace_dump_param_ops = {
	.set = trace_dump_param_set,
};

module_param_cb(dump_trace, &trace_dump_param_ops, NULL, 0200);

int ksu419_trace_init(void)
{
	int rc;

	trace_fp = filp_open("/data/local/tmp/ksu419_trace.txt",
			     O_WRONLY | O_CREAT | O_TRUNC, 0666);
	if (IS_ERR(trace_fp)) {
		pr_warn("ksu419: trace file open failed: %ld\n",
			PTR_ERR(trace_fp));
		trace_fp = NULL;
	} else {
		vfs_fsync(trace_fp, 0);
	}

	ksu419_panic_nb.notifier_call = ksu419_panic_notify;
	ksu419_panic_nb.priority = 0;
	rc = atomic_notifier_chain_register(&panic_notifier_list,
					    &ksu419_panic_nb);
	if (rc) {
		pr_err("ksu419: panic notifier register failed: %d\n", rc);
	} else {
		trace_nb_registered = true;
	}
	ksu419_trace("trace init fp=%d panic_nb=%d\n",
		     trace_fp != NULL, trace_nb_registered);
	return 0;
}

void ksu419_trace_exit(void)
{
	if (trace_nb_registered) {
		atomic_notifier_chain_unregister(&panic_notifier_list,
						 &ksu419_panic_nb);
		trace_nb_registered = false;
	}
	if (trace_fp) {
		filp_close(trace_fp, NULL);
		trace_fp = NULL;
	}
}
