// SPDX-License-Identifier: GPL-2.0
/*
 * minlkm - minimal one-shot credential escalation helper for this TCL kernel.
 *
 * Design:
 *   - No KernelSU internals, no task_struct/cred/file field accesses.
 *   - Prepare root creds in module_init (normal process context, full caps).
 *   - A kprobe on a rare syscall checks a random 32-bit marker in x0.
 *   - Only a caller that supplies the marker gets the prepared root cred via
 *     override_creds() (no allocation/sleep in the kprobe handler).
 *   - The helper then returns to user mode with full effective capabilities
 *     and can normalize real uid/gid via setresuid()/setresgid() in normal
 *     syscall context.
 *
 * The BUILD_BUG_ON lines below are derived from this device's
 * /sys/kernel/btf/vmlinux.  The build must use the device's config.gz.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/stddef.h>
#include <asm/ptrace.h>

#define MINLKM_MAGIC 0x4d4c4b31UL /* 1296841521; must stay positive int32 */

static struct cred *minlkm_root_cred;
static atomic_t minlkm_fired = ATOMIC_INIT(0);

static int minlkm_registered;

static struct kprobe minlkm_kps[] = {
	{
		.symbol_name = "__arm64_sys_getpgid",
		.pre_handler = NULL, /* set in init */
	},
	{
		.symbol_name = "__arm64_sys_prctl",
		.pre_handler = NULL, /* set in init */
	},
};

static int minlkm_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!regs || regs->regs[0] != MINLKM_MAGIC)
		return 0;

	if (atomic_cmpxchg(&minlkm_fired, 0, 1) != 0)
		return 0;

	if (!minlkm_root_cred)
		return 0;

	/*
	 * Deliberately only override current->cred.  This is the non-sleeping
	 * part of the escalation; commit_creds() happens later from normal
	 * syscall context after the helper returns to user mode.
	 */
	override_creds(minlkm_root_cred);
	minlkm_root_cred = NULL;
	pr_info("minlkm: cred override delivered\n");
	return 0;
}

static int __init minlkm_init(void)
{
	int i, ok = 0;

	/* Keep these in sync with the device BTF. */
	BUILD_BUG_ON(sizeof(struct module) != 1024);
	BUILD_BUG_ON(offsetof(struct module, name) != 0x18);
	BUILD_BUG_ON(offsetof(struct module, cfi_check) != 0x110);
	BUILD_BUG_ON(offsetof(struct module, sig_ok) != 0x169);
	BUILD_BUG_ON(offsetof(struct module, init) != 0x178);
	BUILD_BUG_ON(offsetof(struct module, core_layout) != 0x180);
	BUILD_BUG_ON(offsetof(struct module, arch) != 0x220);
	BUILD_BUG_ON(offsetof(struct module, kallsyms) != 0x2c0);
	BUILD_BUG_ON(offsetof(struct module, btf_data) != 0x350);
	BUILD_BUG_ON(offsetof(struct module, kprobes_text_start) != 0x390);
	BUILD_BUG_ON(offsetof(struct module, exit) != 0x3d0);

	BUILD_BUG_ON(sizeof(struct kprobe) != 128);
	BUILD_BUG_ON(offsetof(struct kprobe, symbol_name) != 0x30);
	BUILD_BUG_ON(offsetof(struct kprobe, pre_handler) != 0x40);
	BUILD_BUG_ON(offsetof(struct kprobe, flags) != 0x78);

	BUILD_BUG_ON(sizeof(struct pt_regs) != 336);
	BUILD_BUG_ON(offsetof(struct pt_regs, regs) != 0);

	minlkm_root_cred = prepare_kernel_cred(NULL);
	if (!minlkm_root_cred) {
		pr_err("minlkm: prepare_kernel_cred failed\n");
		return -ENOMEM;
	}

	for (i = 0; i < ARRAY_SIZE(minlkm_kps); i++) {
		int ret;

		minlkm_kps[i].pre_handler = minlkm_pre;
		ret = register_kprobe(&minlkm_kps[i]);
		if (ret) {
			pr_warn("minlkm: register_kprobe(%s) failed: %d\n",
				minlkm_kps[i].symbol_name, ret);
			continue;
		}
		ok++;
	}

	if (!ok) {
		pr_err("minlkm: no kprobe could be registered\n");
		return -EINVAL;
	}

	minlkm_registered = ok;
	pr_info("minlkm: loaded (%d kprobes), trigger magic=%#lx\n",
		ok, MINLKM_MAGIC);
	return 0;
}

static void __exit minlkm_exit(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(minlkm_kps); i++) {
		if (minlkm_kps[i].pre_handler)
			unregister_kprobe(&minlkm_kps[i]);
	}
	pr_info("minlkm: unloaded\n");
}

module_init(minlkm_init);
module_exit(minlkm_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("research");
MODULE_DESCRIPTION("minimal one-shot credential escalation for TCL TV research");
