/* SPDX-License-Identifier: GPL-2.0 */
/*
 * modpost replacement for the out-of-tree 4.19 SukiSU module.
 *
 * There is no full kernel source tree or kbuild here, so supply the pieces
 * modpost normally emits:
 *   - __this_module in .gnu.linkonce.this_module, with the init/exit aliases
 *     created by module_init()/module_exit() in main.c;
 *   - .modinfo with the device's exact vermagic;
 *   - a 1-byte __versions section so check_version() warns and continues
 *     instead of going through try_to_force_load() (compiled out);
 *   - empty .plt/.init.plt required by module_frob_arch_sections() when
 *     CONFIG_ARM64_MODULE_PLTS=y.
 *
 * Never delete THIS_MODULE->mkobj.kobj here: 4.19 free_module() calls
 * sysfs_remove_group() on it unconditionally and panics in kernfs_find_ns()
 * if kobject_del() already cleared kobj->sd.
 */
#include <linux/module.h>
#include <linux/init.h>

extern int init_module(void);
extern void cleanup_module(void);

char __this_module_size_check[(sizeof(struct module) == 0x340) ? 1 : -1];

struct module __this_module
__attribute__((section(".gnu.linkonce.this_module"), used)) = {
	.name = "kernelsu",
	.init = init_module,
	.exit = cleanup_module,
};

static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_vermagic[] =
	"vermagic=4.19.152-perf+ SMP preempt mod_unload modversions aarch64";
static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_name[] = "name=kernelsu";
static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_depends[] = "depends=";

__asm__(
	".section __versions,\"a\"\n"
	".byte 0\n"
	".previous\n"
	".section .plt,\"ax\"\n"
	".byte 0\n"
	".previous\n"
	".section .init.plt,\"ax\"\n"
	".byte 0\n"
	".previous\n"
);
