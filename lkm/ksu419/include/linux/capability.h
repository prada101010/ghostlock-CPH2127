#ifndef __KSU419_CAPABILITY_H
#define __KSU419_CAPABILITY_H

#include <uapi/linux/capability.h>

/* 4.19 kernel_cap_t (CONFIG_SECURITY_FILE_CAPABILITIES, 2 x u32) */
typedef struct {
	__u32 val[2];
} kernel_cap_t;

#define KSU419_CAP_FULL ((kernel_cap_t){ { 0xffffffffU, 0xffffffffU } })

static inline bool cap_issubset(kernel_cap_t a, kernel_cap_t b)
{
	return !(a.val[0] & ~b.val[0]) && !(a.val[1] & ~b.val[1]);
}

static inline kernel_cap_t cap_intersect(kernel_cap_t a, kernel_cap_t b)
{
	kernel_cap_t r = { { a.val[0] & b.val[0], a.val[1] & b.val[1] } };
	return r;
}

extern bool capable(int cap);

#endif
