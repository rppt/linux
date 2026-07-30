/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __MEMCG_TRANSFER_TEST_H
#define __MEMCG_TRANSFER_TEST_H

#include <linux/ioctl.h>
#include <linux/types.h>

struct memcg_transfer_test {
	__s32 memfd;
	__s32 cgroup;
	__u32 flags;
	__u32 pad;
	__u64 nr_pages;
};

#define MEMCG_TRANSFER_TEST	_IOWR('M', 0x80, struct memcg_transfer_test)

#endif /* __MEMCG_TRANSFER_TEST_H */
