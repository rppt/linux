// SPDX-License-Identifier: GPL-2.0
#include <linux/cgroup.h>
#include <linux/debugfs.h>
#include <linux/file.h>
#include <linux/memcontrol.h>
#include <linux/shmem_fs.h>
#include <linux/uaccess.h>

#include "memcg_transfer_test.h"

static long memcg_transfer_test_ioctl(struct file *file, unsigned int cmd,
				      unsigned long arg)
{
	struct cgroup_subsys_state *css;
	struct memcg_transfer_test test;
	struct mem_cgroup *target;
	struct fd memfd, cgroup;
	unsigned long nr_pages;
	int ret;

	if (cmd != MEMCG_TRANSFER_TEST)
		return -ENOTTY;
	if (copy_from_user(&test, (void __user *)arg, sizeof(test)))
		return -EFAULT;
	if (test.flags || test.pad)
		return -EINVAL;

	memfd = fdget(test.memfd);
	if (fd_empty(memfd))
		return -EBADF;

	cgroup = fdget_raw(test.cgroup);
	if (fd_empty(cgroup)) {
		ret = -EBADF;
		goto out_memfd;
	}

	css = css_tryget_online_from_dir(fd_file(cgroup)->f_path.dentry,
					 &memory_cgrp_subsys);
	if (IS_ERR(css)) {
		ret = PTR_ERR(css);
		goto out_cgroup;
	}

	target = mem_cgroup_from_css(css);
	ret = shmem_transfer_memcg(fd_file(memfd), target, &nr_pages);
	css_put(css);
	if (ret)
		goto out_cgroup;

	test.nr_pages = nr_pages;
	if (copy_to_user((void __user *)arg, &test, sizeof(test)))
		ret = -EFAULT;

out_cgroup:
	fdput(cgroup);
out_memfd:
	fdput(memfd);
	return ret;
}

static const struct file_operations memcg_transfer_test_fops = {
	.open = nonseekable_open,
	.unlocked_ioctl = memcg_transfer_test_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static int __init memcg_transfer_test_init(void)
{
	debugfs_create_file_unsafe("memcg_transfer", 0600, NULL, NULL,
				   &memcg_transfer_test_fops);
	return 0;
}
late_initcall(memcg_transfer_test_init);
