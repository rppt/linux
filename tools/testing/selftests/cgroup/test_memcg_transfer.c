// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE

#include <linux/limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <mm/memcg_transfer_test.h>

#include "kselftest.h"
#include "cgroup_util.h"

#define DEBUGFS_FILE	"/sys/kernel/debug/memcg_transfer"

#define DENSE_SIZE	(64UL << 20)	/* 64 MiB, fully resident file */
#define SPARSE_SIZE	(64UL << 20)	/* extent of the sparse file */
#define SMALL_SIZE	(8UL << 20)	/* smaller files for the fast cases */

/* memory.stat is updated asynchronously through rstat, so give it time. */
#define SHMEM_POLL_RETRIES		100
#define SHMEM_POLL_INTERVAL_US		(100 * 1000)	/* 100 ms */

static int page_size;

struct populate {
	int fd;
	size_t size;
	int sparse;
	unsigned long sparse_idx[2];
};

/* Distinct non-zero byte pattern per page, so holes are recognisable. */
static unsigned char page_pattern(unsigned long idx)
{
	return 0x40 + (idx % 0x30);
}

/*
 * Runs in a child moved into the source cgroup. Growing and touching the
 * shmem file here charges every allocated page to the source memory cgroup.
 */
static int populate_child(const char *cgroup, void *arg)
{
	struct populate *p = arg;
	unsigned long i, n = p->size / page_size;
	char *buf;

	buf = malloc(page_size);
	if (!buf)
		return EXIT_FAILURE;

	if (ftruncate(p->fd, p->size))
		goto err;

	if (p->sparse) {
		for (i = 0; i < 2; i++) {
			memset(buf, page_pattern(p->sparse_idx[i]), page_size);
			if (pwrite(p->fd, buf, page_size,
				   (off_t)p->sparse_idx[i] * page_size) != page_size)
				goto err;
		}
	} else {
		for (i = 0; i < n; i++) {
			memset(buf, page_pattern(i), page_size);
			if (pwrite(p->fd, buf, page_size,
				   (off_t)i * page_size) != page_size)
				goto err;
		}
	}

	free(buf);
	return EXIT_SUCCESS;
err:
	free(buf);
	return EXIT_FAILURE;
}

/* Read one page and compare it against a hole or its written pattern. */
static int verify_page(int fd, unsigned long idx, int expect_zero)
{
	char *buf, *expect;
	int ret = -1;

	buf = malloc(page_size);
	expect = malloc(page_size);
	if (!buf || !expect)
		goto out;

	if (pread(fd, buf, page_size, (off_t)idx * page_size) != page_size)
		goto out;

	memset(expect, expect_zero ? 0 : page_pattern(idx), page_size);
	ret = memcmp(buf, expect, page_size) ? -1 : 0;
out:
	free(buf);
	free(expect);
	return ret;
}

/* Read a cgroup's shmem byte counter, polling until it reaches @expected. */
static long wait_shmem(const char *cgroup, long expected)
{
	return cg_read_key_long_poll(cgroup, "memory.stat", "shmem ",
				     expected, SHMEM_POLL_RETRIES,
				     SHMEM_POLL_INTERVAL_US);
}

/* Read a cgroup's shmem byte counter, polling until it becomes non-zero. */
static long wait_shmem_nonzero(const char *cgroup)
{
	long val = -1;
	int i;

	for (i = 0; i < SHMEM_POLL_RETRIES; i++) {
		val = cg_read_key_long(cgroup, "memory.stat", "shmem ");
		if (val != 0)
			break;

		usleep(SHMEM_POLL_INTERVAL_US);
	}

	return val;
}

/*
 * Invoke the debugfs transfer ioctl. Returns 0 and the number of pages moved
 * on success, or a negative errno on failure.
 */
static int do_transfer(int memfd, const char *target, unsigned long *nr_pages)
{
	struct memcg_transfer_test req = {};
	int dfd, tfd, ret;

	tfd = dirfd_open_opath(target);
	if (tfd < 0)
		return -errno;

	dfd = open(DEBUGFS_FILE, O_RDWR);
	if (dfd < 0) {
		ret = -errno;
		close(tfd);
		return ret;
	}

	req.memfd = memfd;
	req.cgroup = tfd;
	ret = ioctl(dfd, MEMCG_TRANSFER_TEST, &req);
	if (ret < 0)
		ret = -errno;
	else if (nr_pages)
		*nr_pages = req.nr_pages;

	close(dfd);
	close(tfd);
	return ret;
}

/*
 * A fully resident memfd is transferred to an empty target: the whole shmem
 * charge moves, the reported page count matches the file and the data stays
 * intact.
 */
static int test_transfer_resident(const char *root)
{
	unsigned long nr_pages = 0, npages, i;
	char *src = NULL, *dst = NULL;
	struct populate p = {};
	int ret = KSFT_FAIL;
	long before, val;
	int memfd = -1;

	src = cg_name(root, "memcg_transfer_src");
	dst = cg_name(root, "memcg_transfer_dst");
	if (!src || !dst)
		goto cleanup;
	if (cg_create(src) || cg_create(dst))
		goto cleanup;

	memfd = memfd_create("memcg_transfer", 0);
	if (memfd < 0) {
		ksft_print_msg("memfd_create: %s\n", strerror(errno));
		goto cleanup;
	}

	p.fd = memfd;
	p.size = DENSE_SIZE;
	if (cg_run(src, populate_child, &p)) {
		ksft_print_msg("failed to populate source memfd\n");
		goto cleanup;
	}

	before = wait_shmem_nonzero(src);
	if (before < DENSE_SIZE || before % page_size) {
		ksft_print_msg("unexpected source shmem charge: %ld\n", before);
		goto cleanup;
	}

	if (do_transfer(memfd, dst, &nr_pages)) {
		ksft_print_msg("transfer failed\n");
		goto cleanup;
	}

	npages = before / page_size;
	if (nr_pages != npages) {
		ksft_print_msg("moved %lu pages, expected %lu\n", nr_pages, npages);
		goto cleanup;
	}

	val = wait_shmem(dst, before);
	if (val != before) {
		ksft_print_msg("target shmem %ld != %ld\n", val, before);
		goto cleanup;
	}
	val = wait_shmem(src, 0);
	if (val != 0) {
		ksft_print_msg("source shmem %ld != 0\n", val);
		goto cleanup;
	}

	for (i = 0; i < DENSE_SIZE / page_size; i++) {
		if (verify_page(memfd, i, 0)) {
			ksft_print_msg("data mismatch at page %lu\n", i);
			goto cleanup;
		}
	}

	ret = KSFT_PASS;
cleanup:
	if (memfd >= 0)
		close(memfd);
	if (dst) {
		cg_destroy(dst);
		free(dst);
	}
	if (src) {
		cg_destroy(src);
		free(src);
	}
	return ret;
}

/*
 * A sparse memfd transfers only its allocated pages. Holes stay unallocated
 * and read back as zero, and the moved page count matches the resident pages.
 */
static int test_transfer_sparse(const char *root)
{
	unsigned long idx0, idx1, hole0, hole1, nr_pages = 0;
	char *src = NULL, *dst = NULL;
	struct populate p = {};
	int ret = KSFT_FAIL;
	long before, val;
	int memfd = -1;
	struct stat before_st, after_st;

	idx0 = 0;
	idx1 = (SPARSE_SIZE / 2) / page_size;
	hole0 = (SPARSE_SIZE / 4) / page_size;
	hole1 = (3 * SPARSE_SIZE / 4) / page_size;

	src = cg_name(root, "memcg_transfer_src");
	dst = cg_name(root, "memcg_transfer_dst");
	if (!src || !dst)
		goto cleanup;
	if (cg_create(src) || cg_create(dst))
		goto cleanup;

	memfd = memfd_create("memcg_transfer", 0);
	if (memfd < 0) {
		ksft_print_msg("memfd_create: %s\n", strerror(errno));
		goto cleanup;
	}

	p.fd = memfd;
	p.size = SPARSE_SIZE;
	p.sparse = 1;
	p.sparse_idx[0] = idx0;
	p.sparse_idx[1] = idx1;
	if (cg_run(src, populate_child, &p)) {
		ksft_print_msg("failed to populate source memfd\n");
		goto cleanup;
	}

	before = wait_shmem_nonzero(src);
	if (before <= 0 || before % page_size) {
		ksft_print_msg("source shmem not charged: %ld\n", before);
		goto cleanup;
	}
	if (fstat(memfd, &before_st)) {
		ksft_print_msg("fstat: %s\n", strerror(errno));
		goto cleanup;
	}
	if ((unsigned long long)before_st.st_blocks * 512 >= SPARSE_SIZE) {
		ksft_print_msg("file not sparse: %llu bytes allocated\n",
			       (unsigned long long)before_st.st_blocks * 512);
		goto cleanup;
	}

	if (do_transfer(memfd, dst, &nr_pages)) {
		ksft_print_msg("transfer failed\n");
		goto cleanup;
	}

	if (nr_pages < 2 || nr_pages != (unsigned long)before / page_size) {
		ksft_print_msg("moved %lu pages, source shmem %ld\n",
			       nr_pages, before);
		goto cleanup;
	}

	val = wait_shmem(dst, before);
	if (val != before) {
		ksft_print_msg("target shmem %ld != %ld\n", val, before);
		goto cleanup;
	}
	val = wait_shmem(src, 0);
	if (val != 0) {
		ksft_print_msg("source shmem %ld != 0\n", val);
		goto cleanup;
	}

	if (fstat(memfd, &after_st)) {
		ksft_print_msg("fstat: %s\n", strerror(errno));
		goto cleanup;
	}
	if (after_st.st_blocks != before_st.st_blocks) {
		ksft_print_msg("allocated blocks changed from %llu to %llu\n",
			       (unsigned long long)before_st.st_blocks,
			       (unsigned long long)after_st.st_blocks);
		goto cleanup;
	}

	if (verify_page(memfd, idx0, 0) || verify_page(memfd, idx1, 0)) {
		ksft_print_msg("written data corrupted\n");
		goto cleanup;
	}
	if (verify_page(memfd, hole0, 1) || verify_page(memfd, hole1, 1)) {
		ksft_print_msg("hole does not read as zero\n");
		goto cleanup;
	}

	ret = KSFT_PASS;
cleanup:
	if (memfd >= 0)
		close(memfd);
	if (dst) {
		cg_destroy(dst);
		free(dst);
	}
	if (src) {
		cg_destroy(src);
		free(src);
	}
	return ret;
}

/*
 * A target whose memory.max cannot hold the charge rejects the transfer with
 * ENOMEM and neither source nor target ownership changes.
 */
static int test_transfer_max_reject(const char *root)
{
	char *src = NULL, *dst = NULL;
	unsigned long nr_pages = 0;
	struct populate p = {};
	int ret = KSFT_FAIL;
	long before, val;
	int memfd = -1, xret;

	src = cg_name(root, "memcg_transfer_src");
	dst = cg_name(root, "memcg_transfer_dst");
	if (!src || !dst)
		goto cleanup;
	if (cg_create(src) || cg_create(dst))
		goto cleanup;
	if (cg_write_numeric(dst, "memory.max", 1UL << 20)) {
		ksft_print_msg("failed to set target memory.max\n");
		goto cleanup;
	}

	memfd = memfd_create("memcg_transfer", 0);
	if (memfd < 0) {
		ksft_print_msg("memfd_create: %s\n", strerror(errno));
		goto cleanup;
	}

	p.fd = memfd;
	p.size = SMALL_SIZE;
	if (cg_run(src, populate_child, &p)) {
		ksft_print_msg("failed to populate source memfd\n");
		goto cleanup;
	}

	before = wait_shmem_nonzero(src);
	if (before < SMALL_SIZE || before % page_size) {
		ksft_print_msg("unexpected source shmem charge: %ld\n", before);
		goto cleanup;
	}

	xret = do_transfer(memfd, dst, &nr_pages);
	if (xret != -ENOMEM) {
		ksft_print_msg("transfer returned %d, expected -ENOMEM\n", xret);
		goto cleanup;
	}

	val = wait_shmem(src, before);
	if (val != before) {
		ksft_print_msg("source shmem changed to %ld\n", val);
		goto cleanup;
	}
	val = cg_read_key_long(dst, "memory.stat", "shmem ");
	if (val != 0) {
		ksft_print_msg("target gained shmem %ld\n", val);
		goto cleanup;
	}

	ret = KSFT_PASS;
cleanup:
	if (memfd >= 0)
		close(memfd);
	if (dst) {
		cg_destroy(dst);
		free(dst);
	}
	if (src) {
		cg_destroy(src);
		free(src);
	}
	return ret;
}

/*
 * Transferring an already transferred file to the same target is a no-op: it
 * succeeds, reports zero pages moved and leaves the target charge unchanged.
 */
static int test_transfer_repeat(const char *root)
{
	unsigned long nr_pages = 0, npages;
	char *src = NULL, *dst = NULL;
	struct populate p = {};
	int ret = KSFT_FAIL;
	long before, val;
	int memfd = -1;

	src = cg_name(root, "memcg_transfer_src");
	dst = cg_name(root, "memcg_transfer_dst");
	if (!src || !dst)
		goto cleanup;
	if (cg_create(src) || cg_create(dst))
		goto cleanup;

	memfd = memfd_create("memcg_transfer", 0);
	if (memfd < 0) {
		ksft_print_msg("memfd_create: %s\n", strerror(errno));
		goto cleanup;
	}

	p.fd = memfd;
	p.size = SMALL_SIZE;
	if (cg_run(src, populate_child, &p)) {
		ksft_print_msg("failed to populate source memfd\n");
		goto cleanup;
	}

	before = wait_shmem_nonzero(src);
	if (before < SMALL_SIZE || before % page_size) {
		ksft_print_msg("unexpected source shmem charge: %ld\n", before);
		goto cleanup;
	}

	npages = before / page_size;
	if (do_transfer(memfd, dst, &nr_pages) || nr_pages != npages) {
		ksft_print_msg("first transfer moved %lu pages\n", nr_pages);
		goto cleanup;
	}

	val = wait_shmem(dst, before);
	if (val != before) {
		ksft_print_msg("target shmem %ld != %ld\n", val, before);
		goto cleanup;
	}
	if (wait_shmem(src, 0) != 0) {
		ksft_print_msg("source not drained\n");
		goto cleanup;
	}
	if (cg_write_numeric(dst, "memory.max", before + (1UL << 20))) {
		ksft_print_msg("failed to constrain target memory.max\n");
		goto cleanup;
	}

	nr_pages = 42;
	if (do_transfer(memfd, dst, &nr_pages) || nr_pages != 0) {
		ksft_print_msg("repeat transfer moved %lu pages\n", nr_pages);
		goto cleanup;
	}

	val = wait_shmem(dst, before);
	if (val != before) {
		ksft_print_msg("target shmem changed to %ld\n", val);
		goto cleanup;
	}

	ret = KSFT_PASS;
cleanup:
	if (memfd >= 0)
		close(memfd);
	if (dst) {
		cg_destroy(dst);
		free(dst);
	}
	if (src) {
		cg_destroy(src);
		free(src);
	}
	return ret;
}

/*
 * A mapped file cannot be transferred: the ioctl fails with EBUSY and the
 * charge stays with the source cgroup.
 */
static int test_transfer_mapped(const char *root)
{
	char *src = NULL, *dst = NULL;
	unsigned long nr_pages = 0;
	void *addr = MAP_FAILED;
	struct populate p = {};
	int ret = KSFT_FAIL;
	long before, val;
	int memfd = -1, xret;

	src = cg_name(root, "memcg_transfer_src");
	dst = cg_name(root, "memcg_transfer_dst");
	if (!src || !dst)
		goto cleanup;
	if (cg_create(src) || cg_create(dst))
		goto cleanup;

	memfd = memfd_create("memcg_transfer", 0);
	if (memfd < 0) {
		ksft_print_msg("memfd_create: %s\n", strerror(errno));
		goto cleanup;
	}

	p.fd = memfd;
	p.size = SMALL_SIZE;
	if (cg_run(src, populate_child, &p)) {
		ksft_print_msg("failed to populate source memfd\n");
		goto cleanup;
	}

	before = wait_shmem_nonzero(src);
	if (before < SMALL_SIZE || before % page_size) {
		ksft_print_msg("unexpected source shmem charge: %ld\n", before);
		goto cleanup;
	}

	addr = mmap(NULL, SMALL_SIZE, PROT_READ, MAP_SHARED, memfd, 0);
	if (addr == MAP_FAILED) {
		ksft_print_msg("mmap: %s\n", strerror(errno));
		goto cleanup;
	}

	xret = do_transfer(memfd, dst, &nr_pages);
	if (xret != -EBUSY) {
		ksft_print_msg("transfer returned %d, expected -EBUSY\n", xret);
		goto cleanup;
	}

	val = wait_shmem(src, before);
	if (val != before) {
		ksft_print_msg("source shmem changed to %ld\n", val);
		goto cleanup;
	}
	val = cg_read_key_long(dst, "memory.stat", "shmem ");
	if (val != 0) {
		ksft_print_msg("target gained shmem %ld\n", val);
		goto cleanup;
	}

	ret = KSFT_PASS;
cleanup:
	if (addr != MAP_FAILED)
		munmap(addr, SMALL_SIZE);
	if (memfd >= 0)
		close(memfd);
	if (dst) {
		cg_destroy(dst);
		free(dst);
	}
	if (src) {
		cg_destroy(src);
		free(src);
	}
	return ret;
}

#define T(x) { x, #x }
static struct transfer_test {
	int (*fn)(const char *root);
	const char *name;
} tests[] = {
	T(test_transfer_resident),
	T(test_transfer_sparse),
	T(test_transfer_max_reject),
	T(test_transfer_repeat),
	T(test_transfer_mapped),
};

#undef T

int main(int argc, char **argv)
{
	char root[PATH_MAX];
	int i, fd;

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0)
		page_size = 4096;

	ksft_print_header();
	ksft_set_plan(ARRAY_SIZE(tests));

	if (cg_find_unified_root(root, sizeof(root), NULL))
		ksft_exit_skip("cgroup v2 isn't mounted\n");

	if (cg_read_strstr(root, "cgroup.controllers", "memory"))
		ksft_exit_skip("memory controller isn't available\n");

	if (cg_read_strstr(root, "cgroup.subtree_control", "memory"))
		if (cg_write(root, "cgroup.subtree_control", "+memory"))
			ksft_exit_skip("Failed to set memory controller\n");

	fd = open(DEBUGFS_FILE, O_RDWR);
	if (fd < 0)
		ksft_exit_skip("%s unavailable: %s\n", DEBUGFS_FILE,
			       strerror(errno));
	close(fd);

	for (i = 0; i < ARRAY_SIZE(tests); i++) {
		switch (tests[i].fn(root)) {
		case KSFT_PASS:
			ksft_test_result_pass("%s\n", tests[i].name);
			break;
		case KSFT_SKIP:
			ksft_test_result_skip("%s\n", tests[i].name);
			break;
		default:
			ksft_test_result_fail("%s\n", tests[i].name);
			break;
		}
	}

	ksft_finished();
}
