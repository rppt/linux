// SPDX-License-Identifier: GPL-2.0-only
/*
 * KUnit tests for set_memory_*() and set_direct_map_*()
 *
 * A permission change must apply to exactly the requested range and to the
 * direct map aliases of that range, and it must not WARN. A request that
 * fails must leave everything unchanged.
 */
#include <kunit/static_stub.h>
#include <kunit/test.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/prandom.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/tlbflush.h>
#ifdef CONFIG_GENERIC_PAGEATTR
#include <linux/pageattr.h>
#endif

#define NR_VMALLOC_PAGES	16
#define NR_RANDOM_RANGES	32
#define NR_BLOCK_TRIES		4
#define RANDOM_SEED		0x5e73e3017ULL

static bool probe_read(void *addr)
{
	u8 val;

	return !copy_from_kernel_nofault(&val, addr, 1);
}

static bool probe_write(void *addr)
{
	u8 val;

	if (copy_from_kernel_nofault(&val, addr, 1))
		return false;
	return !copy_to_kernel_nofault(addr, &val, 1);
}

static bool direct_map_changeable(void)
{
#ifdef CONFIG_ARCH_HAS_SET_DIRECT_MAP
	return can_set_direct_map();
#else
	return false;
#endif
}

/* Size of the leaf that maps @addr, 0 if there is no present leaf */
static unsigned long leaf_size(unsigned long addr)
{
	pgd_t *pgdp = pgd_offset_k(addr);
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;

	if (pgd_none(*pgdp))
		return 0;

	p4dp = p4d_offset(pgdp, addr);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d) || !p4d_present(p4d))
		return 0;
	if (p4d_leaf(p4d))
		return P4D_SIZE;

	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	if (pud_none(pud) || !pud_present(pud))
		return 0;
	if (pud_leaf(pud))
		return PUD_SIZE;

	pmdp = pmd_offset(pudp, addr);
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd) || !pmd_present(pmd))
		return 0;
	if (pmd_leaf(pmd))
		return PMD_SIZE;

	return PAGE_SIZE;
}

/* set_memory_*() at vmalloc addresses */

struct perm_step {
	const char *name;
	int (*fn)(unsigned long addr, int numpages);
	bool writable;
};

KUNIT_DEFINE_ACTION_WRAPPER(vfree_action, vfree, const void *);

static void *test_vmalloc(struct kunit *test, unsigned int nr)
{
	void *addr;

	addr = vmalloc(nr * PAGE_SIZE);
	KUNIT_ASSERT_NOT_NULL(test, addr);
	/* restores the direct map aliases if a test aborts */
	set_vm_flush_reset_perms(addr);
	KUNIT_ASSERT_EQ(test,
			kunit_add_action_or_reset(test, vfree_action, addr), 0);

	return addr;
}

/*
 * Pages [@start, @end) of the area at @addr and their direct map aliases
 * must be writable as @writable says; all other pages must be writable.
 */
static void check_area(struct kunit *test, const char *what, void *addr,
		       unsigned int nr, unsigned int start, unsigned int end,
		       bool writable)
{
	bool aliases = direct_map_changeable();
	unsigned int i;

	for (i = 0; i < nr; i++) {
		bool expected = (i >= start && i < end) ? writable : true;
		void *p = addr + i * PAGE_SIZE;
		void *alias = page_address(vmalloc_to_page(p));

		KUNIT_EXPECT_EQ_MSG(test, probe_write(p), expected,
				    "%s [%u, %u): page %u",
				    what, start, end, i);
		if (aliases && alias)
			KUNIT_EXPECT_EQ_MSG(test, probe_write(alias), expected,
					    "%s [%u, %u): alias of page %u",
					    what, start, end, i);
	}
}

static void run_steps(struct kunit *test, void *addr, unsigned int nr,
		      unsigned int start, unsigned int end,
		      const struct perm_step *steps, unsigned int nr_steps)
{
	unsigned long first = (unsigned long)addr + start * PAGE_SIZE;
	unsigned int i;
	int ret;

	for (i = 0; i < nr_steps; i++) {
		kunit_warning_suppress(test) {
			ret = steps[i].fn(first, end - start);
			KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s [%u, %u)",
					    steps[i].name, start, end);
			KUNIT_EXPECT_SUPPRESSED_WARNING_COUNT(test, 0);
		}
		check_area(test, steps[i].name, addr, nr, start, end,
			   steps[i].writable);
	}
}

static void run_vmalloc_steps(struct kunit *test, const struct perm_step *steps,
			      unsigned int nr_steps)
{
	static const struct {
		unsigned int start, end;
	} ranges[] = {
		{ 0, NR_VMALLOC_PAGES },
		{ 1, NR_VMALLOC_PAGES - 1 },
		{ NR_VMALLOC_PAGES / 2, NR_VMALLOC_PAGES / 2 + 1 },
	};
	void *addr = test_vmalloc(test, NR_VMALLOC_PAGES);
	unsigned int i;

	check_area(test, "vmalloc", addr, NR_VMALLOC_PAGES, 0, 0, true);
	for (i = 0; i < ARRAY_SIZE(ranges); i++)
		run_steps(test, addr, NR_VMALLOC_PAGES, ranges[i].start,
			  ranges[i].end, steps, nr_steps);
}

static void vmalloc_ro_rw(struct kunit *test)
{
	static const struct perm_step steps[] = {
		{ "set_memory_ro", set_memory_ro, false },
		{ "set_memory_rw", set_memory_rw, true },
	};

	run_vmalloc_steps(test, steps, ARRAY_SIZE(steps));
}

static void vmalloc_ro_x_nx_rw(struct kunit *test)
{
	static const struct perm_step steps[] = {
		{ "set_memory_ro", set_memory_ro, false },
		{ "set_memory_x", set_memory_x, false },
		{ "set_memory_nx", set_memory_nx, false },
		{ "set_memory_rw", set_memory_rw, true },
	};

	run_vmalloc_steps(test, steps, ARRAY_SIZE(steps));
}

static void vmalloc_rox_nx_rw(struct kunit *test)
{
	static const struct perm_step steps[] = {
		{ "set_memory_rox", set_memory_rox, false },
		{ "set_memory_nx", set_memory_nx, false },
		{ "set_memory_rw", set_memory_rw, true },
	};

	run_vmalloc_steps(test, steps, ARRAY_SIZE(steps));
}

static void zero_numpages(struct kunit *test)
{
	void *addr = test_vmalloc(test, 1);
	unsigned long start = (unsigned long)addr;
	struct page *page;

	page = alloc_page(GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, page);

	kunit_warning_suppress(test) {
		KUNIT_EXPECT_EQ(test, set_memory_ro(start, 0), 0);
		KUNIT_EXPECT_EQ(test, set_memory_x(start, 0), 0);
		KUNIT_EXPECT_EQ(test, set_memory_nx(start, 0), 0);
		KUNIT_EXPECT_EQ(test, set_memory_rw(start, 0), 0);
		KUNIT_EXPECT_EQ(test, set_memory_rox(start, 0), 0);
		KUNIT_EXPECT_EQ(test,
				set_direct_map_invalid_noflush(page, 0), 0);
		KUNIT_EXPECT_EQ(test,
				set_direct_map_default_noflush(page, 0), 0);
		KUNIT_EXPECT_SUPPRESSED_WARNING_COUNT(test, 0);
	}
	check_area(test, "zero numpages", addr, 1, 0, 0, true);
	KUNIT_EXPECT_TRUE(test, probe_write(page_address(page)));
	__free_page(page);
}

/* A hole in a vmalloc range fails the request before anything changes */
static void vmalloc_hole(struct kunit *test)
{
	void *addr = test_vmalloc(test, 3);
	unsigned long start = (unsigned long)addr;
	bool aliases = direct_map_changeable();
	struct page *pages[3];
	int ret, warns, i;

	for (i = 0; i < 3; i++)
		pages[i] = vmalloc_to_page(addr + i * PAGE_SIZE);
	vunmap_range(start + PAGE_SIZE, start + 2 * PAGE_SIZE);

	kunit_warning_suppress(test) {
		ret = set_memory_ro(start, 3);
		warns = KUNIT_SUPPRESSED_WARNING_COUNT();
	}
	KUNIT_EXPECT_EQ(test, warns, 0);
	KUNIT_EXPECT_EQ(test, ret, -EFAULT);

	KUNIT_EXPECT_TRUE(test, probe_write(addr));
	KUNIT_EXPECT_TRUE(test, probe_write(addr + 2 * PAGE_SIZE));
	for (i = 0; aliases && i < 3; i++)
		KUNIT_EXPECT_TRUE_MSG(test, probe_write(page_address(pages[i])),
				      "alias of page %d", i);
}

/* Blocks of memory owned by a test case */

struct direct_map_op;

struct direct_map_block {
	struct page *page;
	unsigned long nr;
	unsigned int order;
	bool contig;
	const struct direct_map_op *op;
	bool dirty;
};

static struct page *direct_map_alloc_one(struct direct_map_block *blk)
{
#ifdef CONFIG_CONTIG_ALLOC
	if (blk->contig)
		return alloc_contig_pages(blk->nr, GFP_KERNEL | __GFP_NOWARN,
					  numa_node_id(), NULL);
#endif
	return alloc_pages(GFP_KERNEL | __GFP_NOWARN, blk->order);
}

static void direct_map_free_one(struct direct_map_block *blk, struct page *page)
{
#ifdef CONFIG_CONTIG_ALLOC
	if (blk->contig) {
		free_contig_range(page_to_pfn(page), blk->nr);
		return;
	}
#endif
	__free_pages(page, blk->order);
}

/*
 * Prefer a block that is still mapped with a large leaf, so that the
 * requests have to split it: blocks freed by earlier cases come back split.
 */
static void direct_map_pick_block(struct direct_map_block *blk)
{
	struct page *tried[NR_BLOCK_TRIES];
	unsigned long addr;
	unsigned int i, n;

	for (n = 0; n < NR_BLOCK_TRIES; n++) {
		tried[n] = direct_map_alloc_one(blk);
		if (!tried[n])
			break;
		addr = (unsigned long)page_address(tried[n]);
		if (leaf_size(addr) > PAGE_SIZE) {
			blk->page = tried[n++];
			break;
		}
	}
	if (!blk->page && n)
		blk->page = tried[0];
	for (i = 0; i < n; i++)
		if (tried[i] != blk->page)
			direct_map_free_one(blk, tried[i]);
}

/*
 * A two page vmap() area whose direct map aliases are in two different
 * PMD-sized blocks, next to pages that the request must not touch.
 */
struct straddle {
	struct page *blocks[2];
	unsigned int order;
	void *addr;
};

static void straddle_free(void *arg)
{
	struct straddle *s = arg;
	unsigned long nr = 1UL << s->order;
	unsigned long i;

	if (s->addr) {
		if (set_memory_rw((unsigned long)s->addr, 2))
			return;
		/* frees the two mapped pages */
		vfree(s->addr);
	}
	for (i = 0; i < nr; i++) {
		if (s->blocks[0] && !(s->addr && i == nr - 1))
			__free_page(s->blocks[0] + i);
		if (s->blocks[1] && !(s->addr && i == 0))
			__free_page(s->blocks[1] + i);
	}
}

static struct straddle *straddle_alloc(struct kunit *test)
{
	struct straddle *s;
	struct page **pages;
	unsigned long nr;
	int i;

	if (!direct_map_changeable())
		kunit_skip(test, "the direct map can't be changed");

	s = kunit_kzalloc(test, sizeof(*s), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, s);
	s->order = get_order(PMD_SIZE);
	if (s->order > MAX_PAGE_ORDER)
		kunit_skip(test, "PMD_SIZE is above MAX_PAGE_ORDER");
	nr = 1UL << s->order;

	KUNIT_ASSERT_EQ(test,
			kunit_add_action_or_reset(test, straddle_free, s), 0);
	for (i = 0; i < 2; i++) {
		struct direct_map_block blk = { .order = s->order, .nr = nr };

		direct_map_pick_block(&blk);
		if (!blk.page)
			kunit_skip(test, "can't allocate a PMD-sized block");
		split_page(blk.page, s->order);
		s->blocks[i] = blk.page;
	}

	pages = kvmalloc_array(2, sizeof(*pages), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, pages);
	pages[0] = s->blocks[0] + nr - 1;
	pages[1] = s->blocks[1];
	s->addr = vmap(pages, 2, VM_MAP | VM_MAP_PUT_PAGES, PAGE_KERNEL);
	if (!s->addr)
		kvfree(pages);
	KUNIT_ASSERT_NOT_NULL(test, s->addr);

	return s;
}

static void straddle_aliases(struct straddle *s, unsigned long *alias)
{
	unsigned long nr = 1UL << s->order;

	alias[0] = (unsigned long)page_address(s->blocks[0] + nr - 1);
	alias[1] = (unsigned long)page_address(s->blocks[1]);
}

static void vmap_alias_straddle(struct kunit *test)
{
	static const struct perm_step steps[] = {
		{ "set_memory_ro", set_memory_ro, false },
		{ "set_memory_rw", set_memory_rw, true },
	};
	struct straddle *s = straddle_alloc(test);
	unsigned long alias[2];
	void *left, *right;

	straddle_aliases(s, alias);
	left = (void *)alias[0] - PAGE_SIZE;
	right = (void *)alias[1] + PAGE_SIZE;
	kunit_info(test, "alias leaves: %lu and %lu\n",
		   leaf_size(alias[0]), leaf_size(alias[1]));

	run_steps(test, s->addr, 2, 0, 2, steps, 1);
	KUNIT_EXPECT_TRUE(test, probe_write(left));
	KUNIT_EXPECT_TRUE(test, probe_write(right));
	run_steps(test, s->addr, 2, 0, 2, &steps[1], 1);
	KUNIT_EXPECT_TRUE(test, probe_write(left));
	KUNIT_EXPECT_TRUE(test, probe_write(right));
}

#ifdef CONFIG_GENERIC_PAGEATTR
static unsigned int nr_tables;

/* The first table allocation succeeds, the others fail */
static void *second_table_fails(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	struct kunit *test = kunit_get_current_test();
	void *table;

	if (nr_tables++)
		return ERR_PTR(-ENOMEM);

	kunit_deactivate_static_stub(test, arch_cpa_alloc_pgtable);
	table = arch_cpa_alloc_pgtable(cpa, leaf);
	kunit_activate_static_stub(test, arch_cpa_alloc_pgtable,
				   second_table_fails);
	return table;
}

/*
 * A request that fails to split a leaf changes nothing, even after it has
 * split another one.
 */
static void split_failure(struct kunit *test)
{
	struct straddle *s = straddle_alloc(test);
	unsigned long alias[2];
	int ret, warns;

	straddle_aliases(s, alias);
	if (leaf_size(alias[0]) == PAGE_SIZE ||
	    leaf_size(alias[1]) == PAGE_SIZE)
		kunit_skip(test, "an alias is already mapped with PTEs");

	nr_tables = 0;
	kunit_activate_static_stub(test, arch_cpa_alloc_pgtable,
				   second_table_fails);
	kunit_warning_suppress(test) {
		ret = set_memory_ro((unsigned long)s->addr, 2);
		warns = KUNIT_SUPPRESSED_WARNING_COUNT();
	}
	kunit_deactivate_static_stub(test, arch_cpa_alloc_pgtable);

	KUNIT_EXPECT_EQ(test, warns, 0);
	KUNIT_EXPECT_EQ(test, ret, -ENOMEM);
	KUNIT_EXPECT_GE(test, nr_tables, 2);
	check_area(test, "failed split", s->addr, 2, 0, 0, true);
}
#else
static void split_failure(struct kunit *test)
{
	kunit_skip(test, "needs GENERIC_PAGEATTR");
}
#endif

/* Direct map changes on test-owned blocks */

struct direct_map_op {
	const char *name;
	int (*apply)(struct page *page, unsigned long nr);
	int (*restore)(struct page *page, unsigned long nr);
	/* true when the page is in its default state */
	bool (*probe)(struct page *page);
	/* false when the arch reports a state that @probe doesn't see */
	bool (*consistent)(struct page *page);
	bool needs_direct_map_api;
};

static int direct_map_ro(struct page *page, unsigned long nr)
{
	return set_memory_ro((unsigned long)page_address(page), nr);
}

static int direct_map_rw(struct page *page, unsigned long nr)
{
	return set_memory_rw((unsigned long)page_address(page), nr);
}

static bool direct_map_writable(struct page *page)
{
	return probe_write(page_address(page));
}

static int direct_map_invalid(struct page *page, unsigned long nr)
{
	unsigned long addr = (unsigned long)page_address(page);
	int ret;

	ret = set_direct_map_invalid_noflush(page, nr);
	flush_tlb_kernel_range(addr, addr + nr * PAGE_SIZE);

	return ret;
}

static int direct_map_default(struct page *page, unsigned long nr)
{
	return set_direct_map_default_noflush(page, nr);
}

static bool direct_map_readable(struct page *page)
{
	return probe_read(page_address(page));
}

static bool direct_map_present_consistent(struct page *page)
{
	return kernel_page_present(page) == direct_map_readable(page);
}

static const struct direct_map_op direct_map_op_ro = {
	.name = "set_memory_ro",
	.apply = direct_map_ro,
	.restore = direct_map_rw,
	.probe = direct_map_writable,
};

static const struct direct_map_op direct_map_op_invalid = {
	.name = "set_direct_map_invalid_noflush",
	.apply = direct_map_invalid,
	.restore = direct_map_default,
	.probe = direct_map_readable,
	.consistent = direct_map_present_consistent,
	.needs_direct_map_api = true,
};

static void direct_map_block_free(void *arg)
{
	struct direct_map_block *blk = arg;

	if (!blk->page)
		return;
	/* don't free pages with changed permissions */
	if (blk->dirty && blk->op->restore(blk->page, blk->nr))
		return;
	direct_map_free_one(blk, blk->page);
}

static struct direct_map_block *
direct_map_block_alloc(struct kunit *test, bool pud,
		       const struct direct_map_op *op)
{
	struct direct_map_block *blk;
	int ret;

	if (op->needs_direct_map_api && !direct_map_changeable())
		kunit_skip(test, "the direct map can't be changed");

	blk = kunit_kzalloc(test, sizeof(*blk), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, blk);
	blk->op = op;
	ret = kunit_add_action_or_reset(test, direct_map_block_free, blk);
	KUNIT_ASSERT_EQ(test, ret, 0);

	if (!pud) {
		blk->order = get_order(PMD_SIZE);
		if (blk->order > MAX_PAGE_ORDER)
			kunit_skip(test, "PMD_SIZE is above MAX_PAGE_ORDER");
		blk->nr = 1UL << blk->order;
		direct_map_pick_block(blk);
		if (!blk->page)
			kunit_skip(test, "can't allocate a PMD-sized block");
		return blk;
	}

	if (!IS_ENABLED(CONFIG_CONTIG_ALLOC))
		kunit_skip(test, "needs CONFIG_CONTIG_ALLOC");
	if (PUD_SIZE <= PMD_SIZE)
		kunit_skip(test, "no PUD level");
	blk->nr = PUD_SIZE >> PAGE_SHIFT;
	blk->contig = true;
	direct_map_pick_block(blk);
	if (!blk->page)
		kunit_skip(test, "can't allocate a PUD-sized block");
	return blk;
}

struct direct_map_counts {
	/* pages not in their default state, inside and outside the range */
	unsigned long in, out;
	/* pages whose state the arch reports wrong */
	unsigned long bad;
};

/*
 * Large blocks check every page of the PMD-sized chunks that the range
 * touches, and the first page of the other chunks.
 */
static void direct_map_count(struct direct_map_block *blk,
			     unsigned long start, unsigned long end,
			     struct direct_map_counts *c)
{
	unsigned long chunk = PMD_SIZE >> PAGE_SHIFT;
	unsigned long lo = 0, hi = blk->nr;
	unsigned long i;

	if (blk->nr > chunk) {
		lo = ALIGN_DOWN(start, chunk);
		hi = min(ALIGN(end, chunk), blk->nr);
	}

	memset(c, 0, sizeof(*c));
	for (i = 0; i < blk->nr; i++) {
		struct page *page = blk->page + i;

		if ((i < lo || i >= hi) && (i % chunk))
			continue;
		if (blk->op->consistent && !blk->op->consistent(page))
			c->bad++;
		if (blk->op->probe(page))
			continue;
		if (i >= start && i < end)
			c->in++;
		else
			c->out++;
	}
}

static void direct_map_check_range(struct kunit *test,
				   struct direct_map_block *blk,
				   unsigned long start, unsigned long end)
{
	const struct direct_map_op *op = blk->op;
	struct direct_map_counts c;
	int ret;

	kunit_warning_suppress(test) {
		ret = op->apply(blk->page + start, end - start);
		KUNIT_EXPECT_SUPPRESSED_WARNING_COUNT(test, 0);
	}
	blk->dirty = true;
	direct_map_count(blk, start, end, &c);
	KUNIT_EXPECT_EQ_MSG(test, c.bad, 0,
			    "%s [%lu, %lu): state of %lu pages reported wrong",
			    op->name, start, end, c.bad);
	if (ret) {
		KUNIT_EXPECT_EQ_MSG(test, c.in + c.out, 0,
			"%s [%lu, %lu) failed with %d but changed %lu pages",
			op->name, start, end, ret, c.in + c.out);
	} else {
		KUNIT_EXPECT_EQ_MSG(test, c.in, end - start,
			"%s [%lu, %lu) changed %lu of the pages in the range",
			op->name, start, end, c.in);
		KUNIT_EXPECT_EQ_MSG(test, c.out, 0,
			"%s [%lu, %lu) changed %lu pages outside of the range",
			op->name, start, end, c.out);
	}

	kunit_warning_suppress(test) {
		ret = op->restore(blk->page + start, end - start);
		KUNIT_EXPECT_EQ_MSG(test, ret, 0,
				    "restoring after %s [%lu, %lu)",
				    op->name, start, end);
		KUNIT_EXPECT_SUPPRESSED_WARNING_COUNT(test, 0);
	}
	direct_map_count(blk, start, end, &c);
	KUNIT_EXPECT_EQ_MSG(test, c.bad, 0,
		"restoring after %s [%lu, %lu): %lu pages reported wrong",
		op->name, start, end, c.bad);
	KUNIT_EXPECT_EQ_MSG(test, c.in + c.out, 0,
			    "%lu pages not restored after %s [%lu, %lu)",
			    c.in + c.out, op->name, start, end);
	blk->dirty = c.in + c.out;
}

static void direct_map_run(struct kunit *test, bool pud,
			   const struct direct_map_op *op)
{
	unsigned long chunk = PMD_SIZE >> PAGE_SHIFT;
	struct direct_map_block *blk = direct_map_block_alloc(test, pud, op);
	unsigned long addr = (unsigned long)page_address(blk->page);
	unsigned long nr = blk->nr;
	unsigned long max_len = pud ? 4 * chunk : nr;
	struct rnd_state rnd;
	struct direct_map_counts c;
	int ret, warns, i;

	kunit_info(test, "block of %lu pages, leaf %lu\n", nr, leaf_size(addr));

	/*
	 * An error without a WARN and with nothing changed means the request
	 * isn't supported. A skip would hide a WARN, so check it first.
	 */
	kunit_warning_suppress(test) {
		ret = op->apply(blk->page, 1);
		warns = KUNIT_SUPPRESSED_WARNING_COUNT();
	}
	blk->dirty = true;
	KUNIT_ASSERT_EQ_MSG(test, warns, 0, "%s on the direct map WARNs",
			    op->name);
	direct_map_count(blk, 0, 1, &c);
	if (ret && !c.in && !c.out) {
		blk->dirty = false;
		kunit_skip(test, "%s on the direct map returns %d",
			   op->name, ret);
	}
	KUNIT_ASSERT_EQ(test, op->restore(blk->page, 1), 0);

	direct_map_check_range(test, blk, 0, nr);
	direct_map_check_range(test, blk, 0, 1);
	direct_map_check_range(test, blk, nr - 1, nr);
	if (nr > chunk) {
		direct_map_check_range(test, blk, chunk, 2 * chunk);
		direct_map_check_range(test, blk, chunk - 1, chunk + 1);
	}

	prandom_seed_state(&rnd, RANDOM_SEED);
	for (i = 0; i < NR_RANDOM_RANGES; i++) {
		unsigned long start = prandom_u32_state(&rnd) % nr;
		unsigned long limit = min(nr - start, max_len);
		unsigned long len = prandom_u32_state(&rnd) % limit;

		direct_map_check_range(test, blk, start, start + len + 1);
	}

	kunit_info(test, "leaf %lu at the end\n", leaf_size(addr));
}

static void direct_map_pmd_ro(struct kunit *test)
{
	direct_map_run(test, false, &direct_map_op_ro);
}

static void direct_map_pmd_invalid(struct kunit *test)
{
	direct_map_run(test, false, &direct_map_op_invalid);
}

static void direct_map_pud_ro(struct kunit *test)
{
	direct_map_run(test, true, &direct_map_op_ro);
}

static void direct_map_pud_invalid(struct kunit *test)
{
	direct_map_run(test, true, &direct_map_op_invalid);
}

static struct kunit_case set_memory_test_cases[] = {
	KUNIT_CASE(vmalloc_ro_rw),
	KUNIT_CASE(vmalloc_ro_x_nx_rw),
	KUNIT_CASE(vmalloc_rox_nx_rw),
	KUNIT_CASE(zero_numpages),
	KUNIT_CASE(vmalloc_hole),
	KUNIT_CASE(vmap_alias_straddle),
	KUNIT_CASE(split_failure),
	KUNIT_CASE(direct_map_pmd_ro),
	KUNIT_CASE(direct_map_pmd_invalid),
	KUNIT_CASE_SLOW(direct_map_pud_ro),
	KUNIT_CASE_SLOW(direct_map_pud_invalid),
	{}
};

static struct kunit_suite set_memory_test_suite = {
	.name = "set_memory",
	.test_cases = set_memory_test_cases,
};
kunit_test_suite(set_memory_test_suite);

MODULE_DESCRIPTION("KUnit tests for set_memory() and set_direct_map()");
MODULE_LICENSE("GPL");
