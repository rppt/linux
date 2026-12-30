// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright 2002 Andi Kleen, SuSE Labs.
 * Thanks to Ben LaHaise for precious feedback.
 */
#include <linux/debugfs.h>
#include <linux/mm.h>
#include <linux/pageattr.h>
#include <linux/cleanup.h>
#include <linux/mutex.h>
#include <linux/pgalloc.h>
#include <linux/highmem.h>
#include <linux/seq_file.h>
#include <linux/vmalloc.h>
#include <linux/set_memory.h>
#include <kunit/static_stub.h>

#include "internal.h"

/*
 * cpa_lock serializes the page table updates of CPA, so that a split of a
 * large page cannot race with a change of the entries it replaces.
 *
 * A request walks its range twice with cpa_lock held. The first walk splits
 * the large pages that the request changes only in part and is the only
 * one that can fail. The second walk changes the protections.
 */
static DEFINE_MUTEX(cpa_lock);

/* The leaves of the direct map, by the shift of their size */
static atomic_long_t direct_map_count[BITS_PER_LONG];

void direct_map_count_update(unsigned long size, long nr)
{
	atomic_long_add(nr, &direct_map_count[ilog2(size)]);
}

/* Leaf stats, counted under cpa_lock */
enum leaf_stat {
	LEAF_UNCHANGED,
	LEAF_CHANGED,
	LEAF_SPLIT,
	NR_LEAF_STATS
};

#if defined(CONFIG_PROC_FS) || defined(CONFIG_CPA_STATISTICS)
static void size_name(unsigned int shift, char *buf, size_t len)
{
	unsigned int order = shift - 10;
	const char *unit = "kMGT";

	while (order >= 10 && unit[1]) {
		order -= 10;
		unit++;
	}

	snprintf(buf, len, "%lu%c", 1UL << order, *unit);
}
#endif

#ifdef CONFIG_PROC_FS
void cpa_report_meminfo(struct seq_file *m, unsigned long sizes)
{
	char size[24], name[40];
	unsigned int shift;
	unsigned long nr;

	for_each_set_bit(shift, &sizes, BITS_PER_LONG) {
		size_name(shift, size, sizeof(size));
		snprintf(name, sizeof(name), "DirectMap%s:", size);
		nr = atomic_long_read(&direct_map_count[shift]);
		seq_printf(m, "%-16s%8lu kB\n", name, nr << (shift - 10));
	}
}
#endif

#ifdef CONFIG_CPA_STATISTICS
static const char * const leaf_stat_names[NR_LEAF_STATS] = {
	[LEAF_UNCHANGED]	= "unchanged",
	[LEAF_CHANGED]		= "changed",
	[LEAF_SPLIT]		= "split",
};

static unsigned long leaf_stats[BITS_PER_LONG][NR_LEAF_STATS];

static void leaf_stat_inc(struct cpa_leaf *leaf, enum leaf_stat stat)
{
	leaf_stats[ilog2(leaf->size)][stat]++;
}

static int stats_show(struct seq_file *m, void *v)
{
	char size[24], name[48];
	unsigned long *stats;
	enum leaf_stat stat;
	unsigned int shift;

	for (shift = 0; shift < BITS_PER_LONG; shift++) {
		stats = leaf_stats[shift];
		if (!memchr_inv(stats, 0, sizeof(leaf_stats[0])))
			continue;

		size_name(shift, size, sizeof(size));
		for (stat = 0; stat < NR_LEAF_STATS; stat++) {
			snprintf(name, sizeof(name), "%s pages %s:", size,
				 leaf_stat_names[stat]);
			seq_printf(m, "%-24s%16lu\n", name, stats[stat]);
		}
	}

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(stats);

static int __init stats_init(void)
{
	debugfs_create_file("cpa_stats", 0400, mm_debugfs_root, NULL,
			    &stats_fops);
	return 0;
}
late_initcall(stats_init);
#else
static inline void leaf_stat_inc(struct cpa_leaf *leaf, enum leaf_stat stat)
{
}
#endif

static void leaf_set_level(struct cpa_leaf *leaf, unsigned long addr,
			   enum pgtable_level level)
{
	leaf->level = level;
	leaf->size = pgtable_level_size(level);
	leaf->addr = addr & pgtable_level_mask(level);
}

/*
 * An entry that isn't empty is a leaf if it is a large page or if it is not
 * present. A hole is described by its empty entry.
 */
static bool lookup_leaf(unsigned long addr, struct cpa_leaf *leaf)
{
	pgd_t *pgdp = pgd_offset_k(addr);
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep;

	leaf_set_level(leaf, addr, PGTABLE_LEVEL_PGD);
	if (pgd_none(pgdp_get(pgdp)))
		return false;

	leaf_set_level(leaf, addr, PGTABLE_LEVEL_P4D);
	p4dp = p4d_offset(pgdp, addr);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d))
		return false;
	if (p4d_leaf(p4d) || !p4d_present(p4d)) {
		leaf->kpte = p4dp;
		goto found;
	}

	leaf_set_level(leaf, addr, PGTABLE_LEVEL_PUD);
	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	if (pud_none(pud))
		return false;
	if (pud_leaf(pud) || !pud_present(pud)) {
		leaf->kpte = pudp;
		goto found;
	}

	leaf_set_level(leaf, addr, PGTABLE_LEVEL_PMD);
	pmdp = pmd_offset(pudp, addr);
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd))
		return false;
	if (pmd_leaf(pmd) || !pmd_present(pmd)) {
		leaf->kpte = pmdp;
		goto found;
	}

	leaf_set_level(leaf, addr, PGTABLE_LEVEL_PTE);
	ptep = pte_offset_kernel(pmdp, addr);
	if (pte_none(ptep_get(ptep)))
		return false;
	leaf->kpte = ptep;

found:
	arch_cpa_decode_leaf(leaf);
	return true;
}

/* An architecture that splits before the page allocator is up has its own */
#ifndef arch_cpa_alloc_pgtable
static void *arch_cpa_alloc_pgtable(const struct cpa_leaf *leaf)
{
	if (leaf->level == PGTABLE_LEVEL_PMD)
		return pte_alloc_one_kernel(&init_mm);

	return pmd_alloc_one(&init_mm, leaf->addr);
}

static void arch_cpa_free_pgtable(const struct cpa_leaf *leaf, void *table)
{
	if (leaf->level == PGTABLE_LEVEL_PMD)
		pte_free_kernel(&init_mm, table);
	else
		pmd_free(&init_mm, table);
}
#endif

void *cpa_alloc_pgtable(const struct cpa_leaf *leaf)
{
	void *table;

	KUNIT_STATIC_STUB_REDIRECT(cpa_alloc_pgtable, leaf);

	table = arch_cpa_alloc_pgtable(leaf);
	if (!table)
		return ERR_PTR(-ENOMEM);

	return table;
}

static unsigned long range_end(struct cpa_data *cpa)
{
	return cpa->addr + cpa->numpages * PAGE_SIZE;
}

static bool partial_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	unsigned long end = leaf->addr + leaf->size;

	return leaf->addr < cpa->addr || end > range_end(cpa);
}

static pgprot_t cpa_req_prot(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	return __pgprot((pgprot_val(leaf->prot) & ~pgprot_val(cpa->mask_clr)) |
			pgprot_val(cpa->mask_set));
}

static bool should_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	pgprot_t prot = cpa_req_prot(cpa, leaf);

	if (leaf->size == PAGE_SIZE)
		return false;
	if (cpa->flags & CPA_REQ_SPLIT)
		return true;
	if (pgprot_val(prot) == pgprot_val(leaf->prot))
		return false;
	if (partial_leaf(cpa, leaf))
		return true;

	return pgprot_val(arch_cpa_adjust_prot(leaf, prot)) != pgprot_val(prot);
}

static unsigned long direct_map_addr(unsigned long pfn)
{
	struct page *page;

	/* Without highmem, this works also before the memory map is set up */
	if (!IS_ENABLED(CONFIG_HIGHMEM))
		return (unsigned long)__va(PFN_PHYS(pfn));

	if (!pfn_valid(pfn))
		return 0;

	page = pfn_to_page(pfn);
	if (PageHighMem(page))
		return 0;

	return (unsigned long)page_address(page);
}

/* A group of contiguous entries splits into its entries, without a table */
static bool leaf_is_group(struct cpa_leaf *leaf)
{
	return leaf->size != pgtable_level_size(leaf->level);
}

static void direct_map_count_split(struct cpa_leaf *leaf, void *table)
{
	struct cpa_leaf split = { .kpte = table };
	unsigned long size;

	if (direct_map_addr(leaf->pfn) != leaf->addr)
		return;

	if (leaf_is_group(leaf)) {
		size = pgtable_level_size(leaf->level);
	} else {
		/* The table may map groups, its first entry tells their size */
		leaf_set_level(&split, leaf->addr, leaf->level + 1);
		arch_cpa_decode_leaf(&split);
		size = split.size;
	}

	direct_map_count_update(leaf->size, -1);
	direct_map_count_update(size, leaf->size / size);

	/* Splits while the kernel boots are expected */
	if (system_state != SYSTEM_RUNNING)
		return;
	/* vmstat counts the splits that add a table */
	if (leaf_is_group(leaf))
		return;

	if (leaf->level == PGTABLE_LEVEL_PMD)
		count_vm_event(DIRECT_MAP_LEVEL2_SPLIT);
	else if (leaf->level == PGTABLE_LEVEL_PUD)
		count_vm_event(DIRECT_MAP_LEVEL3_SPLIT);
}

static int split_leaf(struct cpa_leaf *leaf, struct cpa_flush_info *flush)
{
	void *table = NULL;
	int ret;

	if (!arch_cpa_can_split_leaf(leaf))
		return -EINVAL;

	if (!leaf_is_group(leaf)) {
		table = cpa_alloc_pgtable(leaf);
		if (IS_ERR(table))
			return PTR_ERR(table);
	}

	ret = arch_cpa_split_leaf(leaf, table);
	if (ret)
		goto free_table;

	flush->split = true;
	direct_map_count_split(leaf, table);
	leaf_stat_inc(leaf, LEAF_SPLIT);
	return 0;

free_table:
	if (table)
		arch_cpa_free_pgtable(leaf, table);
	return ret;
}

static bool update_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	pgprot_t prot = cpa_req_prot(cpa, leaf);

	prot = arch_cpa_adjust_prot(leaf, prot);
	if (pgprot_val(prot) == pgprot_val(leaf->prot)) {
		leaf_stat_inc(leaf, LEAF_UNCHANGED);
		return false;
	}

	VM_WARN_ON_ONCE(partial_leaf(cpa, leaf));
	arch_cpa_modify_leaf(leaf, prot);
	leaf_stat_inc(leaf, LEAF_CHANGED);
	return true;
}

static void span_add(struct cpa_span *span, unsigned long start,
		     unsigned long end)
{
	if (start == end)
		return;
	if (cpa_span_empty(span)) {
		span->start = start;
		span->end = end;
		return;
	}

	span->start = min(span->start, start);
	span->end = max(span->end, end);
}

static bool request_is_noop(struct cpa_data *cpa)
{
	if (cpa->flags & CPA_REQ_SPLIT)
		return false;

	return !(pgprot_val(cpa->mask_set) | pgprot_val(cpa->mask_clr));
}

static const struct cpa_arch_info *cpa_info __ro_after_init;

/* Where @alias maps the @nr pages from @pfn, clipped to what it maps */
static unsigned long alias_start(const struct cpa_alias *alias,
				 unsigned long addr, unsigned long pfn,
				 unsigned long *nr)
{
	unsigned long size = alias->nr_pages << PAGE_SHIFT;
	unsigned long first, last;

	/* The range is in the alias itself */
	if (addr - alias->addr < size)
		return 0;

	first = max(pfn, alias->pfn);
	last = min(pfn + *nr, alias->pfn + alias->nr_pages);
	if (first >= last)
		return 0;

	*nr = last - first;
	return alias->addr + ((first - alias->pfn) << PAGE_SHIFT);
}

static bool make_alias_request(struct cpa_data *cpa, struct cpa_leaf *leaf,
			       unsigned long addr,
			       const struct cpa_alias *alias,
			       struct cpa_data *req)
{
	unsigned long pfn = leaf->pfn + ((addr - leaf->addr) >> PAGE_SHIFT);
	unsigned long end = min(leaf->addr + leaf->size, range_end(cpa));
	unsigned long nr = (end - addr) >> PAGE_SHIFT;
	pgprot_t bits = cpa_info->alias_bits;
	unsigned long start;

	if (cpa->flags & CPA_REQ_NO_CHECK_ALIAS)
		return false;

	start = alias_start(alias, addr, pfn, &nr);
	if (!start)
		return false;

	*req = *cpa;
	req->addr = start;
	req->numpages = nr;
	req->mask_set = __pgprot(pgprot_val(cpa->mask_set) & pgprot_val(bits));
	req->mask_clr = __pgprot(pgprot_val(cpa->mask_clr) & pgprot_val(bits));
	/* Aliases may have holes and never follow other aliases */
	req->flags |= CPA_REQ_NO_CHECK_ALIAS | CPA_REQ_SKIP_HOLES;

	return !request_is_noop(req);
}

static int split_range(struct cpa_data *cpa, struct cpa_flush_info *flush)
{
	unsigned long end = range_end(cpa);
	const struct cpa_alias *alias;
	unsigned long addr = cpa->addr;
	struct cpa_leaf leaf;
	struct cpa_data req;
	unsigned int i;
	int ret;

	while (addr < end) {
		if (!lookup_leaf(addr, &leaf)) {
			if (!(cpa->flags & CPA_REQ_SKIP_HOLES))
				return -EFAULT;
			addr = leaf.addr + leaf.size;
			continue;
		}

		if (should_split_leaf(cpa, &leaf)) {
			ret = split_leaf(&leaf, flush);
			if (ret)
				return ret;
			continue;
		}

		for (i = 0; i < cpa_info->nr_aliases; i++) {
			alias = &cpa_info->aliases[i];
			if (!make_alias_request(cpa, &leaf, addr, alias, &req))
				continue;

			ret = split_range(&req, flush);
			if (ret)
				return ret;
		}

		addr = leaf.addr + leaf.size;
	}

	return 0;
}

static void update_range(struct cpa_data *cpa, struct cpa_flush_info *flush);

static void update_alias(struct cpa_data *req, struct cpa_flush_info *flush)
{
	struct cpa_flush_info changed = { };

	update_range(req, &changed);
	if (cpa_span_empty(&changed.range))
		return;

	flush->alias = true;
	arch_cpa_flush_alias(&changed.range);
}

static void update_range(struct cpa_data *cpa, struct cpa_flush_info *flush)
{
	unsigned long end = range_end(cpa);
	const struct cpa_alias *alias;
	unsigned long addr = cpa->addr;
	struct cpa_leaf leaf;
	struct cpa_data req;
	unsigned int i;

	while (addr < end) {
		if (!lookup_leaf(addr, &leaf)) {
			VM_WARN_ON_ONCE(!(cpa->flags & CPA_REQ_SKIP_HOLES));
			addr = leaf.addr + leaf.size;
			continue;
		}

		if (update_leaf(cpa, &leaf))
			span_add(&flush->range, leaf.addr, leaf.addr + leaf.size);

		for (i = 0; i < cpa_info->nr_aliases; i++) {
			alias = &cpa_info->aliases[i];
			if (make_alias_request(cpa, &leaf, addr, alias, &req))
				update_alias(&req, flush);
		}

		addr = leaf.addr + leaf.size;
	}
}

static int __change_page_attr(struct cpa_data *cpa,
			      struct cpa_flush_info *flush)
{
	int ret;

	lockdep_assert_held(&cpa_lock);

	arch_cpa_begin();
	ret = split_range(cpa, flush);
	if (flush->split)
		arch_cpa_flush_split();
	if (!ret)
		update_range(cpa, flush);
	arch_cpa_end();

	return ret;
}

int change_page_attr_noflush(struct cpa_data *cpa,
			     struct cpa_flush_info *changed)
{
	struct cpa_flush_info flush = { };
	int ret;

	if (request_is_noop(cpa))
		return 0;

	ret = arch_cpa_check_range(cpa);
	if (ret > 0)
		return 0;
	if (ret)
		return ret;

	scoped_guard(mutex, &cpa_lock)
		ret = __change_page_attr(cpa, &flush);

	if (changed) {
		span_add(&changed->range, flush.range.start, flush.range.end);
		changed->alias |= flush.alias;
	}

	return ret;
}

int change_page_attr(struct cpa_data *cpa)
{
	struct cpa_flush_info flush = { };
	int ret;

	if (WARN_ON_ONCE(cpa->addr & ~PAGE_MASK))
		cpa->addr &= PAGE_MASK;

	if (request_is_noop(cpa))
		return 0;

	ret = arch_cpa_check_range(cpa);
	if (ret > 0)
		return 0;
	if (ret)
		return ret;

	/*
	 * Unused kmaps and lazily unmapped vmap areas may still map the pages
	 * with the old protection.
	 */
	kmap_flush_unused();
	vm_unmap_aliases();

	scoped_guard(mutex, &cpa_lock)
		ret = __change_page_attr(cpa, &flush);

	if (cpa_leaves_changed(&flush))
		arch_cpa_flush(cpa, &flush);

	/* The collapse frees page tables that the walks use */
	if (!ret && (cpa->flags & CPA_REQ_COLLAPSE)) {
		guard(mutex)(&cpa_lock);
		arch_cpa_collapse(cpa);
	}

	return ret;
}

void __init cpa_init(void)
{
	if (cpa_info)
		return;

	cpa_info = arch_cpa_setup();
}

static int set_memory_op(unsigned long addr, int numpages, enum cpa_op op)
{
	struct cpa_data cpa = cpa_info->ops[op];

	cpa.addr = addr;
	cpa.numpages = numpages;

	return change_page_attr(&cpa);
}

int set_memory_ro(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RO);
}

int set_memory_rw(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RW);
}

int set_memory_x(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_X);
}

int set_memory_nx(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_NX);
}

int set_memory_rox(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_ROX);
}

#ifdef CONFIG_ARCH_HAS_SET_DIRECT_MAP
static int set_direct_map_op(struct page *page, unsigned int nr,
			     enum cpa_op op)
{
	struct cpa_data cpa = cpa_info->ops[op];

	if (!can_set_direct_map())
		return 0;

	cpa.addr = (unsigned long)page_address(page);
	cpa.numpages = nr;
	cpa.flags |= CPA_REQ_NO_CHECK_ALIAS;

	return change_page_attr_noflush(&cpa, NULL);
}

int set_direct_map_invalid_noflush(struct page *page, unsigned int nr)
{
	return set_direct_map_op(page, nr, CPA_OP_INVALID);
}

int set_direct_map_default_noflush(struct page *page, unsigned int nr)
{
	return set_direct_map_op(page, nr, CPA_OP_DEFAULT);
}
#endif
