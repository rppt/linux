// SPDX-License-Identifier: GPL-2.0-only
/*
 * Generic set_memory_*() and set_direct_map_*(): changes of the permissions
 * and of the validity of kernel mappings.
 *
 * A request walks the kernel page tables over its range twice, under one
 * hold of cpa_lock:
 *
 * The first walk splits every leaf that the range covers in part, unless it
 * already has the requested permissions. It may fail, but it changes no
 * permissions, and the splits it leaves behind are harmless.
 *
 * The second walk updates the leaves, each of them fully covered by the
 * range. Large leaves are updated in place. It can't fail.
 *
 * So a request changes either all of its range or nothing.
 *
 * The same memory may be mapped more than once, like in vmalloc space and
 * in the direct map. The architecture describes such aliases, and both
 * walks visit the aliases of the range too. The aliases follow only the
 * write permission.
 *
 * A hole fails the request before anything changes: callers change memory
 * that they own, and it has no holes. Only requests that the architecture
 * makes for itself may skip holes.
 *
 * The architecture counts the leaves of the direct map that it maps and
 * unmaps, and the core counts the splits.
 */
#include <linux/debugfs.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pageattr.h>
#include <linux/pgalloc.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/set_memory.h>
#include <linux/vmalloc.h>
#include <kunit/static_stub.h>
#include <asm/tlbflush.h>

#include "internal.h"

/* Request state */
#define CPA_ST_ALIAS		BIT(0)	/* walking an alias */

/* What the core keeps while it walks a request */
struct cpa_data {
	const struct cpa_request	*req;
	struct cpa_flush_info		*flush;	/* shared by all walks */
	unsigned long			start;	/* the range of this walk */
	unsigned long			end;
	unsigned int			flags;
};

/*
 * Serializes the requests, so that no request changes the leaves of
 * another between its two walks.
 */
static DEFINE_MUTEX(cpa_lock);

static struct cpa_arch_info *cpa_info __ro_after_init;
/* The masks of each op for the aliases */
static struct cpa_masks op_alias_masks[CPA_OP_NR] __ro_after_init;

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
/* The name of the leaf size 1 << @shift: 4k, 64k, 2M, 1G */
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
void arch_report_meminfo(struct seq_file *m)
{
	char size[24], name[40];
	unsigned int shift;
	unsigned long nr;

	for_each_set_bit(shift, &cpa_info->direct_map_sizes, BITS_PER_LONG) {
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

/* By the shift of the leaf size */
static unsigned long leaf_stats[BITS_PER_LONG][NR_LEAF_STATS];

static void leaf_stat_inc(const struct cpa_leaf *leaf, enum leaf_stat stat)
{
	leaf_stats[ilog2(leaf->size)][stat]++;
}

static int stats_show(struct seq_file *m, void *v)
{
	char size[24], name[48];
	unsigned int shift;
	enum leaf_stat stat;

	for (shift = 0; shift < BITS_PER_LONG; shift++) {
		if (!memchr_inv(leaf_stats[shift], 0, sizeof(leaf_stats[shift])))
			continue;

		size_name(shift, size, sizeof(size));
		for (stat = 0; stat < NR_LEAF_STATS; stat++) {
			snprintf(name, sizeof(name), "%s pages %s:", size,
				 leaf_stat_names[stat]);
			seq_printf(m, "%-24s%16lu\n", name, leaf_stats[shift][stat]);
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
static inline void leaf_stat_inc(const struct cpa_leaf *leaf,
				 enum leaf_stat stat)
{
}
#endif

/*
 * Look up the leaf that maps @addr. An entry that isn't empty is a leaf if
 * it is a large page or if it is not present, so a large page that becomes
 * invalid stays large.
 *
 * Return: false for a hole, with @leaf->level set to the level of the empty
 * entry.
 */
static bool cpa_lookup_leaf(unsigned long addr, struct cpa_leaf *leaf)
{
	pgd_t *pgdp = pgd_offset_k(addr);
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep;

	leaf->level = PGTABLE_LEVEL_PGD;
	if (pgd_none(*pgdp))
		return false;

	leaf->level = PGTABLE_LEVEL_P4D;
	p4dp = p4d_offset(pgdp, addr);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d))
		return false;
	if (p4d_leaf(p4d) || !p4d_present(p4d)) {
		leaf->kpte = p4dp;
		goto found;
	}

	leaf->level = PGTABLE_LEVEL_PUD;
	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	if (pud_none(pud))
		return false;
	if (pud_leaf(pud) || !pud_present(pud)) {
		leaf->kpte = pudp;
		goto found;
	}

	leaf->level = PGTABLE_LEVEL_PMD;
	pmdp = pmd_offset(pudp, addr);
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd))
		return false;
	if (pmd_leaf(pmd) || !pmd_present(pmd)) {
		leaf->kpte = pmdp;
		goto found;
	}

	leaf->level = PGTABLE_LEVEL_PTE;
	ptep = pte_offset_kernel(pmdp, addr);
	if (pte_none(ptep_get(ptep)))
		return false;
	leaf->kpte = ptep;

found:
	leaf->size = pgtable_level_size(leaf->level);
	leaf->addr = addr & ~(leaf->size - 1);
	arch_cpa_decode_leaf(leaf);
	return true;
}

/* The range of this walk covers only a part of @leaf */
static bool partial_leaf(const struct cpa_data *cpa,
			 const struct cpa_leaf *leaf)
{
	return leaf->addr < cpa->start || leaf->addr + leaf->size > cpa->end;
}

static bool masks_empty(const struct cpa_masks *masks)
{
	return !pgprot_val(masks->set) && !pgprot_val(masks->clr);
}

/* The prot that the request wants for @leaf */
static pgprot_t cpa_req_prot(const struct cpa_data *cpa,
			     const struct cpa_leaf *leaf)
{
	const struct cpa_masks *masks = &cpa->req->masks;

	if (cpa->flags & CPA_ST_ALIAS)
		masks = &cpa->req->alias_masks;

	return __pgprot((pgprot_val(leaf->prot) & ~pgprot_val(masks->clr)) |
			pgprot_val(masks->set));
}

/* The split walk splits @leaf */
static bool leaf_needs_split(const struct cpa_data *cpa,
			     const struct cpa_leaf *leaf)
{
	pgprot_t prot;

	if (leaf->size == PAGE_SIZE)
		return false;
	if (cpa->req->flags & CPA_REQ_SPLIT)
		return true;

	prot = cpa_req_prot(cpa, leaf);
	if (pgprot_val(prot) == pgprot_val(leaf->prot))
		return false;
	if (partial_leaf(cpa, leaf))
		return true;

	return pgprot_val(arch_cpa_allowed_prot(leaf, prot)) != pgprot_val(prot);
}

/* The end of the hole at @addr, whose empty entry is at @level */
static unsigned long hole_end(const struct cpa_data *cpa, unsigned long addr,
			      enum pgtable_level level)
{
	unsigned long size = pgtable_level_size(level);
	unsigned long next = (addr + size) & ~(size - 1);

	return next - 1 < cpa->end - 1 ? next : cpa->end;
}

/* Allocate the table that replaces a leaf at @level */
void *cpa_alloc_pgtable(enum pgtable_level level, unsigned long addr)
{
	KUNIT_STATIC_STUB_REDIRECT(cpa_alloc_pgtable, level, addr);

	switch (level) {
	case PGTABLE_LEVEL_PMD:
		return pte_alloc_one_kernel(&init_mm);
	case PGTABLE_LEVEL_PUD:
		return pmd_alloc_one(&init_mm, addr);
	case PGTABLE_LEVEL_P4D:
		return pud_alloc_one(&init_mm, addr);
	default:
		return NULL;
	}
}

/* The direct map address of @pfn, or 0 if the direct map doesn't have it */
static unsigned long direct_map_addr(unsigned long pfn)
{
	struct page *page;

	if (!pfn_valid(pfn))
		return 0;

	page = pfn_to_page(pfn);
	if (PageHighMem(page))
		return 0;

	return (unsigned long)page_address(page);
}

/* A split replaced @leaf with smaller leaves of the same size */
static void direct_map_count_split(const struct cpa_leaf *leaf)
{
	struct cpa_leaf split;

	if (direct_map_addr(leaf->pfn) != leaf->addr)
		return;
	if (!cpa_lookup_leaf(leaf->addr, &split))
		return;

	direct_map_count_update(leaf->size, -1);
	direct_map_count_update(split.size, leaf->size / split.size);

	/* splits while the kernel boots are expected */
	if (system_state != SYSTEM_RUNNING)
		return;
	/* a group split into its own entries */
	if (split.level == leaf->level)
		return;

	if (leaf->level == PGTABLE_LEVEL_PMD)
		count_vm_event(DIRECT_MAP_LEVEL2_SPLIT);
	else if (leaf->level == PGTABLE_LEVEL_PUD)
		count_vm_event(DIRECT_MAP_LEVEL3_SPLIT);
}

/*
 * Replace @leaf with smaller leaves: a table of them, or the entries of a
 * group of contiguous entries, which need no table.
 */
static int split_leaf(const struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	void *table = NULL;

	if (!arch_cpa_can_split(leaf))
		return -EINVAL;

	if (leaf->size == pgtable_level_size(leaf->level)) {
		table = cpa_alloc_pgtable(leaf->level, leaf->addr);
		if (!table)
			return -ENOMEM;
	}

	arch_cpa_split_leaf(leaf, table);
	cpa->flush->splits++;
	direct_map_count_split(leaf);
	leaf_stat_inc(leaf, LEAF_SPLIT);

	return 0;
}

static void flush_info_update(const struct cpa_data *cpa,
			      const struct cpa_leaf *leaf)
{
	unsigned long end = leaf->addr + leaf->size;
	struct cpa_flush_info *flush = cpa->flush;

	if (cpa->flags & CPA_ST_ALIAS) {
		flush->alias_start = min(flush->alias_start, leaf->addr);
		flush->alias_end = max(flush->alias_end, end);
	} else if (!(cpa->req->flags & CPA_REQ_NOFLUSH)) {
		flush->start = min(flush->start, leaf->addr);
		flush->end = max(flush->end, end);
	}
}

/* Update the permissions of @leaf */
static void update_leaf(const struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	pgprot_t prot = arch_cpa_allowed_prot(leaf, cpa_req_prot(cpa, leaf));

	if (pgprot_val(prot) == pgprot_val(leaf->prot)) {
		leaf_stat_inc(leaf, LEAF_UNCHANGED);
		return;
	}

	VM_WARN_ON_ONCE(partial_leaf(cpa, leaf));
	arch_cpa_modify_leaf(leaf, prot);
	flush_info_update(cpa, leaf);
	leaf_stat_inc(leaf, LEAF_CHANGED);
}

/*
 * The start of alias @i of the @nr pages from @pfn, and the part of them
 * that it maps.
 *
 * Return: 0 if the alias maps none of them.
 */
static unsigned long alias_start(unsigned int i, unsigned long *pfn,
				 unsigned long *nr)
{
	const struct cpa_alias *alias = &cpa_info->aliases[i];
	unsigned long first, last;

	first = max(*pfn, alias->pfn);
	last = min(*pfn + *nr, alias->pfn + alias->nr_pages);
	if (first >= last)
		return 0;

	*pfn = first;
	*nr = last - first;

	return alias->addr + ((first - alias->pfn) << PAGE_SHIFT);
}

/*
 * Find alias @i of the part of @leaf that @cpa visits, and set up @alias to
 * walk it.
 *
 * Return: false if @cpa walks an alias already, the request leaves the
 * aliases alone, or there is no such alias.
 */
static bool find_alias(const struct cpa_data *cpa, const struct cpa_leaf *leaf,
		       unsigned int i, struct cpa_data *alias)
{
	unsigned long end = min(leaf->addr + leaf->size, cpa->end);
	const struct cpa_masks *masks = &cpa->req->alias_masks;
	unsigned long addr = max(leaf->addr, cpa->start);
	unsigned long nr = (end - addr) >> PAGE_SHIFT;
	unsigned long pfn, first, start;

	if (cpa->flags & CPA_ST_ALIAS)
		return false;
	if (masks_empty(masks))
		return false;

	pfn = leaf->pfn + ((addr - leaf->addr) >> PAGE_SHIFT);
	first = pfn;
	start = alias_start(i, &first, &nr);
	if (!start)
		return false;
	/* the range is in this alias itself */
	if (start == addr + ((first - pfn) << PAGE_SHIFT))
		return false;

	*alias = *cpa;
	alias->start = start;
	alias->end = start + (nr << PAGE_SHIFT);
	alias->flags |= CPA_ST_ALIAS;

	return true;
}

static int split_range(const struct cpa_data *cpa)
{
	unsigned long addr = cpa->start;
	struct cpa_data alias;
	struct cpa_leaf leaf;
	unsigned int i;
	int ret;

	while (addr < cpa->end) {
		if (!cpa_lookup_leaf(addr, &leaf)) {
			if (!(cpa->req->flags & CPA_REQ_SKIP_HOLES))
				return -EFAULT;
			addr = hole_end(cpa, addr, leaf.level);
			continue;
		}

		if (leaf_needs_split(cpa, &leaf)) {
			ret = split_leaf(cpa, &leaf);
			if (ret)
				return ret;
			/* look up what the split left at @addr */
			continue;
		}

		for (i = 0; i < cpa_info->nr_aliases; i++) {
			if (!find_alias(cpa, &leaf, i, &alias))
				continue;
			ret = split_range(&alias);
			if (ret)
				return ret;
		}

		addr = leaf.addr + leaf.size;
	}

	return 0;
}

static void update_range(const struct cpa_data *cpa)
{
	unsigned long addr = cpa->start;
	struct cpa_data alias;
	struct cpa_leaf leaf;
	unsigned int i;

	while (addr < cpa->end) {
		if (!cpa_lookup_leaf(addr, &leaf)) {
			/* the split walk failed on holes it didn't skip */
			VM_WARN_ON_ONCE(!(cpa->req->flags & CPA_REQ_SKIP_HOLES));
			addr = hole_end(cpa, addr, leaf.level);
			continue;
		}

		update_leaf(cpa, &leaf);

		for (i = 0; i < cpa_info->nr_aliases; i++) {
			if (find_alias(cpa, &leaf, i, &alias))
				update_range(&alias);
		}

		addr = leaf.addr + leaf.size;
	}
}

void cpa_flush_tlb_kernel_range(const struct cpa_flush_info *flush)
{
	if (flush->start < flush->end)
		flush_tlb_kernel_range(flush->start, flush->end);
	if (flush->alias_start < flush->alias_end)
		flush_tlb_kernel_range(flush->alias_start, flush->alias_end);
}

int change_page_attr(const struct cpa_request *req)
{
	struct cpa_flush_info flush = {
		.start = ULONG_MAX,
		.alias_start = ULONG_MAX,
	};
	struct cpa_data cpa = {
		.req = req,
		.flush = &flush,
		.start = req->addr,
		.end = req->addr + req->numpages * PAGE_SIZE,
	};
	int ret;

	if (!req->numpages)
		return 0;
	if (masks_empty(&req->masks) && masks_empty(&req->alias_masks) &&
	    !(req->flags & CPA_REQ_SPLIT))
		return 0;
	if (WARN_ON_ONCE(!cpa_info))
		return -EINVAL;
	if (WARN_ON_ONCE(!PAGE_ALIGNED(cpa.start) || cpa.end <= cpa.start))
		return -EINVAL;

	might_sleep();

	mutex_lock(&cpa_lock);
	ret = split_range(&cpa);
	if (!ret)
		update_range(&cpa);
	if (flush.start < flush.end || flush.alias_start < flush.alias_end ||
	    flush.splits)
		arch_cpa_flush(&flush);
	if (!ret && (req->flags & CPA_REQ_COLLAPSE))
		arch_cpa_collapse(cpa.start, cpa.end);
	mutex_unlock(&cpa_lock);

	return ret;
}

static int set_memory_op(unsigned long addr, unsigned long numpages,
			 enum cpa_op op)
{
	struct cpa_request req = {
		.addr = addr,
		.numpages = numpages,
		.masks = cpa_info->masks[op],
		.alias_masks = op_alias_masks[op],
		.flags = op == CPA_OP_ROX ? CPA_REQ_COLLAPSE : 0,
	};

	/* unused kmaps and lazily freed vmap areas are aliases too */
	kmap_flush_unused();
	vm_unmap_aliases();

	return change_page_attr(&req);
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

int set_memory_rw_nx(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RW_NX);
}

#ifdef CONFIG_ARCH_HAS_SET_DIRECT_MAP
static int set_direct_map_op(struct page *page, unsigned int nr,
			     enum cpa_op op)
{
	struct cpa_request req = {
		.addr = (unsigned long)page_address(page),
		.numpages = nr,
		.masks = cpa_info->masks[op],
		.flags = CPA_REQ_NOFLUSH,
	};

	return change_page_attr(&req);
}

int set_direct_map_invalid_noflush(struct page *page, unsigned int nr)
{
	return set_direct_map_op(page, nr, CPA_OP_DIRECT_MAP_INVALID);
}

int set_direct_map_default_noflush(struct page *page, unsigned int nr)
{
	return set_direct_map_op(page, nr, CPA_OP_DIRECT_MAP_DEFAULT);
}
#endif

void __init cpa_init(void)
{
	struct cpa_arch_info *info = cpa_arch_setup();

	/* The aliases follow only the write permission */
	op_alias_masks[CPA_OP_RO] = info->masks[CPA_OP_RO];
	op_alias_masks[CPA_OP_ROX] = info->masks[CPA_OP_RO];
	op_alias_masks[CPA_OP_RW] = info->masks[CPA_OP_RW];
	op_alias_masks[CPA_OP_RW_NX] = info->masks[CPA_OP_RW];

	cpa_info = info;
}
