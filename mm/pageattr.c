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
 * Memory mapped outside the direct map, in vmalloc space or in the kernel
 * image, has an alias in the direct map. Both walks visit the aliases of
 * the range too, and the aliases follow only the write permission.
 *
 * A hole fails the request before anything changes: callers change memory
 * that they own, and it has no holes.
 */
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pageattr.h>
#include <linux/pgalloc.h>
#include <linux/set_memory.h>
#include <linux/vmalloc.h>
#include <kunit/static_stub.h>
#include <asm/tlbflush.h>

/* Request flags */
#define CPA_REQ_NOFLUSH		BIT(0)	/* the caller flushes the TLB */

/* What the caller asks for */
struct cpa_request {
	unsigned long		addr;
	unsigned long		numpages;
	struct cpa_masks	masks;
	struct cpa_masks	alias_masks;
	unsigned int		flags;
};

/* Request state */
#define CPA_ST_ALIAS		BIT(0)	/* walking a direct map alias */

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

static bool leaf_needs_update(const struct cpa_data *cpa,
			      const struct cpa_leaf *leaf)
{
	return pgprot_val(cpa_req_prot(cpa, leaf)) != pgprot_val(leaf->prot);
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

/* Replace @leaf with a table of smaller leaves */
static int split_leaf(const struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	void *table;

	if (!arch_cpa_can_split(leaf))
		return -EINVAL;

	table = cpa_alloc_pgtable(leaf->level, leaf->addr);
	if (!table)
		return -ENOMEM;

	arch_cpa_split_leaf(leaf, table);
	cpa->flush->splits++;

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
	pgprot_t prot = cpa_req_prot(cpa, leaf);

	if (pgprot_val(prot) == pgprot_val(leaf->prot))
		return;

	VM_WARN_ON_ONCE(partial_leaf(cpa, leaf));
	arch_cpa_modify_leaf(leaf, prot);
	flush_info_update(cpa, leaf);
}

/*
 * Find the direct map alias of the part of @leaf that @cpa visits, and set
 * up @alias to walk it.
 *
 * Return: false if @cpa walks an alias already, the request leaves the
 * aliases alone, or there is no alias.
 */
static bool find_alias(const struct cpa_data *cpa, const struct cpa_leaf *leaf,
		       struct cpa_data *alias)
{
	unsigned long end = min(leaf->addr + leaf->size, cpa->end);
	const struct cpa_masks *masks = &cpa->req->alias_masks;
	unsigned long addr = max(leaf->addr, cpa->start);
	unsigned long pfn, start;
	struct page *page;

	if (cpa->flags & CPA_ST_ALIAS)
		return false;
	if (!pgprot_val(masks->set) && !pgprot_val(masks->clr))
		return false;

	pfn = leaf->pfn + ((addr - leaf->addr) >> PAGE_SHIFT);
	if (!pfn_valid(pfn))
		return false;

	page = pfn_to_page(pfn);
	if (PageHighMem(page))
		return false;

	start = (unsigned long)page_address(page);
	if (start == addr)
		return false;

	*alias = *cpa;
	alias->start = start;
	alias->end = start + end - addr;
	alias->flags |= CPA_ST_ALIAS;

	return true;
}

static int split_range(const struct cpa_data *cpa)
{
	unsigned long addr = cpa->start;
	struct cpa_data alias;
	struct cpa_leaf leaf;
	int ret;

	while (addr < cpa->end) {
		if (!cpa_lookup_leaf(addr, &leaf))
			return -EFAULT;

		if (partial_leaf(cpa, &leaf) && leaf_needs_update(cpa, &leaf)) {
			ret = split_leaf(cpa, &leaf);
			if (ret)
				return ret;
			/* look up what the split left at @addr */
			continue;
		}

		if (find_alias(cpa, &leaf, &alias)) {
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

	while (addr < cpa->end) {
		/* the split walk failed on holes */
		if (!cpa_lookup_leaf(addr, &leaf)) {
			VM_WARN_ON_ONCE(1);
			return;
		}

		update_leaf(cpa, &leaf);

		if (find_alias(cpa, &leaf, &alias))
			update_range(&alias);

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

static int change_page_attr(const struct cpa_request *req)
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
	mutex_unlock(&cpa_lock);

	return ret;
}

/* The direct map alias follows only the write permission */
static struct cpa_masks alias_masks(enum cpa_op op)
{
	switch (op) {
	case CPA_OP_RO:
	case CPA_OP_ROX:
		return arch_cpa_masks(CPA_OP_RO);
	case CPA_OP_RW:
	case CPA_OP_RW_NX:
		return arch_cpa_masks(CPA_OP_RW);
	default:
		return (struct cpa_masks){ };
	}
}

static int set_memory_op(unsigned long addr, unsigned long numpages,
			 enum cpa_op op)
{
	struct cpa_request req = {
		.addr = addr,
		.numpages = numpages,
		.masks = arch_cpa_masks(op),
		.alias_masks = alias_masks(op),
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
		.masks = arch_cpa_masks(op),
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
