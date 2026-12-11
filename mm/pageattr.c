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
 * range. Large leaves are updated in place. It fails only when the page
 * tables aren't what the first walk left behind.
 *
 * So a request changes either all of its range or nothing.
 */
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pageattr.h>
#include <linux/pgalloc.h>
#include <linux/set_memory.h>
#include <kunit/static_stub.h>
#include <asm/tlbflush.h>

/* Request flags */
#define CPA_REQ_NOFLUSH		BIT(0)	/* the caller flushes the TLB */

/* What the caller asks for */
struct cpa_request {
	unsigned long		addr;
	unsigned long		numpages;
	struct cpa_masks	masks;
	unsigned int		flags;
};

/* Request state */
#define CPA_ST_SPLIT		BIT(0)	/* the first walk: split the leaves */

/* What the core keeps while it walks a request */
struct cpa_state {
	const struct cpa_request	*req;
	unsigned int			flags;
	struct cpa_flush_info		flush;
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

/* The end of the aligned block of @size that contains @addr, up to @end */
static unsigned long block_end(unsigned long addr, unsigned long size,
			       unsigned long end)
{
	unsigned long next = (addr | (size - 1)) + 1;

	/* 0 is the end of the address space */
	return next && next < end ? next : end;
}

/* The prot that @req wants for @leaf */
static pgprot_t cpa_req_prot(const struct cpa_request *req,
			     const struct cpa_leaf *leaf)
{
	const struct cpa_masks *masks = &req->masks;

	return __pgprot((pgprot_val(leaf->prot) & ~pgprot_val(masks->clr)) |
			pgprot_val(masks->set));
}

static bool covers_leaf(unsigned long addr, unsigned long end,
			const struct cpa_leaf *leaf)
{
	return addr == leaf->addr && end - addr >= leaf->size;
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

/*
 * Split the leaf at @addr until [@addr, @end) covers it, unless it already
 * has the requested permissions. @leaf becomes the leaf that maps @addr
 * after the split.
 */
static int split_leaf(struct cpa_state *st, struct cpa_leaf *leaf,
		      unsigned long addr, unsigned long end)
{
	pgprot_t prot;
	void *table;

	while (!covers_leaf(addr, end, leaf)) {
		prot = cpa_req_prot(st->req, leaf);
		if (pgprot_val(prot) == pgprot_val(leaf->prot))
			return 0;

		if (!arch_cpa_can_split(leaf))
			return -EINVAL;

		table = cpa_alloc_pgtable(leaf->level, leaf->addr);
		if (!table)
			return -ENOMEM;

		arch_cpa_split_leaf(leaf, table);
		st->flush.splits++;

		if (!cpa_lookup_leaf(addr, leaf))
			return -EFAULT;
	}

	return 0;
}

static void record_change(struct cpa_state *st, const struct cpa_leaf *leaf)
{
	struct cpa_flush_info *flush = &st->flush;

	if (st->req->flags & CPA_REQ_NOFLUSH)
		return;

	flush->start = min(flush->start, leaf->addr);
	flush->end = max(flush->end, leaf->addr + leaf->size);
}

/* Update the permissions of the leaf at @addr */
static int update_leaf(struct cpa_state *st, struct cpa_leaf *leaf,
		       unsigned long addr, unsigned long end)
{
	pgprot_t prot = cpa_req_prot(st->req, leaf);

	if (pgprot_val(prot) == pgprot_val(leaf->prot))
		return 0;

	if (!covers_leaf(addr, end, leaf))
		return -EINVAL;

	arch_cpa_modify_leaf(leaf, prot);
	record_change(st, leaf);
	return 0;
}

static int walk_range(struct cpa_state *st, unsigned long addr,
		      unsigned long end)
{
	struct cpa_leaf leaf;
	int ret;

	while (addr < end) {
		if (!cpa_lookup_leaf(addr, &leaf))
			return -EFAULT;

		if (st->flags & CPA_ST_SPLIT)
			ret = split_leaf(st, &leaf, addr, end);
		else
			ret = update_leaf(st, &leaf, addr, end);
		if (ret)
			return ret;

		addr = block_end(addr, leaf.size, end);
	}

	return 0;
}

void cpa_flush_tlb_kernel_range(const struct cpa_flush_info *flush)
{
	if (flush->start < flush->end)
		flush_tlb_kernel_range(flush->start, flush->end);
}

static int change_page_attr(const struct cpa_request *req)
{
	unsigned long start = req->addr;
	unsigned long end = start + req->numpages * PAGE_SIZE;
	struct cpa_state st = {
		.req = req,
		.flush.start = ULONG_MAX,
	};
	struct cpa_flush_info *flush = &st.flush;
	int ret;

	if (!req->numpages)
		return 0;
	if (WARN_ON_ONCE(!PAGE_ALIGNED(start) || end <= start))
		return -EINVAL;

	might_sleep();

	mutex_lock(&cpa_lock);
	st.flags |= CPA_ST_SPLIT;
	ret = walk_range(&st, start, end);
	if (!ret) {
		st.flags &= ~CPA_ST_SPLIT;
		ret = walk_range(&st, start, end);
		/* the first walk left nothing that can fail */
		WARN_ON_ONCE(ret);
	}
	if (flush->start < flush->end || flush->splits)
		arch_cpa_flush(flush);
	mutex_unlock(&cpa_lock);

	return ret;
}

static int set_memory_op(unsigned long addr, unsigned long numpages,
			 enum cpa_op op, unsigned int flags)
{
	struct cpa_request req = {
		.addr = addr,
		.numpages = numpages,
		.masks = arch_cpa_masks(op),
		.flags = flags,
	};

	return change_page_attr(&req);
}

int set_memory_ro(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RO, 0);
}

int set_memory_rw(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RW, 0);
}

int set_memory_x(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_X, 0);
}

int set_memory_nx(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_NX, 0);
}

int set_memory_rox(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_ROX, 0);
}

int set_memory_rw_nx(unsigned long addr, int numpages)
{
	return set_memory_op(addr, numpages, CPA_OP_RW_NX, 0);
}

#ifdef CONFIG_ARCH_HAS_SET_DIRECT_MAP
int set_direct_map_invalid_noflush(struct page *page, unsigned int nr)
{
	return set_memory_op((unsigned long)page_address(page), nr,
			     CPA_OP_DIRECT_MAP_INVALID, CPA_REQ_NOFLUSH);
}

int set_direct_map_default_noflush(struct page *page, unsigned int nr)
{
	return set_memory_op((unsigned long)page_address(page), nr,
			     CPA_OP_DIRECT_MAP_DEFAULT, CPA_REQ_NOFLUSH);
}
#endif
