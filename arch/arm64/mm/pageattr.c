// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2014, The Linux Foundation. All rights reserved.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mem_encrypt.h>
#include <linux/sched.h>
#include <linux/vmalloc.h>
#include <linux/pageattr.h>

#include <asm/cacheflush.h>
#include <asm/pgtable-prot.h>
#include <asm/set_memory.h>
#include <asm/tlbflush.h>
#include <asm/kfence.h>

bool rodata_full __ro_after_init = true;

bool can_set_direct_map(void)
{
	/*
	 * rodata_full, DEBUG_PAGEALLOC and a Realm guest all require linear
	 * map to be mapped at page granularity, so that it is possible to
	 * protect/unprotect single pages.
	 *
	 * KFENCE pool requires page-granular mapping if initialized late.
	 *
	 * Realms need to make pages shared/protected at page granularity.
	 */
	return rodata_full || debug_pagealloc_enabled() ||
		arm64_kfence_can_set_direct_map() || is_realm_world();
}

static struct cpa_arch_info cpa_info __ro_after_init = {
	.masks = {
		[CPA_OP_RO]	= { .set = __pgprot(PTE_RDONLY),
				    .clr = __pgprot(PTE_WRITE) },
		[CPA_OP_RW]	= { .set = __pgprot(PTE_WRITE),
				    .clr = __pgprot(PTE_RDONLY) },
		[CPA_OP_X]	= { .clr = __pgprot(PTE_PXN) },
		[CPA_OP_NX]	= { .set = __pgprot(PTE_PXN),
				    .clr = __pgprot(PTE_GP) },
		[CPA_OP_ROX]	= { .set = __pgprot(PTE_RDONLY),
				    .clr = __pgprot(PTE_WRITE | PTE_PXN) },
		[CPA_OP_RW_NX]	= { .set = __pgprot(PTE_WRITE | PTE_PXN),
				    .clr = __pgprot(PTE_RDONLY | PTE_GP) },
		[CPA_OP_DIRECT_MAP_INVALID] = {
			.set = __pgprot(PTE_PRESENT_INVALID),
			.clr = __pgprot(PTE_VALID) },
		[CPA_OP_DIRECT_MAP_DEFAULT] = {
			.set = __pgprot(PTE_VALID | PTE_WRITE),
			.clr = __pgprot(PTE_PRESENT_INVALID | PTE_RDONLY) },
	},
};

static struct cpa_alias linear_map __ro_after_init;

struct cpa_arch_info * __init cpa_arch_setup(void)
{
	struct cpa_masks *masks = cpa_info.masks;

	pgprot_val(masks[CPA_OP_X].set) |= PTE_MAYBE_GP;
	pgprot_val(masks[CPA_OP_ROX].set) |= PTE_MAYBE_GP;

	/* Without it, set_direct_map_*() change nothing */
	if (!can_set_direct_map()) {
		masks[CPA_OP_DIRECT_MAP_INVALID] = (struct cpa_masks){ };
		masks[CPA_OP_DIRECT_MAP_DEFAULT] = (struct cpa_masks){ };
	}

	/* The linear alias of vmalloc memory is read-only only with rodata=full */
	if (rodata_full) {
		struct range range = arch_get_mappable_range();

		linear_map.addr = (unsigned long)__va(range.start);
		linear_map.pfn = PHYS_PFN(range.start);
		linear_map.nr_pages = PHYS_PFN(range.end) - linear_map.pfn + 1;
		cpa_info.aliases = &linear_map;
		cpa_info.nr_aliases = 1;
	}

	return &cpa_info;
}

/* The bit that tells a page from a block */
#define PTE_PAGE_BIT	(PTE_TYPE_PAGE & ~PTE_VALID)

/* A group of contiguous entries is one leaf, from its first entry */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	unsigned long group = 0;
	unsigned int idx;
	pgprot_t prot;
	pte_t pte;
	pmd_t pmd;
	pud_t pud;

	switch (leaf->level) {
	case PGTABLE_LEVEL_PTE:
		pte = __ptep_get(leaf->kpte);
		leaf->pfn = pte_pfn(pte);
		prot = pte_pgprot(pte);
		if (pte_cont(pte))
			group = CONT_PTE_SIZE;
		break;
	case PGTABLE_LEVEL_PMD:
		pmd = pmdp_get(leaf->kpte);
		leaf->pfn = pmd_pfn(pmd);
		prot = __pgprot(pgprot_val(pmd_pgprot(pmd)) | PTE_PAGE_BIT);
		if (pmd_cont(pmd))
			group = CONT_PMD_SIZE;
		break;
	case PGTABLE_LEVEL_PUD:
		pud = pudp_get(leaf->kpte);
		leaf->pfn = pud_pfn(pud);
		prot = __pgprot(pgprot_val(pud_pgprot(pud)) | PTE_PAGE_BIT);
		break;
	default:
		WARN_ON_ONCE(1);
		return;
	}

	/* nG of valid entries follows KPTI, the core doesn't see it */
	if (pgprot_val(prot) & PTE_VALID)
		prot = __pgprot(pgprot_val(prot) & ~PTE_NG);
	leaf->prot = __pgprot(pgprot_val(prot) & ~PTE_CONT);
	if (!group)
		return;

	idx = (leaf->addr & (group - 1)) / leaf->size;
	leaf->kpte -= idx * sizeof(pte_t);
	leaf->pfn -= idx * (leaf->size >> PAGE_SHIFT);
	leaf->addr &= ~(group - 1);
	leaf->size = group;
}

static void set_leaf_entry(void *entry, enum pgtable_level level,
			   unsigned long pfn, pgprot_t prot)
{
	pgprot_t block = __pgprot(pgprot_val(prot) & ~PTE_PAGE_BIT);

	switch (level) {
	case PGTABLE_LEVEL_PTE:
		__set_pte(entry, pfn_pte(pfn, prot));
		break;
	case PGTABLE_LEVEL_PMD:
		set_pmd(entry, pfn_pmd(pfn, block));
		break;
	case PGTABLE_LEVEL_PUD:
		set_pud(entry, pfn_pud(pfn, block));
		break;
	default:
		WARN_ON_ONCE(1);
	}
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	unsigned long size = pgtable_level_size(leaf->level);
	unsigned long i, nr = leaf->size / size;
	void *entry = leaf->kpte;

	/* nG of valid entries follows KPTI */
	if (pgprot_val(prot) & PTE_VALID)
		prot = __pgprot(pgprot_val(prot) | PTE_MAYBE_NG);
	if (nr > 1)
		prot = __pgprot(pgprot_val(prot) | PTE_CONT);

	for (i = 0; i < nr; i++, entry += sizeof(pte_t))
		set_leaf_entry(entry, leaf->level,
			       leaf->pfn + i * (size >> PAGE_SHIFT), prot);
}

void arch_cpa_flush(const struct cpa_flush_info *flush)
{
	cpa_flush_tlb_kernel_range(flush);
}

/* A request of arm64's own, on the range only */
static int change_range(unsigned long addr, int numpages, pteval_t set,
			pteval_t clr)
{
	struct cpa_request req = {
		.addr = addr,
		.numpages = numpages,
		.masks.set = __pgprot(set),
		.masks.clr = __pgprot(clr),
	};

	/*
	 * If the memory is being switched from present-invalid to valid without
	 * changing any other bits then a TLBI isn't required as a non-valid
	 * entry cannot be cached in the TLB.
	 */
	if (set == PTE_VALID && clr == PTE_PRESENT_INVALID)
		req.flags = CPA_REQ_NOFLUSH;

	return change_page_attr(&req);
}

int set_memory_valid(unsigned long addr, int numpages, int enable)
{
	if (enable)
		return change_range(addr, numpages, PTE_VALID, PTE_PRESENT_INVALID);

	return change_range(addr, numpages, PTE_PRESENT_INVALID, PTE_VALID);
}

static int set_pte_valid(pte_t *ptep, unsigned long addr, void *data)
{
	pteval_t val = pte_val(__ptep_get(ptep));

	if (*(int *)data)
		val = (val & ~PTE_PRESENT_INVALID) | PTE_PRESENT_VALID_KERNEL;
	else
		val = (val & ~PTE_PRESENT_VALID_KERNEL) | PTE_PRESENT_INVALID;
	__set_pte(ptep, __pte(val));

	return 0;
}

/*
 * KFENCE and debug_pagealloc run in any context, so they can't take the
 * core's lock. Their memory is mapped with pages that nothing splits.
 */
int set_memory_valid_atomic(unsigned long addr, int numpages, int enable)
{
	unsigned long size = numpages * PAGE_SIZE;
	int ret;

	ret = apply_to_existing_page_range(&init_mm, addr, size, set_pte_valid,
					   &enable);
	if (!enable)
		flush_tlb_kernel_range(addr, addr + size);

	return ret;
}

int __set_memory_enc_dec(unsigned long addr, int numpages, bool encrypt)
{
	unsigned long set_prot = 0, clear_prot = 0;
	phys_addr_t start, end;
	int ret;

	if (!is_realm_world())
		return 0;

	if (!__is_lm_address(addr))
		return -EINVAL;

	start = __virt_to_phys(addr);
	end = start + numpages * PAGE_SIZE;

	if (encrypt)
		clear_prot = PROT_NS_SHARED;
	else
		set_prot = PROT_NS_SHARED;

	/*
	 * Break the mapping before we make any changes to avoid stale TLB
	 * entries or Synchronous External Aborts caused by RIPAS_EMPTY
	 */
	ret = change_range(addr, numpages, set_prot | PTE_PRESENT_INVALID,
			   clear_prot | PTE_VALID);

	if (ret)
		return ret;

	if (encrypt)
		ret = rsi_set_memory_range_protected(start, end);
	else
		ret = rsi_set_memory_range_shared(start, end);

	if (ret)
		return ret;

	return set_memory_valid(addr, numpages, 1);
}

#ifdef CONFIG_DEBUG_PAGEALLOC
void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	if (!can_set_direct_map())
		return;

	set_memory_valid_atomic((unsigned long)page_address(page), numpages,
				enable);
}
#endif /* CONFIG_DEBUG_PAGEALLOC */

/*
 * This function is used to determine if a linear map page has been marked as
 * not-valid. Walk the page table and check the PTE_VALID bit.
 *
 * Because this is only called on the kernel linear map,  p?d_sect() implies
 * p?d_present(). When debug_pagealloc is enabled, sections mappings are
 * disabled.
 */
bool kernel_page_present(struct page *page)
{
	pgd_t *pgdp;
	p4d_t *p4dp;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep;
	unsigned long addr = (unsigned long)page_address(page);

	pgdp = pgd_offset_k(addr);
	if (pgd_none(READ_ONCE(*pgdp)))
		return false;

	p4dp = p4d_offset(pgdp, addr);
	if (p4d_none(READ_ONCE(*p4dp)))
		return false;

	pudp = pud_offset(p4dp, addr);
	pud = READ_ONCE(*pudp);
	if (pud_none(pud))
		return false;
	if (pud_leaf(pud))
		return pud_valid(pud);

	pmdp = pmd_offset(pudp, addr);
	pmd = READ_ONCE(*pmdp);
	if (pmd_none(pmd))
		return false;
	if (pmd_leaf(pmd))
		return pmd_valid(pmd);

	ptep = pte_offset_kernel(pmdp, addr);
	return pte_valid(__ptep_get(ptep));
}
