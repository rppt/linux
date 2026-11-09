// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2019 SiFive
 */

#include <linux/pageattr.h>
#include <linux/pgtable.h>
#include <linux/vmalloc.h>
#include <linux/cacheflush.h>
#include <asm/tlbflush.h>
#include <asm/bitops.h>
#include <asm/set_memory.h>

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte = ptep_get(leaf->kpte);

	leaf->pfn = pte_pfn(pte);
	leaf->prot = __pgprot(pte_val(pte) & ~_PAGE_PFN_MASK);
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	set_pte(leaf->kpte, pfn_pte(leaf->pfn, prot));
}

void arch_cpa_flush(struct cpa_data *cpa)
{
	unsigned long addr, i;

	if (cpa->state & CPA_ST_FLUSH_ALL) {
		flush_tlb_all();
		return;
	}

	if (!(cpa->flags & CPA_REQ_PAGES_ARRAY)) {
		flush_tlb_kernel_range(cpa->addr,
				       cpa->addr + cpa->numpages * PAGE_SIZE);
		return;
	}

	for (i = 0; i < cpa->numpages; i++) {
		addr = cpa_addr(cpa, i);
		flush_tlb_kernel_range(addr, addr + PAGE_SIZE);
	}
}

#ifdef CONFIG_64BIT
int arch_cpa_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf,
			void *table)
{
	enum pgtable_level level = leaf->level;
	unsigned long pfn = leaf->pfn, pfninc;
	pgprot_t prot = leaf->prot;
	pte_t *kpte = leaf->kpte;
	pte_t *ptep = table;
	int i;

	if (pgtable_level_size(level) == PGDIR_SIZE)
		return -EINVAL;

	pfninc = pgtable_level_size(level - 1) >> PAGE_SHIFT;
	for (i = 0; i < PTRS_PER_PTE; i++, pfn += pfninc)
		set_pte(ptep + i, pfn_pte(pfn, prot));

	/* The table must be complete before a walk can find it. */
	smp_wmb();
	set_pte(kpte, pfn_pte(virt_to_pfn(table), PAGE_TABLE));
	flush_tlb_all();

	return 0;
}

int arch_cpa_process_alias(struct cpa_data *cpa)
{
	unsigned long vaddr = cpa_addr(cpa, cpa->curpage);
	struct cpa_data alias_cpa;

	/* Memory that is not RAM, like ioremap(), has no linear map alias. */
	if (cpa_is_direct_map(vaddr) || !pfn_valid(cpa->curpfn))
		return 0;

	alias_cpa = *cpa;
	alias_cpa.addr = (unsigned long)pfn_to_virt(cpa->curpfn);
	alias_cpa.numpages = cpa->curpages;
	pgprot_val(alias_cpa.mask_set) &= ~_PAGE_EXEC;
	pgprot_val(alias_cpa.mask_clr) &= ~_PAGE_EXEC;

	return cpa_change_alias(cpa, &alias_cpa);
}

static void mark_direct_map_valid(unsigned long addr, int numpages)
{
	mark_new_valid_map();
}
#else
/*
 * A hart may cache an invalid translation, and only 64-bit can defer the
 * sfence.vma for a new valid mapping to the page fault handler.
 */
static void mark_direct_map_valid(unsigned long addr, int numpages)
{
	flush_tlb_kernel_range(addr, addr + numpages * PAGE_SIZE);
}
#endif	/* CONFIG_64BIT */

int arch_set_memory_masks(struct cpa_data *cpa, unsigned int ops)
{
	unsigned long set = 0, clr = 0;

	if (ops & CPA_OP_RO) {
		set |= _PAGE_READ;
		clr |= _PAGE_WRITE;
	}
	if (ops & CPA_OP_RW)
		set |= _PAGE_READ | _PAGE_WRITE;
	if (ops & CPA_OP_X)
		set |= _PAGE_EXEC;
	if (ops & CPA_OP_NX)
		clr |= _PAGE_EXEC;
	if (ops & CPA_OP_NP)
		clr |= _PAGE_PRESENT;
	if (ops & CPA_OP_P)
		set |= _PAGE_PRESENT;
	if (ops & CPA_OP_PTE)
		cpa->flags |= CPA_REQ_SPLIT;
	if (ops & CPA_OP_DIRECT_MAP_INVALID)
		clr |= _PAGE_PRESENT;

	cpa->mask_set = __pgprot(set);
	cpa->mask_clr = __pgprot(clr);

	return 0;
}

int set_direct_map_default_noflush(struct page *page, unsigned int nr)
{
	struct cpa_data cpa = {
		.addr = (unsigned long)page_address(page),
		.numpages = nr,
		.mask_set = PAGE_KERNEL,
		.mask_clr = __pgprot(_PAGE_EXEC),
		.flags = CPA_REQ_NO_CHECK_ALIAS,
	};
	int ret;

	ret = change_page_attr_noflush(&cpa);
	if (ret)
		return ret;

	mark_direct_map_valid(cpa.addr, nr);
	return 0;
}

#ifdef CONFIG_DEBUG_PAGEALLOC
static int debug_pagealloc_set_page(pte_t *pte, unsigned long addr, void *data)
{
	int enable = *(int *)data;

	unsigned long val = pte_val(ptep_get(pte));

	if (enable)
		val |= _PAGE_PRESENT;
	else
		val &= ~_PAGE_PRESENT;

	set_pte(pte, __pte(val));

	return 0;
}

void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	if (!debug_pagealloc_enabled())
		return;

	unsigned long start = (unsigned long)page_address(page);
	unsigned long size = PAGE_SIZE * numpages;

	apply_to_existing_page_range(&init_mm, start, size, debug_pagealloc_set_page, &enable);

	flush_tlb_kernel_range(start, start + size);
}
#endif

bool kernel_page_present(struct page *page)
{
	unsigned long addr = (unsigned long)page_address(page);
	pgd_t *pgd;
	pud_t *pud;
	p4d_t *p4d;
	pmd_t *pmd;
	pte_t *pte;

	pgd = pgd_offset_k(addr);
	if (!pgd_present(pgdp_get(pgd)))
		return false;
	if (pgd_leaf(pgdp_get(pgd)))
		return true;

	p4d = p4d_offset(pgd, addr);
	if (!p4d_present(p4dp_get(p4d)))
		return false;
	if (p4d_leaf(p4dp_get(p4d)))
		return true;

	pud = pud_offset(p4d, addr);
	if (!pud_present(pudp_get(pud)))
		return false;
	if (pud_leaf(pudp_get(pud)))
		return true;

	pmd = pmd_offset(pud, addr);
	if (!pmd_present(pmdp_get(pmd)))
		return false;
	if (pmd_leaf(pmdp_get(pmd)))
		return true;

	pte = pte_offset_kernel(pmd, addr);
	return pte_present(ptep_get(pte));
}
