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

static const struct cpa_alias riscv_aliases[] = {
	{
		.prot	= __pgprot(~_PAGE_EXEC),
		.flags	= CPA_ALIAS_DIRECT_MAP,
	},
};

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

static const struct pageattr_info riscv_pageattr = {
	.ops = {
		[CPA_OP_RO]	= { .set = __pgprot(_PAGE_READ),
				    .clr = __pgprot(_PAGE_WRITE) },
		[CPA_OP_RW]	= { .set = __pgprot(_PAGE_READ | _PAGE_WRITE) },
		[CPA_OP_X]	= { .set = __pgprot(_PAGE_EXEC) },
		[CPA_OP_NX]	= { .clr = __pgprot(_PAGE_EXEC) },
		[CPA_OP_ROX]	= { .set = __pgprot(_PAGE_READ | _PAGE_EXEC),
				    .clr = __pgprot(_PAGE_WRITE) },
		[CPA_OP_DIRECT_MAP_INVALID] = {
			.clr = __pgprot(_PAGE_PRESENT),
		},
		[CPA_OP_DIRECT_MAP_DEFAULT] = {
			.set = PAGE_KERNEL,
			.clr = __pgprot(_PAGE_EXEC),
		},
	},
#ifdef CONFIG_64BIT
	.aliases	= riscv_aliases,
	.nr_aliases	= ARRAY_SIZE(riscv_aliases),
	.split_levels	= BIT(PGTABLE_LEVEL_PMD) | BIT(PGTABLE_LEVEL_PUD),
#endif
};

const struct pageattr_info * __init pageattr_arch_setup(void)
{
	return &riscv_pageattr;
}

int set_direct_map_default_noflush(struct page *page, unsigned int nr)
{
	struct cpa_data cpa = {
		.addr = (unsigned long)page_address(page),
		.numpages = nr,
		.flags = CPA_REQ_NO_CHECK_ALIAS,
	};
	int ret;

	cpa_init_op(&cpa, &riscv_pageattr.ops[CPA_OP_DIRECT_MAP_DEFAULT]);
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
