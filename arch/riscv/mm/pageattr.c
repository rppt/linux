// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2019 SiFive
 */

#include <linux/pageattr.h>
#include <linux/pgtable.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/tlbflush.h>
#include <asm/set_memory.h>

/* Kernel mappings are always readable */
static struct cpa_arch_info cpa_info __ro_after_init = {
	.masks = {
		[CPA_OP_RO]	= { .set = __pgprot(_PAGE_READ),
				    .clr = __pgprot(_PAGE_WRITE) },
		[CPA_OP_RW]	= { .set = __pgprot(_PAGE_READ | _PAGE_WRITE) },
		[CPA_OP_X]	= { .set = __pgprot(_PAGE_EXEC) },
		[CPA_OP_NX]	= { .clr = __pgprot(_PAGE_EXEC) },
		[CPA_OP_ROX]	= { .set = __pgprot(_PAGE_READ | _PAGE_EXEC),
				    .clr = __pgprot(_PAGE_WRITE) },
		[CPA_OP_RW_NX]	= { .set = __pgprot(_PAGE_READ | _PAGE_WRITE),
				    .clr = __pgprot(_PAGE_EXEC) },
		[CPA_OP_DIRECT_MAP_INVALID] = {
			.clr = __pgprot(_PAGE_PRESENT) },
		[CPA_OP_DIRECT_MAP_DEFAULT] = {
			.set = __pgprot(_PAGE_PRESENT | _PAGE_READ |
					_PAGE_WRITE),
			.clr = __pgprot(_PAGE_EXEC) },
	},
};

static struct cpa_alias linear_map __ro_after_init;

struct cpa_arch_info * __init cpa_arch_setup(void)
{
	/* The leaf sizes that best_map_size() maps the linear map with */
	cpa_info.direct_map_sizes = BIT(PAGE_SHIFT);
	if (IS_ENABLED(CONFIG_64BIT))
		cpa_info.direct_map_sizes |= BIT(PMD_SHIFT);
	if (pgtable_l4_enabled())
		cpa_info.direct_map_sizes |= BIT(PUD_SHIFT);

	/* All of the linear map, with room for hotplugged memory */
	linear_map.addr = PAGE_OFFSET;
	linear_map.pfn = PFN_DOWN(__pa(PAGE_OFFSET));
	linear_map.nr_pages = KERN_VIRT_SIZE >> PAGE_SHIFT;
	cpa_info.aliases = &linear_map;
	cpa_info.nr_aliases = 1;

	return &cpa_info;
}

/* Kernel mappings have no NAPOT entries, only user hugetlb does */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte = ptep_get(leaf->kpte);

	leaf->pfn = pte_pfn(pte);
	leaf->prot = __pgprot(pte_val(pte) & ~_PAGE_PFN_MASK);
}

static void set_entry(void *entry, enum pgtable_level level, pte_t pte)
{
	switch (level) {
	case PGTABLE_LEVEL_PTE:
		set_pte(entry, pte);
		break;
	case PGTABLE_LEVEL_PMD:
		set_pmd(entry, __pmd(pte_val(pte)));
		break;
	case PGTABLE_LEVEL_PUD:
		set_pud(entry, __pud(pte_val(pte)));
		break;
	case PGTABLE_LEVEL_P4D:
		set_p4d(entry, __p4d(pte_val(pte)));
		break;
	default:
		WARN_ON_ONCE(1);
	}
}

/* A hart may cache an invalid entry */
static void mark_new_valid_leaf(struct cpa_leaf *leaf)
{
#ifdef CONFIG_64BIT
	mark_new_valid_map();
#else
	flush_tlb_kernel_range(leaf->addr, leaf->addr + leaf->size);
#endif
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	set_entry(leaf->kpte, leaf->level, pfn_pte(leaf->pfn, prot));

	if (!(pgprot_val(leaf->prot) & _PAGE_PRESENT) &&
	    (pgprot_val(prot) & _PAGE_PRESENT))
		mark_new_valid_leaf(leaf);
}

void arch_cpa_flush(const struct cpa_flush_info *flush)
{
	/* A changed non-leaf entry needs an sfence.vma for all addresses */
	if (flush->splits)
		flush_tlb_all();
	else
		cpa_flush_tlb_kernel_range(flush);
}

#ifdef CONFIG_64BIT
bool arch_cpa_can_split(const struct cpa_leaf *leaf)
{
	/*
	 * Processes have copies of the top-level entries, so a leaf there
	 * can't be split. Sv39 folds the PUD level into the top level.
	 */
	return pgtable_l4_enabled() || leaf->level < PGTABLE_LEVEL_PUD;
}

void arch_cpa_split_leaf(struct cpa_leaf *leaf, void *table)
{
	enum pgtable_level level = leaf->level - 1;
	unsigned long i, step;

	step = pgtable_level_size(level) / PAGE_SIZE;
	for (i = 0; i < PAGE_SIZE / sizeof(pte_t); i++)
		set_entry((pte_t *)table + i, level,
			  pfn_pte(leaf->pfn + i * step, leaf->prot));

	/* The table must be complete before a walk can find it */
	smp_wmb();
	set_entry(leaf->kpte, leaf->level,
		  pfn_pte(virt_to_pfn(table), PAGE_TABLE));
}
#endif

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
	pmd_t *pmd, pmdval;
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
	pmdval = pmdp_get(pmd);
	if (!pmd_present(pmdval))
		return false;
	if (pmd_leaf(pmdval))
		return pmd_val(pmdval) & _PAGE_PRESENT;

	/* pte_present() is true for PAGE_KERNEL with _PAGE_PRESENT cleared */
	pte = pte_offset_kernel(pmd, addr);
	return pte_val(ptep_get(pte)) & _PAGE_PRESENT;
}
