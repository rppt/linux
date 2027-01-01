// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2019 SiFive
 */

#include <linux/pageattr.h>
#include <linux/pgtable.h>
#include <linux/proc_fs.h>
#include <linux/vmalloc.h>
#include <linux/cacheflush.h>
#include <asm/tlbflush.h>
#include <asm/bitops.h>
#include <asm/set_memory.h>

#ifdef CONFIG_PROC_FS
/* The leaf sizes that best_map_size() maps the linear map with */
void arch_report_meminfo(struct seq_file *m)
{
	unsigned long sizes = BIT(PAGE_SHIFT);

	if (IS_ENABLED(CONFIG_64BIT))
		sizes |= BIT(PMD_SHIFT);
	if (pgtable_l4_enabled())
		sizes |= BIT(PUD_SHIFT);

	cpa_report_meminfo(m, sizes);
}
#endif

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte = ptep_get(leaf->kpte);

	leaf->pfn = pte_pfn(pte);
	leaf->prot = __pgprot(pte_val(pte) & ~_PAGE_PFN_MASK);
}

#ifdef CONFIG_64BIT
static void mark_new_valid_leaf(struct cpa_leaf *leaf)
{
	mark_new_valid_map();
}
#else
/*
 * A hart may cache an invalid translation, and only 64-bit can defer the
 * sfence.vma for a new valid mapping to the page fault handler.
 */
static void mark_new_valid_leaf(struct cpa_leaf *leaf)
{
	flush_tlb_kernel_range(leaf->addr, leaf->addr + leaf->size);
}
#endif

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	bool was_present = pgprot_val(leaf->prot) & _PAGE_PRESENT;
	bool present = pgprot_val(prot) & _PAGE_PRESENT;

	set_pte(leaf->kpte, pfn_pte(leaf->pfn, prot));
	if (present && !was_present)
		mark_new_valid_leaf(leaf);
}

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
	/* The linear map alias of a range is scattered */
	if (flush->alias) {
		flush_tlb_all();
		return;
	}

	flush_tlb_kernel_range(flush->range.start, flush->range.end);
}

static const struct cpa_data cpa_ops[CPA_OP_NR] = {
	[CPA_OP_RO]	= { .mask_set = __pgprot(_PAGE_READ),
			    .mask_clr = __pgprot(_PAGE_WRITE) },
	[CPA_OP_RW]	= { .mask_set = __pgprot(_PAGE_READ | _PAGE_WRITE) },
	[CPA_OP_X]	= { .mask_set = __pgprot(_PAGE_EXEC) },
	[CPA_OP_NX]	= { .mask_clr = __pgprot(_PAGE_EXEC) },
	[CPA_OP_ROX]	= { .mask_set = __pgprot(_PAGE_READ | _PAGE_EXEC),
			    .mask_clr = __pgprot(_PAGE_WRITE) },
	[CPA_OP_INVALID] = { .mask_clr = __pgprot(_PAGE_PRESENT) },
	[CPA_OP_DEFAULT] = { .mask_set = PAGE_KERNEL,
			     .mask_clr = __pgprot(_PAGE_EXEC) },
};

int arch_cpa_prepare(struct cpa_data *cpa, enum cpa_op op)
{
	cpa_init_op(cpa, &cpa_ops[op]);
	return 0;
}

static struct cpa_alias linear_map __ro_after_init;

/* The linear map alias of a range never becomes executable */
static struct cpa_arch_info cpa_info __ro_after_init = {
	.aliases = &linear_map,
	.alias_bits = __pgprot(~_PAGE_EXEC),
};

const struct cpa_arch_info * __init arch_cpa_setup(void)
{
	/* All of the linear map, with room for hotplugged memory */
	if (IS_ENABLED(CONFIG_64BIT)) {
		linear_map.addr = PAGE_OFFSET;
		linear_map.pfn = PFN_DOWN(__pa(PAGE_OFFSET));
		linear_map.nr_pages = KERN_VIRT_SIZE >> PAGE_SHIFT;
		cpa_info.nr_aliases = 1;
	}

	return &cpa_info;
}

#ifdef CONFIG_64BIT
bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf)
{
	return pgtable_level_size(leaf->level) != PGDIR_SIZE;
}

int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size)
{
	enum pgtable_level level = leaf->level;
	unsigned long pfn = leaf->pfn, pfninc;
	pgprot_t prot = leaf->prot;
	pte_t *kpte = leaf->kpte;
	pte_t *ptep = table;
	int i;

	*size = pgtable_level_size(level + 1);
	pfninc = *size >> PAGE_SHIFT;
	for (i = 0; i < PTRS_PER_PTE; i++, pfn += pfninc)
		set_pte(ptep + i, pfn_pte(pfn, prot));

	/* The table must be complete before a walk can find it. */
	smp_wmb();
	set_pte(kpte, pfn_pte(virt_to_pfn(table), PAGE_TABLE));

	return 0;
}

/* A split makes a leaf a non-leaf entry, which only a global fence orders */
void arch_cpa_flush_split(void)
{
	flush_tlb_all();
}
#endif	/* CONFIG_64BIT */

int set_memory_rw_nx(unsigned long addr, int numpages)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.mask_set = __pgprot(_PAGE_READ | _PAGE_WRITE),
		.mask_clr = __pgprot(_PAGE_EXEC),
	};

	return change_page_attr(&cpa);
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
