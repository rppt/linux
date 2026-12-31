// SPDX-License-Identifier: GPL-2.0

/*
 * MMU-generic set_memory implementation for powerpc
 *
 * Copyright 2019-2021, IBM Corporation.
 */

#include <linux/mm.h>
#include <linux/pageattr.h>
#include <linux/vmalloc.h>
#include <linux/set_memory.h>

#include <asm/mmu.h>
#include <asm/page.h>
#include <asm/pgtable.h>

#include <mm/mmu_decl.h>

/*
 * Updates the attributes of a page atomically.
 *
 * This sequence is safe against concurrent updates, and also allows updating the
 * attributes of a page currently being executed or accessed.
 */
static int change_page_present(pte_t *ptep, unsigned long addr, void *data)
{
	long action = (long)data;

	addr &= PAGE_MASK;
	/* modify the PTE bits as desired */
	switch (action) {
	case SET_MEMORY_NP:
		pte_update(&init_mm, addr, ptep, _PAGE_PRESENT, 0, 0);
		break;
	case SET_MEMORY_P:
		pte_update(&init_mm, addr, ptep, 0, _PAGE_PRESENT, 0);
		break;
	default:
		WARN_ON_ONCE(1);
		break;
	}

	/* See ptesync comment in radix__set_pte_at() */
	if (radix_enabled())
		asm volatile("ptesync": : :"memory");

	flush_tlb_kernel_range(addr, addr + PAGE_SIZE);

	return 0;
}

static int check_range(unsigned long addr)
{
	if (WARN_ON_ONCE(is_vmalloc_or_module_addr((void *)addr) &&
			 is_vm_area_hugepages((void *)addr)))
		return -EINVAL;

#ifdef CONFIG_PPC_BOOK3S_64
	/*
	 * On hash, the linear mapping is not in the Linux page table so
	 * apply_to_existing_page_range() will have no effect. If in the future
	 * the set_memory_* functions are used on the linear map this will need
	 * to be updated.
	 */
	if (!radix_enabled()) {
		int region = get_region_id(addr);

		if (WARN_ON_ONCE(region != VMALLOC_REGION_ID && region != IO_REGION_ID))
			return -EINVAL;
	}
#endif

	return 0;
}

int change_memory_attr(unsigned long addr, int numpages, long action)
{
	unsigned long start = ALIGN_DOWN(addr, PAGE_SIZE);
	unsigned long size = numpages * PAGE_SIZE;
	int ret;

	if (!numpages)
		return 0;

	ret = check_range(addr);
	if (ret)
		return ret;

	return apply_to_existing_page_range(&init_mm, start, size,
					    change_page_present, (void *)action);
}

/* A request that turns the bits of @from into those of @to */
#define PROT_CHANGE(from, to) {				\
	.mask_set = __pgprot((to) & ~(from)),		\
	.mask_clr = __pgprot((from) & ~(to)),		\
}

/* RO and ROX keep the dirty bit */
static const struct cpa_data cpa_ops[CPA_OP_NR] = {
	[CPA_OP_RO]	= PROT_CHANGE(_PAGE_KERNEL_RW & ~_PAGE_DIRTY,
				      _PAGE_KERNEL_RO),
	[CPA_OP_RW]	= PROT_CHANGE(_PAGE_KERNEL_RO, _PAGE_KERNEL_RW),
	[CPA_OP_X]	= PROT_CHANGE(_PAGE_KERNEL_RO, _PAGE_KERNEL_ROX),
	[CPA_OP_NX]	= PROT_CHANGE(_PAGE_KERNEL_ROX, _PAGE_KERNEL_RO),
	[CPA_OP_ROX]	= PROT_CHANGE(_PAGE_KERNEL_RW & ~_PAGE_DIRTY,
				      _PAGE_KERNEL_ROX),
};

int arch_cpa_prepare(struct cpa_data *cpa, enum cpa_op op)
{
	int ret;

	ret = check_range(cpa->addr);
	if (ret)
		return ret;

	cpa_init_op(cpa, &cpa_ops[op]);
	return 0;
}

#ifdef CONFIG_PPC32
/* Parts of the linear map have no page tables (BATs, pinned TLB entries) */
int change_kernel_attr(unsigned long addr, int numpages, enum cpa_op op)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.flags = CPA_REQ_SKIP_HOLES,
	};
	int ret;

	ret = arch_cpa_prepare(&cpa, op);
	if (ret)
		return ret;

	return change_page_attr(&cpa);
}
#endif

/* Large leaves have the layout of PTEs */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte;

	if (leaf->level == PGTABLE_LEVEL_PTE)
		pte = ptep_get((pte_t *)leaf->kpte);
	else if (leaf->level == PGTABLE_LEVEL_PMD)
		pte = __pte(pmd_val(pmdp_get((pmd_t *)leaf->kpte)));
	else
		pte = __pte(pud_val(pudp_get((pud_t *)leaf->kpte)));

	leaf->pfn = pte_pfn(pte);
	leaf->prot = pte_pgprot(pte);
}

/* A large leaf can be neither split nor changed */
pgprot_t arch_cpa_new_prot(const struct cpa_data *cpa,
			   const struct cpa_leaf *leaf)
{
	if (leaf->level != PGTABLE_LEVEL_PTE)
		return leaf->prot;

	return cpa_req_prot(cpa, leaf);
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	unsigned long old = pgprot_val(leaf->prot);
	unsigned long new = pgprot_val(prot);

	pte_update(&init_mm, leaf->addr, leaf->kpte, old & ~new, new & ~old, 0);

	/* See ptesync comment in radix__set_pte_at() */
	if (radix_enabled())
		asm volatile("ptesync" : : : "memory");
}

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
	flush_tlb_kernel_range(flush->range.start, flush->range.end);
}

#if defined(CONFIG_DEBUG_PAGEALLOC) || defined(CONFIG_KFENCE)
#ifdef CONFIG_ARCH_SUPPORTS_DEBUG_PAGEALLOC
void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	int err;
	unsigned long addr = (unsigned long)page_address(page);

	if (PageHighMem(page))
		return;

	if (IS_ENABLED(CONFIG_PPC_BOOK3S_64) && !radix_enabled())
		err = hash__kernel_map_pages(page, numpages, enable);
	else if (enable)
		err = set_memory_p(addr, numpages);
	else
		err = set_memory_np(addr, numpages);

	if (err)
		panic("%s: changing memory protections failed\n", __func__);
}
#endif
#endif
