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

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte = ptep_get(leaf->kpte);

	leaf->pfn = pte_pfn(pte);
	leaf->prot = pte_pgprot(pte);
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	unsigned long old = pgprot_val(leaf->prot), new = pgprot_val(prot);

	pte_update(&init_mm, leaf->addr, leaf->kpte, old & ~new, new & ~old,
		   leaf->level != PGTABLE_LEVEL_PTE);
}

void arch_cpa_flush(struct cpa_data *cpa)
{
	unsigned long addr, i;

	/* See ptesync comment in radix__set_pte_at() */
	if (radix_enabled())
		asm volatile("ptesync": : :"memory");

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

static const struct {
	unsigned int op;
	unsigned long old;
	unsigned long new;
} cpa_ops[] = {
	/* Don't clear DIRTY bit */
	{ CPA_OP_RO, _PAGE_KERNEL_RW & ~_PAGE_DIRTY, _PAGE_KERNEL_RO },
	{ CPA_OP_RW, _PAGE_KERNEL_RO, _PAGE_KERNEL_RW },
	{ CPA_OP_NX, _PAGE_KERNEL_ROX, _PAGE_KERNEL_RO },
	{ CPA_OP_X, _PAGE_KERNEL_RO, _PAGE_KERNEL_ROX },
	{ CPA_OP_NP, _PAGE_PRESENT, 0 },
	{ CPA_OP_P, 0, _PAGE_PRESENT },
};

int arch_set_memory_masks(struct cpa_data *cpa, unsigned int ops)
{
	unsigned long addr = cpa->addr;
	unsigned long set = 0, clr = 0;
	int i;

	if (ops & CPA_OP_PTE)
		return -EOPNOTSUPP;

	if (IS_ENABLED(CONFIG_PPC_8xx) &&
	    WARN_ON_ONCE(is_vmalloc_or_module_addr((void *)addr) &&
			 is_vm_area_hugepages((void *)addr)))
		return -EINVAL;

#ifdef CONFIG_PPC_BOOK3S_64
	/*
	 * On hash, the linear mapping is not in the Linux page table so
	 * changing its protections has no effect. If in the future the
	 * set_memory_* functions are used on the linear map this will need
	 * to be updated.
	 */
	if (!radix_enabled()) {
		int region = get_region_id(addr);

		if (WARN_ON_ONCE(region != VMALLOC_REGION_ID && region != IO_REGION_ID))
			return -EINVAL;
	}
#endif

	for (i = 0; i < ARRAY_SIZE(cpa_ops); i++) {
		if (!(ops & cpa_ops[i].op))
			continue;

		clr |= cpa_ops[i].old & ~cpa_ops[i].new;
		set |= cpa_ops[i].new & ~cpa_ops[i].old;
	}

	cpa->mask_set = __pgprot(set);
	cpa->mask_clr = __pgprot(clr);

	return 0;
}

#if defined(CONFIG_DEBUG_PAGEALLOC) || defined(CONFIG_KFENCE)
#ifdef CONFIG_ARCH_SUPPORTS_DEBUG_PAGEALLOC
void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	int err;
	unsigned long addr = (unsigned long)page_address(page);

	if (PageHighMem(page))
		return;

	if (IS_ENABLED(CONFIG_PPC_BOOK3S_64) && !radix_enabled()) {
		err = hash__kernel_map_pages(page, numpages, enable);
	} else {
		struct cpa_data cpa = {
			.addr = addr,
			.numpages = numpages,
			.flags = CPA_REQ_ATOMIC,
		};

		if (enable)
			cpa.mask_set = __pgprot(_PAGE_PRESENT);
		else
			cpa.mask_clr = __pgprot(_PAGE_PRESENT);

		err = change_page_attr_noflush(&cpa);
		arch_cpa_flush(&cpa);
	}

	if (err)
		panic("%s: changing memory protections failed\n", __func__);
}
#endif
#endif
