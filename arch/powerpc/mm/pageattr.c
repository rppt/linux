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

int change_memory_attr(unsigned long addr, int numpages, long action)
{
	struct cpa_data cpa = {
		.addr = ALIGN_DOWN(addr, PAGE_SIZE),
		.numpages = numpages,
	};
	unsigned long old = 0, new = 0;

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

	switch (action) {
	case SET_MEMORY_RO:
		/* Don't clear DIRTY bit */
		old = _PAGE_KERNEL_RW & ~_PAGE_DIRTY;
		new = _PAGE_KERNEL_RO;
		break;
	case SET_MEMORY_ROX:
		/* Don't clear DIRTY bit */
		old = _PAGE_KERNEL_RW & ~_PAGE_DIRTY;
		new = _PAGE_KERNEL_ROX;
		break;
	case SET_MEMORY_RW:
		old = _PAGE_KERNEL_RO;
		new = _PAGE_KERNEL_RW;
		break;
	case SET_MEMORY_NX:
		old = _PAGE_KERNEL_ROX;
		new = _PAGE_KERNEL_RO;
		break;
	case SET_MEMORY_X:
		old = _PAGE_KERNEL_RO;
		new = _PAGE_KERNEL_ROX;
		break;
	case SET_MEMORY_NP:
		old = _PAGE_PRESENT;
		break;
	case SET_MEMORY_P:
		new = _PAGE_PRESENT;
		break;
	default:
		WARN_ON_ONCE(1);
		return -EINVAL;
	}

	cpa.mask_clr = __pgprot(old & ~new);
	cpa.mask_set = __pgprot(new & ~old);

	return change_page_attr(&cpa);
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
