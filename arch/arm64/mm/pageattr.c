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

static unsigned int cpa_leaf_entries(struct cpa_leaf *leaf)
{
	return leaf->size / pgtable_level_size(leaf->level);
}

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	enum pgtable_level level = leaf->level;
	pte_t pte = __ptep_get(leaf->kpte);
	pteval_t prot, ns_shared;
	unsigned int entries;

	if (pte_cont(pte)) {
		entries = level == PGTABLE_LEVEL_PTE ? CONT_PTES : CONT_PMDS;
		leaf->kpte = PTR_ALIGN_DOWN(leaf->kpte,
					    entries * sizeof(pte_t));
		leaf->size *= entries;
		leaf->addr &= ~(leaf->size - 1);
		pte = __ptep_get(leaf->kpte);
	}

	/*
	 * The NS shared bit of a Realm is an address bit that selects the
	 * unprotected alias of the same memory.
	 */
	ns_shared = pte_val(pte) & PROT_NS_SHARED;
	pte = __pte(pte_val(pte) & ~ns_shared);

	switch (level) {
	case PGTABLE_LEVEL_PTE:
		leaf->pfn = pte_pfn(pte);
		break;
	case PGTABLE_LEVEL_PMD:
		leaf->pfn = pmd_pfn(pte_pmd(pte));
		break;
	default:
		leaf->pfn = pud_pfn(pte_pud(pte));
		break;
	}

	prot = pgprot_val(pte_pgprot(pte)) | ns_shared;
	leaf->prot = __pgprot((prot & ~PTE_TYPE_MASK) | (prot & PTE_VALID));
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	enum pgtable_level level = leaf->level;
	pteval_t val = pgprot_val(prot);
	unsigned long pfn = leaf->pfn;
	pte_t *kpte = leaf->kpte;
	unsigned long pfninc;
	unsigned int i;

	pfninc = pgtable_level_size(level) >> PAGE_SHIFT;

	if (level == PGTABLE_LEVEL_PTE)
		val |= PTE_TYPE_PAGE & ~PTE_VALID;
	prot = __pgprot(val);

	/*
	 * The entries of a contiguous run are rewritten one by one, so the run
	 * has mixed permissions until the last store, as any mapping has until
	 * the TLB flush of the request.
	 */
	for (i = 0; i < cpa_leaf_entries(leaf); i++, pfn += pfninc) {
		switch (level) {
		case PGTABLE_LEVEL_PTE:
			__set_pte(kpte + i, pfn_pte(pfn, prot));
			break;
		case PGTABLE_LEVEL_PMD:
			set_pmd((pmd_t *)kpte + i, pfn_pmd(pfn, prot));
			break;
		default:
			set_pud((pud_t *)kpte + i, pfn_pud(pfn, prot));
			break;
		}
	}
}

void arch_cpa_flush(struct cpa_data *cpa)
{
	unsigned long addr, i;

	/*
	 * If the memory is being switched from present-invalid to valid without
	 * changing any other bits then a TLBI isn't required as a non-valid
	 * entry cannot be cached in the TLB.
	 */
	if (pgprot_val(cpa->mask_set) == PTE_PRESENT_VALID_KERNEL &&
	    pgprot_val(cpa->mask_clr) == PTE_PRESENT_INVALID)
		return;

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

/*
 * If we are manipulating read-only permissions, apply the same
 * change to the linear mapping of the pages that back this VM area.
 */
int arch_cpa_process_alias(struct cpa_data *cpa)
{
	struct cpa_data alias_cpa;
	int ret;

	if (!rodata_full || !(pgprot_val(cpa->mask_set) == PTE_RDONLY ||
			      pgprot_val(cpa->mask_clr) == PTE_RDONLY))
		return 0;

	alias_cpa = *cpa;
	alias_cpa.addr = (unsigned long)page_address(pfn_to_page(cpa->curpfn));
	alias_cpa.numpages = cpa->curpages;

	ret = cpa_change_alias(cpa, &alias_cpa);
	if (alias_cpa.state & CPA_ST_FLUSHTLB)
		arch_cpa_flush(&alias_cpa);

	return ret;
}

static int __change_memory_common(unsigned long start, unsigned long size,
				  pgprot_t set_mask, pgprot_t clear_mask)
{
	struct cpa_data cpa = {
		.addr = start,
		.numpages = size >> PAGE_SHIFT,
		.mask_set = set_mask,
		.mask_clr = clear_mask,
		.flags = CPA_REQ_NO_CHECK_ALIAS,
	};
	int ret;

	ret = split_kernel_leaf_mapping(start, start + size);
	if (WARN_ON_ONCE(ret))
		return ret;

	lazy_mmu_mode_enable();
	ret = change_page_attr(&cpa);
	lazy_mmu_mode_disable();

	return ret;
}

static int change_memory_common(unsigned long addr, int numpages,
				pgprot_t set_mask, pgprot_t clear_mask)
{
	struct cpa_data cpa = {
		.numpages = numpages,
		.mask_set = set_mask,
		.mask_clr = clear_mask,
	};
	unsigned long start = addr;
	unsigned long size = PAGE_SIZE * numpages;
	unsigned long end = start + size;
	struct vm_struct *area;
	int ret;

	if (!PAGE_ALIGNED(addr)) {
		start &= PAGE_MASK;
		end = start + size;
		WARN_ON_ONCE(1);
	}
	cpa.addr = start;

	/*
	 * Kernel VA mappings are always live, and splitting live section
	 * mappings into page mappings may cause TLB conflicts. This means
	 * we have to ensure that changing the permission bits of the range
	 * we are operating on does not result in such splitting.
	 *
	 * Let's restrict ourselves to mappings created by vmalloc (or vmap).
	 * Disallow VM_ALLOW_HUGE_VMAP mappings to guarantee that only page
	 * mappings are updated and splitting is never needed.
	 *
	 * So check whether the [addr, addr + size) interval is entirely
	 * covered by precisely one VM area that has the VM_ALLOC flag set.
	 */
	area = find_vm_area((void *)addr);
	if (!area ||
	    ((unsigned long)kasan_reset_tag((void *)end) >
	     (unsigned long)kasan_reset_tag(area->addr) + area->size) ||
	    ((area->flags & (VM_ALLOC | VM_ALLOW_HUGE_VMAP)) != VM_ALLOC))
		return -EINVAL;

	/*
	 * If we are manipulating read-only permissions, apply the same
	 * change to the linear mapping of the pages that back this VM area.
	 */
	if (rodata_full && (pgprot_val(set_mask) == PTE_RDONLY ||
			    pgprot_val(clear_mask) == PTE_RDONLY)) {
		unsigned long idx = ((unsigned long)kasan_reset_tag((void *)start) -
				     (unsigned long)kasan_reset_tag(area->addr))
				    >> PAGE_SHIFT;
		unsigned long alias;

		for (; numpages; idx++, numpages--) {
			alias = (unsigned long)page_address(area->pages[idx]);
			ret = split_kernel_leaf_mapping(alias,
							alias + PAGE_SIZE);
			if (WARN_ON_ONCE(ret))
				return ret;
		}
	}

	ret = split_kernel_leaf_mapping(start, end);
	if (WARN_ON_ONCE(ret))
		return ret;

	lazy_mmu_mode_enable();
	ret = change_page_attr(&cpa);
	lazy_mmu_mode_disable();

	return ret;
}

int set_memory_ro(unsigned long addr, int numpages)
{
	return change_memory_common(addr, numpages,
					__pgprot(PTE_RDONLY),
					__pgprot(PTE_WRITE));
}

int set_memory_rw(unsigned long addr, int numpages)
{
	return change_memory_common(addr, numpages,
					__pgprot(PTE_WRITE),
					__pgprot(PTE_RDONLY));
}

int set_memory_nx(unsigned long addr, int numpages)
{
	return change_memory_common(addr, numpages,
					__pgprot(PTE_PXN),
					__pgprot(PTE_MAYBE_GP));
}

int set_memory_x(unsigned long addr, int numpages)
{
	return change_memory_common(addr, numpages,
					__pgprot(PTE_MAYBE_GP),
					__pgprot(PTE_PXN));
}

static int __set_memory_valid(unsigned long addr, int numpages, int enable,
			      unsigned int flags)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.flags = flags | CPA_REQ_NO_CHECK_ALIAS,
	};
	int ret;

	if (enable) {
		cpa.mask_set = __pgprot(PTE_PRESENT_VALID_KERNEL);
		cpa.mask_clr = __pgprot(PTE_PRESENT_INVALID);
	} else {
		cpa.mask_set = __pgprot(PTE_PRESENT_INVALID);
		cpa.mask_clr = __pgprot(PTE_PRESENT_VALID_KERNEL);
	}

	ret = split_kernel_leaf_mapping(addr, addr + PAGE_SIZE * numpages);
	if (WARN_ON_ONCE(ret))
		return ret;

	lazy_mmu_mode_enable();
	ret = change_page_attr_noflush(&cpa);
	lazy_mmu_mode_disable();
	arch_cpa_flush(&cpa);

	return ret;
}

int set_memory_valid(unsigned long addr, int numpages, int enable)
{
	return __set_memory_valid(addr, numpages, enable, 0);
}

int set_memory_valid_atomic(unsigned long addr, int numpages, int enable)
{
	return __set_memory_valid(addr, numpages, enable, CPA_REQ_ATOMIC);
}

static int set_direct_map(struct page *page, unsigned int numpages,
			  pgprot_t set_mask, pgprot_t clear_mask)
{
	struct cpa_data cpa = {
		.addr = (unsigned long)page_address(page),
		.numpages = numpages,
		.mask_set = set_mask,
		.mask_clr = clear_mask,
		.flags = CPA_REQ_NO_CHECK_ALIAS,
	};
	int ret;

	if (!can_set_direct_map())
		return 0;

	ret = split_kernel_leaf_mapping(cpa.addr,
					cpa.addr + PAGE_SIZE * numpages);
	if (WARN_ON_ONCE(ret))
		return ret;

	lazy_mmu_mode_enable();
	ret = change_page_attr_noflush(&cpa);
	lazy_mmu_mode_disable();

	return ret;
}

int set_direct_map_invalid_noflush(struct page *page, unsigned int numpages)
{
	return set_direct_map(page, numpages, __pgprot(PTE_PRESENT_INVALID),
			      __pgprot(PTE_PRESENT_VALID_KERNEL));
}

int set_direct_map_default_noflush(struct page *page, unsigned int numpages)
{
	return set_direct_map(page, numpages,
			      __pgprot(PTE_PRESENT_VALID_KERNEL | PTE_WRITE),
			      __pgprot(PTE_PRESENT_INVALID | PTE_RDONLY));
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
	ret = __change_memory_common(addr, PAGE_SIZE * numpages,
				     __pgprot(set_prot | PTE_PRESENT_INVALID),
				     __pgprot(clear_prot | PTE_PRESENT_VALID_KERNEL));

	if (ret)
		return ret;

	if (encrypt)
		ret = rsi_set_memory_range_protected(start, end);
	else
		ret = rsi_set_memory_range_shared(start, end);

	if (ret)
		return ret;

	return __change_memory_common(addr, PAGE_SIZE * numpages,
				      __pgprot(PTE_PRESENT_VALID_KERNEL),
				      __pgprot(PTE_PRESENT_INVALID));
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
