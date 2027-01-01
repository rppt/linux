// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright IBM Corp. 2011
 * Author(s): Jan Glauber <jang@linux.vnet.ibm.com>
 */
#include <linux/cpufeature.h>
#include <linux/hugetlb.h>
#include <linux/pageattr.h>
#include <linux/proc_fs.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <asm/cacheflush.h>
#include <asm/facility.h>
#include <asm/pgalloc.h>
#include <asm/kfence.h>
#include <asm/page.h>
#include <asm/asm.h>
#include <asm/set_memory.h>

void __storage_key_init_range(unsigned long start, unsigned long end)
{
	unsigned long boundary, size;

	while (start < end) {
		if (cpu_has_edat1()) {
			/* set storage keys for a 1MB frame */
			size = 1UL << 20;
			boundary = (start + size) & ~(size - 1);
			if (boundary <= end) {
				do {
					start = sske_frame(start, PAGE_DEFAULT_KEY);
				} while (start < boundary);
				continue;
			}
		}
		page_set_storage_key(start, PAGE_DEFAULT_KEY, 1);
		start += PAGE_SIZE;
	}
}

#ifdef CONFIG_PROC_FS
atomic_long_t __bootdata_preserved(direct_pages_count[PG_DIRECT_MAP_MAX]);

void arch_report_meminfo(struct seq_file *m)
{
	cpa_report_meminfo(m, BIT(PAGE_SHIFT) | BIT(PMD_SHIFT) | BIT(PUD_SHIFT));
}
#endif /* CONFIG_PROC_FS */

unsigned long pgt_replace(unsigned long *entry, unsigned long new,
			  unsigned long addr, unsigned long dtt)
{
	unsigned long *table, mask, old;

	old = *entry;
	if (old == new)
		return old;
	if (cpu_has_edat2()) {
		mask = 0;
		switch (dtt) {
		case CRDTE_DTT_REGION1:
			mask = ~(PTRS_PER_PGD * sizeof(pgd_t) - 1);
			break;
		case CRDTE_DTT_REGION2:
			mask = ~(PTRS_PER_P4D * sizeof(p4d_t) - 1);
			break;
		case CRDTE_DTT_REGION3:
			mask = ~(PTRS_PER_PUD * sizeof(pud_t) - 1);
			break;
		case CRDTE_DTT_SEGMENT:
			mask = ~(PTRS_PER_PMD * sizeof(pmd_t) - 1);
			break;
		case CRDTE_DTT_PAGE:
			mask = ~(PTRS_PER_PTE * sizeof(pte_t) - 1);
			break;
		}
		table = (unsigned long *)((unsigned long)entry & mask);
		crdte(old, new, table, dtt, addr, get_lowcore()->kernel_asce.val);
	} else {
		cspg(entry, old, new);
	}
	return old;
}

static bool is_direct_map_addr(unsigned long addr)
{
	return addr >= __identity_base && addr - __identity_base < max_mappable;
}

/* Only the direct mapping is counted in the DirectMap lines */
static void update_direct_map_count(unsigned long addr, unsigned long size,
				    long count)
{
	if (is_direct_map_addr(addr))
		direct_map_count_update(size, count);
}

/* The bits of a large leaf that the core sees in the layout of a PTE */
#define LARGE_PROT_BITS	(_SEGMENT_ENTRY_PRESENT | _SEGMENT_ENTRY_INVALID | \
			 _SEGMENT_ENTRY_PROTECT | _SEGMENT_ENTRY_NOEXEC | \
			 _SEGMENT_ENTRY_SOFT_DIRTY | _SEGMENT_ENTRY_YOUNG | \
			 _SEGMENT_ENTRY_DIRTY | _SEGMENT_ENTRY_READ | \
			 _SEGMENT_ENTRY_WRITE)

/* Segment and region-third leaves have the same bits */
static unsigned long large_to_pte(unsigned long val)
{
	unsigned long prot = 0;

	if (val & _SEGMENT_ENTRY_PRESENT)
		prot |= _PAGE_PRESENT;
	if (val & _SEGMENT_ENTRY_INVALID)
		prot |= _PAGE_INVALID;
	if (val & _SEGMENT_ENTRY_PROTECT)
		prot |= _PAGE_PROTECT;
	if (val & _SEGMENT_ENTRY_NOEXEC)
		prot |= _PAGE_NOEXEC;
	if (val & _SEGMENT_ENTRY_SOFT_DIRTY)
		prot |= _PAGE_SOFT_DIRTY;
	if (val & _SEGMENT_ENTRY_YOUNG)
		prot |= _PAGE_YOUNG;
	if (val & _SEGMENT_ENTRY_DIRTY)
		prot |= _PAGE_DIRTY;
	if (val & _SEGMENT_ENTRY_READ)
		prot |= _PAGE_READ;
	if (val & _SEGMENT_ENTRY_WRITE)
		prot |= _PAGE_WRITE;

	return prot;
}

static unsigned long pte_to_large(unsigned long prot)
{
	unsigned long val = 0;

	if (prot & _PAGE_PRESENT)
		val |= _SEGMENT_ENTRY_PRESENT;
	if (prot & _PAGE_INVALID)
		val |= _SEGMENT_ENTRY_INVALID;
	if (prot & _PAGE_PROTECT)
		val |= _SEGMENT_ENTRY_PROTECT;
	if (prot & _PAGE_NOEXEC)
		val |= _SEGMENT_ENTRY_NOEXEC;
	if (prot & _PAGE_SOFT_DIRTY)
		val |= _SEGMENT_ENTRY_SOFT_DIRTY;
	if (prot & _PAGE_YOUNG)
		val |= _SEGMENT_ENTRY_YOUNG;
	if (prot & _PAGE_DIRTY)
		val |= _SEGMENT_ENTRY_DIRTY;
	if (prot & _PAGE_READ)
		val |= _SEGMENT_ENTRY_READ;
	if (prot & _PAGE_WRITE)
		val |= _SEGMENT_ENTRY_WRITE;

	return val;
}

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	unsigned long val = READ_ONCE(*(unsigned long *)leaf->kpte);

	switch (leaf->level) {
	case PGTABLE_LEVEL_PTE:
		leaf->pfn = pte_pfn(__pte(val));
		leaf->prot = __pgprot(val & ~PAGE_MASK);
		break;
	case PGTABLE_LEVEL_PMD:
		leaf->pfn = pmd_pfn(__pmd(val));
		leaf->prot = __pgprot(large_to_pte(val));
		break;
	default:
		leaf->pfn = pud_pfn(__pud(val));
		leaf->prot = __pgprot(large_to_pte(val));
		break;
	}
}

/* The replace helpers purge the TLB entries of what they replace */
void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	unsigned long val = READ_ONCE(*(unsigned long *)leaf->kpte);
	unsigned long large = pte_to_large(pgprot_val(prot));

	switch (leaf->level) {
	case PGTABLE_LEVEL_PTE:
		val = PFN_PHYS(leaf->pfn) | pgprot_val(prot);
		ptep_replace_kernel(leaf->kpte, __pte(val), leaf->addr);
		break;
	case PGTABLE_LEVEL_PMD:
		val = (val & ~LARGE_PROT_BITS) | large;
		pmdp_replace_kernel(leaf->kpte, __pmd(val), leaf->addr);
		break;
	default:
		val = (val & ~LARGE_PROT_BITS) | large;
		pudp_replace_kernel(leaf->kpte, __pud(val), leaf->addr);
		break;
	}
}

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
}

void *arch_cpa_alloc_pgtable(const struct cpa_leaf *leaf)
{
	if (leaf->level == PGTABLE_LEVEL_PMD)
		return vmem_pte_alloc();

	return vmem_crst_alloc(_SEGMENT_ENTRY_EMPTY);
}

void arch_cpa_free_pgtable(const struct cpa_leaf *leaf, void *table)
{
	if (leaf->level == PGTABLE_LEVEL_PMD)
		vmem_pte_free(table);
	else
		vmem_crst_free(table);
}

int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size)
{
	unsigned long prot = pgprot_val(leaf->prot);
	unsigned long pa = PFN_PHYS(leaf->pfn);
	unsigned long large, i;
	pmd_t *pmdp = table;
	pte_t *ptep = table;

	if (leaf->level == PGTABLE_LEVEL_PMD) {
		*size = PAGE_SIZE;
		for (i = 0; i < PTRS_PER_PTE; i++, pa += PAGE_SIZE)
			set_pte(ptep + i, __pte(pa | prot));
		pmdp_replace_kernel(leaf->kpte, __pmd(__pa(table) | _SEGMENT_ENTRY),
				    leaf->addr);
		return 0;
	}

	*size = PMD_SIZE;
	large = _SEGMENT_ENTRY_LARGE | pte_to_large(prot);
	for (i = 0; i < PTRS_PER_PMD; i++, pa += PMD_SIZE)
		set_pmd(pmdp + i, __pmd(pa | large));
	pudp_replace_kernel(leaf->kpte, __pud(__pa(table) | _REGION3_ENTRY),
			    leaf->addr);
	return 0;
}

/*
 * Memory hot-remove splits a region-third entry of the identity map that it
 * removes only in part, under vmem_mutex rather than in a request.
 */
int split_pud_page(pud_t *pudp, unsigned long addr)
{
	struct cpa_leaf leaf = {
		.kpte = pudp,
		.level = PGTABLE_LEVEL_PUD,
		.addr = addr,
		.size = PUD_SIZE,
	};
	unsigned long size;
	void *table;

	arch_cpa_decode_leaf(&leaf);
	table = arch_cpa_alloc_pgtable(&leaf);
	if (!table)
		return -ENOMEM;

	arch_cpa_split_leaf(&leaf, table, &size);
	update_direct_map_count(addr, PMD_SIZE, PTRS_PER_PMD);
	update_direct_map_count(addr, PUD_SIZE, -1);
	return 0;
}

#define PTE_COLLAPSE_BITS	(PAGE_MASK | _PAGE_PROTECT | _PAGE_NOEXEC | \
				 _PAGE_INVALID | _PAGE_KERNEL_4K)

#define PMD_COLLAPSE_BITS	(_SEGMENT_ENTRY_ORIGIN_LARGE | _SEGMENT_ENTRY_LARGE | \
				 _SEGMENT_ENTRY_PROTECT | _SEGMENT_ENTRY_NOEXEC | \
				 _SEGMENT_ENTRY_INVALID)

static bool collapse_pmd_page(pmd_t *pmdp, unsigned long addr)
{
	unsigned long first, expected, prot, pa;
	pmd_t old, new;
	pte_t *ptep;
	bool ro, nx;
	int i;

	if (!cpu_has_edat1())
		return false;
	ptep = pte_offset_kernel(pmdp, addr);
	first = pte_val(ptep_get(ptep)) & PTE_COLLAPSE_BITS;
	if (first & (_PAGE_INVALID | _PAGE_KERNEL_4K))
		return false;
	pa = first & PAGE_MASK;
	if (!IS_ALIGNED(pa, PMD_SIZE))
		return false;
	expected = first;
	for (i = 1, ptep++; i < PTRS_PER_PTE; i++, ptep++) {
		expected += PAGE_SIZE;
		if ((pte_val(ptep_get(ptep)) & PTE_COLLAPSE_BITS) != expected)
			return false;
	}
	ro = first & _PAGE_PROTECT;
	nx = first & _PAGE_NOEXEC;
	prot = pgprot_val(ro ? SEGMENT_KERNEL_RO : SEGMENT_KERNEL);
	if (!nx)
		prot &= ~_SEGMENT_ENTRY_NOEXEC;
	new = __pmd(pa | prot);
	old = pmdp_replace_kernel(pmdp, new, addr);
	vmem_pte_free((unsigned long *)pmd_deref(old));
	update_direct_map_count(addr, PAGE_SIZE, -PTRS_PER_PTE);
	update_direct_map_count(addr, PMD_SIZE, 1);
	return true;
}

static void collapse_pud_page(pud_t *pudp, unsigned long addr)
{
	unsigned long first, expected, prot, pa;
	pud_t old, new;
	pmd_t *pmdp;
	bool ro, nx;
	int i;

	if (!cpu_has_edat2())
		return;
	pmdp = pmd_offset(pudp, addr & PUD_MASK);
	first = pmd_val(pmdp_get(pmdp)) & PMD_COLLAPSE_BITS;
	if (!(first & _SEGMENT_ENTRY_LARGE) || (first & _SEGMENT_ENTRY_INVALID))
		return;
	pa = first & _SEGMENT_ENTRY_ORIGIN_LARGE;
	if (!IS_ALIGNED(pa, PUD_SIZE))
		return;
	expected = first;
	for (i = 1, pmdp++; i < PTRS_PER_PMD; i++, pmdp++) {
		expected += PMD_SIZE;
		if ((pmd_val(pmdp_get(pmdp)) & PMD_COLLAPSE_BITS) != expected)
			return;
	}
	ro = first & _SEGMENT_ENTRY_PROTECT;
	nx = first & _SEGMENT_ENTRY_NOEXEC;
	prot = pgprot_val(ro ? REGION3_KERNEL_RO : REGION3_KERNEL);
	if (!nx)
		prot &= ~_REGION_ENTRY_NOEXEC;
	new = __pud(pa | prot);
	old = pudp_replace_kernel(pudp, new, addr);
	vmem_crst_free((unsigned long *)pud_deref(old));
	update_direct_map_count(addr, PMD_SIZE, -PTRS_PER_PMD);
	update_direct_map_count(addr, PUD_SIZE, 1);
}

static void collapse_page_attr_one(unsigned long addr)
{
	pgd_t *pgdp;
	p4d_t *p4dp;
	pud_t *pudp;
	pmd_t *pmdp;
	pmd_t pmd;
	pud_t pud;

	addr &= PMD_MASK;
	pgdp = pgd_offset_k(addr);
	if (pgd_none(pgdp_get(pgdp)))
		return;
	p4dp = p4d_offset(pgdp, addr);
	if (p4d_none(p4dp_get(p4dp)))
		return;
	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	if (pud_none(pud) || pud_leaf(pud))
		return;
	pmdp = pmd_offset(pudp, addr);
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd))
		return;
	if (!pmd_leaf(pmd) && !collapse_pmd_page(pmdp, addr))
		return;
	collapse_pud_page(pudp, addr);
}

static void collapse_page_attr(unsigned long addr, unsigned long end)
{
	for (addr &= PMD_MASK; addr < end; addr += PMD_SIZE)
		collapse_page_attr_one(addr);
}

/* The page table dump walks with the mmap lock of init_mm */
void arch_cpa_collapse(struct cpa_data *cpa)
{
	unsigned long end = cpa->addr + cpa->numpages * PAGE_SIZE;

	scoped_guard(mmap_write_lock, &init_mm)
		collapse_page_attr(cpa->addr, end);
}

static const struct cpa_data cpa_ops[CPA_OP_NR] = {
	[CPA_OP_RO]	= { .mask_set = __pgprot(_PAGE_PROTECT),
			    .mask_clr = __pgprot(_PAGE_WRITE | _PAGE_DIRTY) },
	[CPA_OP_RW]	= { .mask_set = __pgprot(_PAGE_WRITE | _PAGE_DIRTY),
			    .mask_clr = __pgprot(_PAGE_PROTECT) },
	[CPA_OP_X]	= { .mask_clr = __pgprot(_PAGE_NOEXEC) },
	[CPA_OP_NX]	= { .mask_set = __pgprot(_PAGE_NOEXEC) },
	[CPA_OP_ROX]	= { .mask_set = __pgprot(_PAGE_PROTECT),
			    .mask_clr = __pgprot(_PAGE_WRITE | _PAGE_DIRTY |
						 _PAGE_NOEXEC),
			    .flags = CPA_REQ_COLLAPSE },
	[CPA_OP_INVALID] = { .mask_set = __pgprot(_PAGE_INVALID) },
	[CPA_OP_DEFAULT] = { .mask_set = __pgprot(__PAGE_KERNEL),
			     .mask_clr = __pgprot(~PAGE_MASK &
						  ~_PAGE_KERNEL_4K) },
};

int arch_cpa_prepare(struct cpa_data *cpa, enum cpa_op op)
{
	cpa_init_op(cpa, &cpa_ops[op]);

	/* _PAGE_NOEXEC needs the instruction-execution-protection facility */
	cpa->mask_set = __pgprot(pgprot_val(cpa->mask_set) & page_noexec_mask);
	cpa->mask_clr = __pgprot(pgprot_val(cpa->mask_clr) & page_noexec_mask);
	return 0;
}

static struct cpa_alias identity_map __ro_after_init;

/*
 * The identity map alias of memory mapped elsewhere follows its write
 * permission. Execute permission is not transferred to keep all allocated
 * pages within the identity map non-executable.
 */
static struct cpa_arch_info cpa_info __ro_after_init = {
	.aliases = &identity_map,
	.alias_bits = __pgprot(_PAGE_PROTECT | _PAGE_WRITE | _PAGE_DIRTY),
};

/* The decompressor counted the leaves of the identity map it created */
static void __init count_boot_leaves(void)
{
	if (!IS_ENABLED(CONFIG_PROC_FS))
		return;

	direct_map_count_update(PAGE_SIZE,
		atomic_long_read(&direct_pages_count[PG_DIRECT_MAP_4K]));
	direct_map_count_update(PMD_SIZE,
		atomic_long_read(&direct_pages_count[PG_DIRECT_MAP_1M]));
	direct_map_count_update(PUD_SIZE,
		atomic_long_read(&direct_pages_count[PG_DIRECT_MAP_2G]));
}

/* paging_init() calls it, vmem_map_init() makes the first requests */
const struct cpa_arch_info * __init arch_cpa_setup(void)
{
	identity_map.addr = __identity_base;
	identity_map.nr_pages = ident_map_size >> PAGE_SHIFT;
	cpa_info.nr_aliases = 1;

	count_boot_leaves();
	return &cpa_info;
}

int set_memory_4k(unsigned long addr, int numpages)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.mask_set = __pgprot(_PAGE_KERNEL_4K),
		.flags = CPA_REQ_SPLIT | CPA_REQ_NO_CHECK_ALIAS,
	};

	return change_page_attr(&cpa);
}

bool kernel_page_present(struct page *page)
{
	unsigned long addr;
	unsigned int cc;

	addr = (unsigned long)page_address(page);
	asm volatile(
		"	lra	%[addr],0(%[addr])\n"
		CC_IPM(cc)
		: CC_OUT(cc, cc), [addr] "+a" (addr)
		:
		: CC_CLOBBER);
	return CC_TRANSFORM(cc) == 0;
}

#if defined(CONFIG_DEBUG_PAGEALLOC) || defined(CONFIG_KFENCE)

static void ipte_range(pte_t *pte, unsigned long address, int nr)
{
	int i;

	if (test_facility(13)) {
		__ptep_ipte_range(address, nr - 1, pte, IPTE_GLOBAL);
		return;
	}
	for (i = 0; i < nr; i++) {
		__ptep_ipte(address, pte, 0, 0, IPTE_GLOBAL);
		address += PAGE_SIZE;
		pte++;
	}
}

void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	unsigned long address;
	pte_t *ptep, pte;
	int nr, i, j;

	for (i = 0; i < numpages;) {
		address = (unsigned long)page_to_virt(page + i);
		ptep = virt_to_kpte(address);
		nr = (unsigned long)ptep >> ilog2(sizeof(long));
		nr = PTRS_PER_PTE - (nr & (PTRS_PER_PTE - 1));
		nr = min(numpages - i, nr);
		if (enable) {
			for (j = 0; j < nr; j++) {
				pte = ptep_get(ptep);
				pte = clear_pte_bit(pte, __pgprot(_PAGE_INVALID));
				set_pte(ptep, pte);
				address += PAGE_SIZE;
				ptep++;
			}
		} else {
			ipte_range(ptep, address, nr);
		}
		i += nr;
	}
}

#endif /* CONFIG_DEBUG_PAGEALLOC */
