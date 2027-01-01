// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright 2002 Andi Kleen, SuSE Labs.
 * Thanks to Ben LaHaise for precious feedback.
 */
#include <linux/highmem.h>
#include <linux/memblock.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/interrupt.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>
#include <linux/debugfs.h>
#include <linux/pfn.h>
#include <linux/percpu.h>
#include <linux/gfp.h>
#include <linux/pci.h>
#include <linux/vmalloc.h>
#include <linux/libnvdimm.h>
#include <linux/vmstat.h>
#include <linux/kernel.h>
#include <linux/cc_platform.h>
#include <linux/set_memory.h>
#include <linux/memregion.h>
#include <linux/cleanup.h>
#include <linux/pageattr.h>

#include <asm/e820/api.h>
#include <asm/processor.h>
#include <asm/tlbflush.h>
#include <asm/sections.h>
#include <asm/setup.h>
#include <linux/uaccess.h>
#include <asm/pgalloc.h>
#include <asm/proto.h>
#include <asm/memtype.h>

#include "../mm_internal.h"

enum cpa_warn {
	CPA_PROTECT,
	CPA_DETECT,
};

static const int cpa_warn_level = CPA_PROTECT;

#define CPA_NO_CHECK_ALIAS	0x08 /* Do not search for aliases */

static inline pgprot_t cachemode2pgprot(enum page_cache_mode pcm)
{
	return __pgprot(cachemode2protval(pcm));
}

void update_page_count(int level, unsigned long pages)
{
	direct_map_count_update(page_level_size(level), pages);
}

static void collapse_page_count(int level)
{
	direct_map_count_update(page_level_size(level), 1);
	direct_map_count_update(page_level_size(level - 1), -PTRS_PER_PTE);
	if (system_state == SYSTEM_RUNNING) {
		if (level == PG_LEVEL_2M)
			count_vm_event(DIRECT_MAP_LEVEL2_COLLAPSE);
		else if (level == PG_LEVEL_1G)
			count_vm_event(DIRECT_MAP_LEVEL3_COLLAPSE);
	}
}

static inline int
within(unsigned long addr, unsigned long start, unsigned long end)
{
	return addr >= start && addr < end;
}

#ifdef CONFIG_X86_64

/*
 * The kernel image is mapped into two places in the virtual address space
 * (addresses without KASLR, of course):
 *
 * 1. The kernel direct map (0xffff880000000000)
 * 2. The "high kernel map" (0xffffffff81000000)
 *
 * We actually execute out of #2. If we get the address of a kernel symbol, it
 * points to #2, but almost all physical-to-virtual translations point to #1.
 *
 * This is so that we can have both a directmap of all physical memory *and*
 * take full advantage of the limited (s32) immediate addressing range (2G)
 * of x86_64.
 *
 * See Documentation/arch/x86/x86_64/mm.rst for more detail.
 */

static inline unsigned long highmap_start_pfn(void)
{
	return __pa_symbol(_text) >> PAGE_SHIFT;
}

static inline unsigned long highmap_end_pfn(void)
{
	/* Do not reference physical address outside the kernel. */
	return __pa_symbol(roundup(_brk_end, PMD_SIZE) - 1) >> PAGE_SHIFT;
}

#endif

/*
 * See set_mce_nospec().
 *
 * Machine check recovery code needs to change cache mode of poisoned pages to
 * UC to avoid speculative access logging another error. But passing the
 * address of the 1:1 mapping to set_memory_uc() is a fine way to encourage a
 * speculative access. So we cheat and flip the top bit of the address. This
 * works fine for the code that updates the page tables. But at the end of the
 * process we need to flush the TLB and cache and the non-canonical address
 * causes a #GP fault when used by the INVLPG and CLFLUSH instructions.
 *
 * But in the common case we already have a canonical address. This code
 * will fix the top bit if needed and is a no-op otherwise.
 */
static inline unsigned long fix_addr(unsigned long addr)
{
#ifdef CONFIG_X86_64
	return (long)(addr << 1) >> 1;
#else
	return addr;
#endif
}

/*
 * Flushing functions
 */

static void clflush_cache_range_opt(void *vaddr, unsigned int size)
{
	const unsigned long clflush_size = boot_cpu_data.x86_clflush_size;
	void *p = (void *)((unsigned long)vaddr & ~(clflush_size - 1));
	void *vend = vaddr + size;

	if (p >= vend)
		return;

	for (; p < vend; p += clflush_size)
		clflushopt(p);
}

/**
 * clflush_cache_range - flush a cache range with clflush
 * @vaddr:	virtual start address
 * @size:	number of bytes to flush
 *
 * CLFLUSHOPT is an unordered instruction which needs fencing with MFENCE or
 * SFENCE to avoid ordering issues.
 */
void clflush_cache_range(void *vaddr, unsigned int size)
{
	mb();
	clflush_cache_range_opt(vaddr, size);
	mb();
}
EXPORT_SYMBOL_GPL(clflush_cache_range);

#ifdef CONFIG_ARCH_HAS_PMEM_API
void arch_invalidate_pmem(void *addr, size_t size)
{
	clflush_cache_range(addr, size);
}
EXPORT_SYMBOL_GPL(arch_invalidate_pmem);
#endif

#ifdef CONFIG_ARCH_HAS_CPU_CACHE_INVALIDATE_MEMREGION
bool cpu_cache_has_invalidate_memregion(void)
{
	return !cpu_feature_enabled(X86_FEATURE_HYPERVISOR);
}
EXPORT_SYMBOL_NS_GPL(cpu_cache_has_invalidate_memregion, "DEVMEM");

int cpu_cache_invalidate_memregion(phys_addr_t start, size_t len)
{
	if (WARN_ON_ONCE(!cpu_cache_has_invalidate_memregion()))
		return -ENXIO;
	wbinvd_on_all_cpus();
	return 0;
}
EXPORT_SYMBOL_NS_GPL(cpu_cache_invalidate_memregion, "DEVMEM");
#endif

static void __cpa_flush_all(void *arg)
{
	unsigned long cache = (unsigned long)arg;

	/*
	 * Flush all to work around Errata in early athlons regarding
	 * large page flushing.
	 */
	__flush_tlb_all();

	if (cache && boot_cpu_data.x86 >= 4)
		wbinvd();
}

static void cpa_flush_all(unsigned long cache)
{
	BUG_ON(irqs_disabled() && !early_boot_irqs_disabled);

	on_each_cpu(__cpa_flush_all, (void *) cache, 1);
}

/* The pages to flush: @numpages pages from @addr, or those in @pages */
struct cpa_flush_req {
	unsigned long	addr;
	struct page	**pages;
	unsigned long	numpages;
	bool		flush_all;
};

/* 0 for a highmem page in @pages, which has no permanent mapping */
static unsigned long cpa_flush_addr(struct cpa_flush_req *req, unsigned int i)
{
	if (!req->pages)
		return req->addr + i * PAGE_SIZE;
	if (PageHighMem(req->pages[i]))
		return 0;

	return (unsigned long)page_address(req->pages[i]);
}

static void __cpa_flush_tlb(void *data)
{
	struct cpa_flush_req *req = data;
	unsigned long addr;
	unsigned int i;

	for (i = 0; i < req->numpages; i++) {
		addr = cpa_flush_addr(req, i);
		if (addr)
			flush_tlb_one_kernel(fix_addr(addr));
	}
}

static int collapse_large_pages(unsigned long addr, struct list_head *pgtables);

static void __cpa_collapse_large_pages(unsigned long start, unsigned long end)
{
	struct ptdesc *ptdesc, *tmp;
	LIST_HEAD(pgtables);
	unsigned long addr;
	int collapsed = 0;

	for (addr = start & PMD_MASK; addr < end; addr += PMD_SIZE)
		collapsed += collapse_large_pages(addr, &pgtables);

	if (!collapsed)
		return;

	flush_tlb_all();

	list_for_each_entry_safe(ptdesc, tmp, &pgtables, pt_list) {
		list_del(&ptdesc->pt_list);
		pagetable_free(ptdesc);
	}
}

void arch_cpa_collapse(struct cpa_data *cpa)
{
	unsigned long end = cpa->addr + cpa->numpages * PAGE_SIZE;

	/*
	 * Take the mmap write lock on init_mm to avoid a use-after-free if
	 * raced by ptdump (which takes its own write lock on init_mm).
	 */
	scoped_guard(mmap_write_lock, &init_mm)
		__cpa_collapse_large_pages(cpa->addr, end);
}

static void __cpa_flush(struct cpa_flush_req *req, int cache)
{
	unsigned int i;

	BUG_ON(irqs_disabled() && !early_boot_irqs_disabled);

	if (cache && !cpu_feature_enabled(X86_FEATURE_CLFLUSH)) {
		cpa_flush_all(cache);
		return;
	}

	if (req->flush_all || req->numpages > tlb_single_page_flush_ceiling)
		flush_tlb_all();
	else
		on_each_cpu(__cpa_flush_tlb, req, 1);

	if (!cache)
		return;

	mb();
	for (i = 0; i < req->numpages; i++) {
		unsigned long addr = cpa_flush_addr(req, i);
		unsigned int level;
		pte_t *pte;

		if (!addr)
			continue;

		pte = lookup_address(addr, &level);

		/*
		 * Only flush present addresses:
		 */
		if (pte && (pte_val(*pte) & _PAGE_PRESENT))
			clflush_cache_range_opt((void *)fix_addr(addr), PAGE_SIZE);
	}
	mb();
}

static void cpa_flush(struct cpa_data *cpa, bool flush_all, int cache)
{
	struct cpa_flush_req req = {
		.addr = cpa->addr,
		.numpages = cpa->numpages,
		.flush_all = flush_all,
	};

	__cpa_flush(&req, cache);
}

static bool overlaps(unsigned long r1_start, unsigned long r1_end,
		     unsigned long r2_start, unsigned long r2_end)
{
	return (r1_start <= r2_end && r1_end >= r2_start) ||
		(r2_start <= r1_end && r2_end >= r1_start);
}

#ifdef CONFIG_PCI_BIOS
/*
 * The BIOS area between 640k and 1Mb needs to be executable for PCI BIOS
 * based config access (CONFIG_PCI_GOBIOS) support.
 */
#define BIOS_PFN	PFN_DOWN(BIOS_BEGIN)
#define BIOS_PFN_END	PFN_DOWN(BIOS_END - 1)

static pgprotval_t protect_pci_bios(unsigned long spfn, unsigned long epfn)
{
	if (pcibios_enabled && overlaps(spfn, epfn, BIOS_PFN, BIOS_PFN_END))
		return _PAGE_NX;
	return 0;
}
#else
static pgprotval_t protect_pci_bios(unsigned long spfn, unsigned long epfn)
{
	return 0;
}
#endif

/*
 * The .rodata section needs to be read-only. Using the pfn catches all
 * aliases.  This also includes __ro_after_init, so do not enforce until
 * kernel_set_to_readonly is true.
 */
static pgprotval_t protect_rodata(unsigned long spfn, unsigned long epfn)
{
	unsigned long epfn_ro, spfn_ro = PFN_DOWN(__pa_symbol(__start_rodata));

	/*
	 * Note: __end_rodata is at page aligned and not inclusive, so
	 * subtract 1 to get the last enforced PFN in the rodata area.
	 */
	epfn_ro = PFN_DOWN(__pa_symbol(__end_rodata)) - 1;

	if (kernel_set_to_readonly && overlaps(spfn, epfn, spfn_ro, epfn_ro))
		return _PAGE_RW;
	return 0;
}

/*
 * Protect kernel text against becoming non executable by forbidding
 * _PAGE_NX.  This protects only the high kernel mapping (_text -> _etext)
 * out of which the kernel actually executes.  Do not protect the low
 * mapping.
 *
 * This does not cover __inittext since that is gone after boot.
 */
static pgprotval_t protect_kernel_text(unsigned long start, unsigned long end)
{
	unsigned long t_end = (unsigned long)_etext - 1;
	unsigned long t_start = (unsigned long)_text;

	if (overlaps(start, end, t_start, t_end))
		return _PAGE_NX;
	return 0;
}

#if defined(CONFIG_X86_64)
/*
 * Once the kernel maps the text as RO (kernel_set_to_readonly is set),
 * kernel text mappings for the large page aligned text, rodata sections
 * will be always read-only. For the kernel identity mappings covering the
 * holes caused by this alignment can be anything that user asks.
 *
 * This will preserve the large page mappings for kernel text/data at no
 * extra cost.
 */
static pgprotval_t protect_kernel_text_ro(unsigned long start,
					  unsigned long end)
{
	unsigned long t_end = (unsigned long)__end_rodata_hpage_align - 1;
	unsigned long t_start = (unsigned long)_text;
	unsigned int level;

	if (!kernel_set_to_readonly || !overlaps(start, end, t_start, t_end))
		return 0;
	/*
	 * Don't enforce the !RW mapping for the kernel text mapping, if
	 * the current mapping is already using small page mapping.  No
	 * need to work hard to preserve large page mappings in this case.
	 *
	 * This also fixes the Linux Xen paravirt guest boot failure caused
	 * by unexpected read-only mappings for kernel identity
	 * mappings. In this paravirt guest case, the kernel text mapping
	 * and the kernel identity mapping share the same page-table pages,
	 * so the protections for kernel text and identity mappings have to
	 * be the same.
	 */
	if (lookup_address(start, &level) && (level != PG_LEVEL_4K))
		return _PAGE_RW;
	return 0;
}
#else
static pgprotval_t protect_kernel_text_ro(unsigned long start,
					  unsigned long end)
{
	return 0;
}
#endif

static inline bool conflicts(pgprot_t prot, pgprotval_t val)
{
	return (pgprot_val(prot) & ~val) != pgprot_val(prot);
}

static inline void check_conflict(int warnlvl, pgprot_t prot, pgprotval_t val,
				  unsigned long start, unsigned long end,
				  unsigned long pfn, const char *txt)
{
	static const char *lvltxt[] = {
		[CPA_PROTECT]	= "protect",
		[CPA_DETECT]	= "detect",
	};

	if (warnlvl > cpa_warn_level || !conflicts(prot, val))
		return;

	pr_warn("CPA %8s %10s: 0x%016lx - 0x%016lx PFN %lx req %016llx prevent %016llx\n",
		lvltxt[warnlvl], txt, start, end, pfn, (unsigned long long)pgprot_val(prot),
		(unsigned long long)val);
}

/*
 * Certain areas of memory on x86 require very specific protection flags,
 * for example the BIOS area or kernel text. Callers don't always get this
 * right (again, ioremap() on BIOS memory is not uncommon) so this function
 * checks and fixes these known static required protection bits.
 */
static inline pgprot_t static_protections(pgprot_t prot, unsigned long start,
					  unsigned long pfn, unsigned long npg,
					  unsigned long lpsize, int warnlvl)
{
	pgprotval_t forbidden, res;
	unsigned long end;

	/*
	 * There is no point in checking RW/NX conflicts when the requested
	 * mapping is setting the page !PRESENT.
	 */
	if (!(pgprot_val(prot) & _PAGE_PRESENT))
		return prot;

	/* Operate on the virtual address */
	end = start + npg * PAGE_SIZE - 1;

	res = protect_kernel_text(start, end);
	check_conflict(warnlvl, prot, res, start, end, pfn, "Text NX");
	forbidden = res;

	/*
	 * Special case to preserve a large page. If the change spawns the
	 * full large page mapping then there is no point to split it
	 * up. Happens with ftrace and is going to be removed once ftrace
	 * switched to text_poke().
	 */
	if (lpsize != (npg * PAGE_SIZE) || (start & (lpsize - 1))) {
		res = protect_kernel_text_ro(start, end);
		check_conflict(warnlvl, prot, res, start, end, pfn, "Text RO");
		forbidden |= res;
	}

	/* Check the PFN directly */
	res = protect_pci_bios(pfn, pfn + npg - 1);
	check_conflict(warnlvl, prot, res, start, end, pfn, "PCIBIOS NX");
	forbidden |= res;

	res = protect_rodata(pfn, pfn + npg - 1);
	check_conflict(warnlvl, prot, res, start, end, pfn, "Rodata RO");
	forbidden |= res;

	return __pgprot(pgprot_val(prot) & ~forbidden);
}

/*
 * Validate strict W^X semantics.
 */
static inline pgprot_t verify_rwx(pgprot_t old, pgprot_t new, unsigned long start,
				  unsigned long pfn, unsigned long npg)
{
	unsigned int level;
	unsigned long end;
	bool nx, rw;
	pgd_t *pgd;

	/*
	 * 32-bit has some unfixable W+X issues, like EFI code
	 * and writeable data being in the same page.  Disable
	 * detection and enforcement there.
	 */
	if (IS_ENABLED(CONFIG_X86_32))
		return new;

	/* Only verify when NX is supported: */
	if (!(__supported_pte_mask & _PAGE_NX))
		return new;

	if (!((pgprot_val(old) ^ pgprot_val(new)) & (_PAGE_RW | _PAGE_NX)))
		return new;

	if ((pgprot_val(new) & (_PAGE_RW | _PAGE_NX)) != _PAGE_RW)
		return new;

	/*
	 * Only a mapping about to become W+X pays for the second walk that
	 * collects the effective NX and RW bits of the upper levels.
	 */
	pgd = pgd_offset_k(start);
	lookup_address_in_pgd_attr(pgd, start, &level, &nx, &rw);

	/* Non-leaf translation entries can disable writing or execution. */
	if (!rw || nx)
		return new;

	/* The kernel text itself is RWX until mark_rodata_ro() */
	if (!kernel_set_to_readonly)
		return new;

	end = start + npg * PAGE_SIZE - 1;

	WARN_ONCE(1, "CPA detected W^X violation: %016llx -> %016llx range: 0x%016lx - 0x%016lx PFN %lx\n",
		  (unsigned long long)pgprot_val(old),
		  (unsigned long long)pgprot_val(new),
		  start, end, pfn);

	/*
	 * For now, allow all permission change attempts by returning the
	 * attempted permissions.  This can 'return old' to actively
	 * refuse the permission change at a later time.
	 */
	return new;
}

/*
 * Setting a feature the CPU doesn't support, like NX, does nothing, and
 * clearing it is OK.
 */
static void cpa_supported_masks(struct cpa_data *cpa)
{
	pgprot_val(cpa->mask_set) &= __supported_pte_mask;
	pgprot_val(cpa->mask_clr) &= __supported_pte_mask;
}

/*
 * The static protections of @leaf, checked for W^X. A large leaf is split
 * when they conflict with the request, see the core. There used to be a 4k
 * wise evaluation trying really hard to preserve the large pages, but
 * experimentation has shown, that this does not help at all.
 */
pgprot_t arch_cpa_new_prot(const struct cpa_data *cpa,
			   const struct cpa_leaf *leaf)
{
	unsigned long numpages = leaf->size >> PAGE_SHIFT;
	pgprot_t prot = cpa_req_prot(cpa, leaf);

	/* Hand in lpsize = 0 to enforce the protection mechanism */
	if (leaf->level == PGTABLE_LEVEL_PTE)
		prot = static_protections(prot, leaf->addr, leaf->pfn, 1, 0,
					  CPA_PROTECT);
	else
		prot = static_protections(prot, leaf->addr, leaf->pfn,
					  numpages, leaf->size, CPA_DETECT);

	return verify_rwx(leaf->prot, prot, leaf->addr, leaf->pfn, numpages);
}

/*
 * Lookup the page table entry for a virtual address in a specific pgd.
 * Return a pointer to the entry (or NULL if the entry does not exist),
 * the level of the entry, and the effective NX and RW bits of all
 * page table levels.
 */
pte_t *lookup_address_in_pgd_attr(pgd_t *pgd, unsigned long address,
				  unsigned int *level, bool *nx, bool *rw)
{
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	*level = PG_LEVEL_256T;
	*nx = false;
	*rw = true;

	if (pgd_none(*pgd))
		return NULL;

	*level = PG_LEVEL_512G;
	*nx |= pgd_flags(*pgd) & _PAGE_NX;
	*rw &= !!(pgd_flags(*pgd) & _PAGE_RW);

	p4d = p4d_offset(pgd, address);
	if (p4d_none(*p4d))
		return NULL;

	if (p4d_leaf(*p4d) || !p4d_present(*p4d))
		return (pte_t *)p4d;

	*level = PG_LEVEL_1G;
	*nx |= p4d_flags(*p4d) & _PAGE_NX;
	*rw &= !!(p4d_flags(*p4d) & _PAGE_RW);

	pud = pud_offset(p4d, address);
	if (pud_none(*pud))
		return NULL;

	if (pud_leaf(*pud) || !pud_present(*pud))
		return (pte_t *)pud;

	*level = PG_LEVEL_2M;
	*nx |= pud_flags(*pud) & _PAGE_NX;
	*rw &= !!(pud_flags(*pud) & _PAGE_RW);

	pmd = pmd_offset(pud, address);
	if (pmd_none(*pmd))
		return NULL;

	if (pmd_leaf(*pmd) || !pmd_present(*pmd))
		return (pte_t *)pmd;

	*level = PG_LEVEL_4K;
	*nx |= pmd_flags(*pmd) & _PAGE_NX;
	*rw &= !!(pmd_flags(*pmd) & _PAGE_RW);

	return pte_offset_kernel(pmd, address);
}

/*
 * Lookup the page table entry for a virtual address in a specific pgd.
 * Return a pointer to the entry and the level of the mapping.
 */
pte_t *lookup_address_in_pgd(pgd_t *pgd, unsigned long address,
			     unsigned int *level)
{
	bool nx, rw;

	return lookup_address_in_pgd_attr(pgd, address, level, &nx, &rw);
}

/*
 * Lookup the page table entry for a virtual address. Return a pointer
 * to the entry and the level of the mapping.
 *
 * Note: the function returns p4d, pud or pmd either when the entry is marked
 * large or when the present bit is not set. Otherwise it returns NULL.
 */
pte_t *lookup_address(unsigned long address, unsigned int *level)
{
	return lookup_address_in_pgd(pgd_offset_k(address), address, level);
}
EXPORT_SYMBOL_GPL(lookup_address);

/*
 * Lookup the PMD entry for a virtual address. Return a pointer to the entry
 * or NULL if not present.
 */
pmd_t *lookup_pmd_address(unsigned long address)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;

	pgd = pgd_offset_k(address);
	if (pgd_none(*pgd))
		return NULL;

	p4d = p4d_offset(pgd, address);
	if (p4d_none(*p4d) || p4d_leaf(*p4d) || !p4d_present(*p4d))
		return NULL;

	pud = pud_offset(p4d, address);
	if (pud_none(*pud) || pud_leaf(*pud) || !pud_present(*pud))
		return NULL;

	return pmd_offset(pud, address);
}

/*
 * This is necessary because __pa() does not work on some
 * kinds of memory, like vmalloc() or the alloc_remap()
 * areas on 32-bit NUMA systems.  The percpu areas can
 * end up in this kind of memory, for instance.
 *
 * Note that as long as the PTEs are well-formed with correct PFNs, this
 * works without checking the PRESENT bit in the leaf PTE.  This is unlike
 * the similar vmalloc_to_page() and derivatives.  Callers may depend on
 * this behavior.
 *
 * This could be optimized, but it is only used in paths that are not perf
 * sensitive, and keeping it unoptimized should increase the testing coverage
 * for the more obscure platforms.
 */
phys_addr_t slow_virt_to_phys(void *__virt_addr)
{
	unsigned long virt_addr = (unsigned long)__virt_addr;
	phys_addr_t phys_addr;
	unsigned long offset;
	enum pg_level level;
	pte_t *pte;

	pte = lookup_address(virt_addr, &level);
	BUG_ON(!pte);

	/*
	 * pXX_pfn() returns unsigned long, which must be cast to phys_addr_t
	 * before being left-shifted PAGE_SHIFT bits -- this trick is to
	 * make 32-PAE kernel work correctly.
	 */
	switch (level) {
	case PG_LEVEL_1G:
		phys_addr = (phys_addr_t)pud_pfn(*(pud_t *)pte) << PAGE_SHIFT;
		offset = virt_addr & ~PUD_MASK;
		break;
	case PG_LEVEL_2M:
		phys_addr = (phys_addr_t)pmd_pfn(*(pmd_t *)pte) << PAGE_SHIFT;
		offset = virt_addr & ~PMD_MASK;
		break;
	default:
		phys_addr = (phys_addr_t)pte_pfn(*pte) << PAGE_SHIFT;
		offset = virt_addr & ~PAGE_MASK;
	}

	return (phys_addr_t)(phys_addr | offset);
}
EXPORT_SYMBOL_GPL(slow_virt_to_phys);

/*
 * Set the new pmd in all the pgds we know about:
 */
static void __set_pmd_pte(pte_t *kpte, unsigned long address, pte_t pte)
{
	/* change init_mm */
	set_pte_atomic(kpte, pte);

	if (IS_ENABLED(CONFIG_X86_32)) {
		struct ptdesc *ptdesc;

		list_for_each_entry(ptdesc, &pgd_list, pt_list) {
			pgd_t *pgd;
			p4d_t *p4d;
			pud_t *pud;
			pmd_t *pmd;

			pgd = (pgd_t *)ptdesc_address(ptdesc) + pgd_index(address);
			p4d = p4d_offset(pgd, address);
			pud = pud_offset(p4d, address);
			pmd = pmd_offset(pud, address);
			set_pte_atomic((pte_t *)pmd, pte);
		}
	}
}

/* The core keeps a leaf's prot in the 4K format */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pmd_t pmd;
	pud_t pud;
	pte_t pte;

	switch (leaf->level) {
	case PGTABLE_LEVEL_PTE:
		pte = *(pte_t *)leaf->kpte;
		leaf->pfn = pte_pfn(pte);
		leaf->prot = pte_pgprot(pte);
		break;
	case PGTABLE_LEVEL_PMD:
		pmd = *(pmd_t *)leaf->kpte;
		leaf->pfn = pmd_pfn(pmd);
		leaf->prot = pgprot_large_2_4k(pmd_pgprot(pmd));
		break;
	case PGTABLE_LEVEL_PUD:
		pud = *(pud_t *)leaf->kpte;
		leaf->pfn = pud_pfn(pud);
		leaf->prot = pgprot_large_2_4k(pud_pgprot(pud));
		break;
	default:
		WARN_ON_ONCE(1);
	}
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	pte_t pte;

	if (leaf->level == PGTABLE_LEVEL_PTE) {
		pte = pfn_pte(leaf->pfn, pgprot_clear_protnone_bits(prot));
		set_pte_atomic(leaf->kpte, pte);
		return;
	}

	pte = pfn_pte(leaf->pfn, pgprot_4k_2_large(prot));
	scoped_guard(spinlock, &pgd_lock)
		__set_pmd_pte(leaf->kpte, leaf->addr, pte);
}

/* Before the page allocator runs, the tables come from memblock */
void *arch_cpa_alloc_pgtable(const struct cpa_leaf *leaf)
{
	if (!after_bootmem)
		return alloc_low_page();
	if (leaf->level == PGTABLE_LEVEL_PMD)
		return pte_alloc_one_kernel(&init_mm);

	return pmd_alloc_one(&init_mm, leaf->addr);
}

void arch_cpa_free_pgtable(const struct cpa_leaf *leaf, void *table)
{
	if (leaf->level == PGTABLE_LEVEL_PMD)
		pte_free_kernel(&init_mm, table);
	else
		pmd_free(&init_mm, table);
}

bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf)
{
	return leaf->level == PGTABLE_LEVEL_PMD ||
	       leaf->level == PGTABLE_LEVEL_PUD;
}

int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size)
{
	struct page *base = virt_to_page(table);
	unsigned long pfn = leaf->pfn;
	unsigned long pfninc;
	pte_t *pbase = table;
	pgprot_t prot;
	unsigned int i;

	*size = pgtable_level_size(leaf->level + 1);
	pfninc = *size >> PAGE_SHIFT;

	if (leaf->level == PGTABLE_LEVEL_PMD) {
		paravirt_alloc_pte(&init_mm, page_to_pfn(base));
		prot = pgprot_clear_protnone_bits(leaf->prot);
	} else {
		paravirt_alloc_pmd(&init_mm, page_to_pfn(base));
		prot = pgprot_4k_2_large(leaf->prot);
	}

	for (i = 0; i < PTRS_PER_PTE; i++, pfn += pfninc)
		set_pte(pbase + i, pfn_pte(pfn, prot));

	/*
	 * Install the new, split up pagetable.
	 *
	 * We use the standard kernel pagetable protections for the new
	 * pagetable protections, the actual ptes set above control the
	 * primary protection behavior:
	 */
	scoped_guard(spinlock, &pgd_lock)
		__set_pmd_pte(leaf->kpte, leaf->addr,
			      mk_pte(base, __pgprot(_KERNPG_TABLE)));

	return 0;
}

/*
 * Do a global flush tlb after splitting the large pages and before we do the
 * actual change page attribute in the PTEs.
 *
 * Without this, we violate the TLB application note, that says:
 * "The TLBs may contain both ordinary and large-page
 *  translations for a 4-KByte range of linear addresses. This
 *  may occur if software modifies the paging structures so that
 *  the page size used for the address range changes. If the two
 *  translations differ with respect to page frame or attributes
 *  (e.g., permissions), processor behavior is undefined and may
 *  be implementation-specific."
 *
 * The core holds its cpa_lock, so no other CPU changes the attributes of
 * the split ranges meanwhile.
 */
void arch_cpa_flush_split(void)
{
	flush_tlb_all();
}

static int collapse_pmd_page(pmd_t *pmd, unsigned long addr,
			     struct list_head *pgtables)
{
	pmd_t _pmd, old_pmd;
	pte_t *pte, first;
	unsigned long pfn;
	pgprot_t pgprot;
	int i = 0;

	if (!cpu_feature_enabled(X86_FEATURE_PSE))
		return 0;

	addr &= PMD_MASK;
	pte = pte_offset_kernel(pmd, addr);
	first = *pte;
	pfn = pte_pfn(first);

	/* Make sure alignment is suitable */
	if (PFN_PHYS(pfn) & ~PMD_MASK)
		return 0;

	/* The page is 4k intentionally */
	if (pte_flags(first) & _PAGE_KERNEL_4K)
		return 0;

	/* Check that the rest of PTEs are compatible with the first one */
	for (i = 1, pte++; i < PTRS_PER_PTE; i++, pte++) {
		pte_t entry = *pte;

		if (!pte_present(entry))
			return 0;
		if (pte_flags(entry) != pte_flags(first))
			return 0;
		if (pte_pfn(entry) != pte_pfn(first) + i)
			return 0;
	}

	old_pmd = *pmd;

	/* Success: set up a large page */
	pgprot = pgprot_4k_2_large(pte_pgprot(first));
	_pmd = pfn_pmd(pfn, pgprot);
	set_pmd(pmd, _pmd);

	/* Queue the page table to be freed after TLB flush */
	list_add(&page_ptdesc(pmd_page(old_pmd))->pt_list, pgtables);

	if (IS_ENABLED(CONFIG_X86_32)) {
		struct ptdesc *ptdesc;

		/* Update all PGD tables to use the same large page */
		list_for_each_entry(ptdesc, &pgd_list, pt_list) {
			pgd_t *pgd = (pgd_t *)ptdesc_address(ptdesc) + pgd_index(addr);
			p4d_t *p4d = p4d_offset(pgd, addr);
			pud_t *pud = pud_offset(p4d, addr);
			pmd_t *pmd = pmd_offset(pud, addr);
			/* Something is wrong if entries doesn't match */
			if (WARN_ON(pmd_val(old_pmd) != pmd_val(*pmd)))
				continue;
			set_pmd(pmd, _pmd);
		}
	}

	if (within(addr, PAGE_OFFSET,
		   PAGE_OFFSET + (max_pfn_mapped << PAGE_SHIFT)))
		collapse_page_count(PG_LEVEL_2M);

	return 1;
}

static int collapse_pud_page(pud_t *pud, unsigned long addr,
			     struct list_head *pgtables)
{
	unsigned long pfn;
	pmd_t *pmd, first;
	int i;

	if (!direct_gbpages_enabled())
		return 0;

	addr &= PUD_MASK;
	pmd = pmd_offset(pud, addr);
	first = *pmd;

	/*
	 * To restore PUD page all PMD entries must be large and
	 * have suitable alignment
	 */
	pfn = pmd_pfn(first);
	if (!pmd_leaf(first) || (PFN_PHYS(pfn) & ~PUD_MASK))
		return 0;

	/*
	 * To restore PUD page, all following PMDs must be compatible with the
	 * first one.
	 */
	for (i = 1, pmd++; i < PTRS_PER_PMD; i++, pmd++) {
		pmd_t entry = *pmd;

		if (!pmd_present(entry) || !pmd_leaf(entry))
			return 0;
		if (pmd_flags(entry) != pmd_flags(first))
			return 0;
		if (pmd_pfn(entry) != pmd_pfn(first) + i * PTRS_PER_PTE)
			return 0;
	}

	/* Restore PUD page and queue page table to be freed after TLB flush */
	list_add(&page_ptdesc(pud_page(*pud))->pt_list, pgtables);
	set_pud(pud, pfn_pud(pfn, pmd_pgprot(first)));

	if (within(addr, PAGE_OFFSET,
		   PAGE_OFFSET + (max_pfn_mapped << PAGE_SHIFT)))
		collapse_page_count(PG_LEVEL_1G);

	return 1;
}

/*
 * Collapse PMD and PUD pages in the kernel mapping around the address where
 * possible.
 *
 * Caller must flush TLB and free page tables queued on the list before
 * touching the new entries. CPU must not see TLB entries of different size
 * with different attributes.
 */
static int collapse_large_pages(unsigned long addr, struct list_head *pgtables)
{
	int collapsed;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	addr &= PMD_MASK;

	guard(spinlock)(&pgd_lock);
	pgd = pgd_offset_k(addr);
	if (pgd_none(*pgd))
		return 0;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d))
		return 0;
	pud = pud_offset(p4d, addr);
	if (!pud_present(*pud) || pud_leaf(*pud))
		return 0;
	pmd = pmd_offset(pud, addr);
	if (!pmd_present(*pmd) || pmd_leaf(*pmd))
		return 0;

	collapsed = collapse_pmd_page(pmd, addr, pgtables);
	if (collapsed)
		collapsed += collapse_pud_page(pud, addr, pgtables);

	return collapsed;
}

static int change_page_attr_set_clr(unsigned long *addr, int numpages,
				    pgprot_t mask_set, pgprot_t mask_clr,
				    int force_split, int in_flag)
{
	struct cpa_data cpa = {
		.numpages = numpages,
		.mask_set = mask_set,
		.mask_clr = mask_clr,
	};
	pgprotval_t changed;

	if (in_flag & CPA_NO_CHECK_ALIAS)
		cpa.flags |= CPA_REQ_NO_CHECK_ALIAS;
	if (force_split)
		cpa.flags |= CPA_REQ_SPLIT;

	/*
	 * Cache mode changes for memtype may run into holes in the direct
	 * map, and PTI changes the global bit up to the end of the PMD that
	 * maps the end of the kernel image.
	 */
	changed = pgprot_val(cpa.mask_set) | pgprot_val(cpa.mask_clr);
	if (changed & (_PAGE_CACHE_MASK | _PAGE_GLOBAL))
		cpa.flags |= CPA_REQ_SKIP_HOLES;

	cpa.addr = *addr;
	cpa_supported_masks(&cpa);
	return change_page_attr(&cpa);
}

static inline int change_page_attr_set(unsigned long *addr, int numpages,
				       pgprot_t mask)
{
	return change_page_attr_set_clr(addr, numpages, mask, __pgprot(0), 0,
					0);
}

static inline int change_page_attr_clear(unsigned long *addr, int numpages,
					 pgprot_t mask)
{
	return change_page_attr_set_clr(addr, numpages, __pgprot(0), mask, 0,
					0);
}

/* The number of pages from @pages[0] that are contiguous in the direct map */
static int nr_contig_pages(struct page **pages, int numpages)
{
	void *addr = page_address(pages[0]);
	int n;

	for (n = 1; n < numpages; n++) {
		if (page_address(pages[n]) != addr + n * PAGE_SIZE)
			break;
	}

	return n;
}

/*
 * Change the pages in ranges that are contiguous in the direct map, so that
 * a range that covers a large page keeps it. Purge the vmap aliases once
 * before the ranges and flush once after them.
 */
static int change_page_attr_pages(struct page **pages, int numpages,
				  pgprot_t mask_set, pgprot_t mask_clr)
{
	struct cpa_flush_req req = { .pages = pages, .numpages = numpages };
	struct cpa_data cpa = {
		.mask_set = mask_set,
		.mask_clr = mask_clr,
		.flags = CPA_REQ_SKIP_HOLES,
	};
	struct cpa_flush_info changed = { };
	int i, n, ret = 0;

	cpa_supported_masks(&cpa);
	if (!pgprot_val(cpa.mask_set) && !pgprot_val(cpa.mask_clr))
		return 0;

	/* Must avoid aliasing mappings in the highmem code */
	kmap_flush_unused();
	vm_unmap_aliases();

	for (i = 0; i < numpages; i += n) {
		n = 1;
		if (PageHighMem(pages[i]))
			continue;

		n = nr_contig_pages(pages + i, numpages - i);
		cpa.addr = (unsigned long)page_address(pages[i]);
		cpa.numpages = n;
		ret = change_page_attr_noflush(&cpa, &changed);
		if (ret)
			break;
	}

	if (!cpa_leaves_changed(&changed))
		return ret;

	req.flush_all = changed.alias;
	__cpa_flush(&req, !!pgprot2cachemode(cpa.mask_set));

	return ret;
}

static inline int cpa_set_pages_array(struct page **pages, int numpages,
				       pgprot_t mask)
{
	return change_page_attr_pages(pages, numpages, mask, __pgprot(0));
}

static inline int cpa_clear_pages_array(struct page **pages, int numpages,
					 pgprot_t mask)
{
	return change_page_attr_pages(pages, numpages, __pgprot(0), mask);
}

int _set_memory_uc(unsigned long addr, int numpages)
{
	/*
	 * for now UC MINUS. see comments in ioremap()
	 * If you really need strong UC use ioremap_uc(), but note
	 * that you cannot override IO areas with set_memory_*() as
	 * these helpers cannot work with IO memory.
	 */
	return change_page_attr_set(&addr, numpages,
				    cachemode2pgprot(_PAGE_CACHE_MODE_UC_MINUS));
}

int set_memory_uc(unsigned long addr, int numpages)
{
	int ret;

	/*
	 * for now UC MINUS. see comments in ioremap()
	 */
	ret = memtype_reserve(__pa(addr), __pa(addr) + numpages * PAGE_SIZE,
			      _PAGE_CACHE_MODE_UC_MINUS, NULL);
	if (ret)
		goto out_err;

	ret = _set_memory_uc(addr, numpages);
	if (ret)
		goto out_free;

	return 0;

out_free:
	memtype_free(__pa(addr), __pa(addr) + numpages * PAGE_SIZE);
out_err:
	return ret;
}
EXPORT_SYMBOL(set_memory_uc);

int _set_memory_wc(unsigned long addr, int numpages)
{
	int ret;

	ret = change_page_attr_set(&addr, numpages,
				   cachemode2pgprot(_PAGE_CACHE_MODE_UC_MINUS));
	if (!ret) {
		ret = change_page_attr_set_clr(&addr, numpages,
					       cachemode2pgprot(_PAGE_CACHE_MODE_WC),
					       __pgprot(_PAGE_CACHE_MASK),
					       0, 0);
	}
	return ret;
}

int set_memory_wc(unsigned long addr, int numpages)
{
	int ret;

	ret = memtype_reserve(__pa(addr), __pa(addr) + numpages * PAGE_SIZE,
		_PAGE_CACHE_MODE_WC, NULL);
	if (ret)
		return ret;

	ret = _set_memory_wc(addr, numpages);
	if (ret)
		memtype_free(__pa(addr), __pa(addr) + numpages * PAGE_SIZE);

	return ret;
}
EXPORT_SYMBOL(set_memory_wc);

int _set_memory_wt(unsigned long addr, int numpages)
{
	return change_page_attr_set(&addr, numpages,
				    cachemode2pgprot(_PAGE_CACHE_MODE_WT));
}

int _set_memory_wb(unsigned long addr, int numpages)
{
	/* WB cache mode is hard wired to all cache attribute bits being 0 */
	return change_page_attr_clear(&addr, numpages,
				      __pgprot(_PAGE_CACHE_MASK));
}

int set_memory_wb(unsigned long addr, int numpages)
{
	int ret;

	ret = _set_memory_wb(addr, numpages);
	if (ret)
		return ret;

	memtype_free(__pa(addr), __pa(addr) + numpages * PAGE_SIZE);
	return 0;
}
EXPORT_SYMBOL(set_memory_wb);

/* Prevent speculative access to a page by marking it not-present */
#ifdef CONFIG_X86_64
int set_mce_nospec(unsigned long pfn)
{
	unsigned long decoy_addr;
	int rc;

	/* SGX pages are not in the 1:1 map */
	if (arch_is_platform_page(pfn << PAGE_SHIFT))
		return 0;
	/*
	 * We would like to just call:
	 *      set_memory_XX((unsigned long)pfn_to_kaddr(pfn), 1);
	 * but doing that would radically increase the odds of a
	 * speculative access to the poison page because we'd have
	 * the virtual address of the kernel 1:1 mapping sitting
	 * around in registers.
	 * Instead we get tricky.  We create a non-canonical address
	 * that looks just like the one we want, but has bit 63 flipped.
	 * This relies on set_memory_XX() properly sanitizing any __pa()
	 * results with __PHYSICAL_MASK or PTE_PFN_MASK.
	 */
	decoy_addr = (pfn << PAGE_SHIFT) + (PAGE_OFFSET ^ BIT(63));

	rc = set_memory_np(decoy_addr, 1);
	if (rc)
		pr_warn("Could not invalidate pfn=0x%lx from 1:1 map\n", pfn);
	return rc;
}
EXPORT_SYMBOL_GPL(set_mce_nospec);

/* Restore full speculative operation to the pfn. */
int clear_mce_nospec(unsigned long pfn)
{
	unsigned long addr = (unsigned long) pfn_to_kaddr(pfn);

	return set_memory_p(addr, 1);
}
EXPORT_SYMBOL_GPL(clear_mce_nospec);
#endif /* CONFIG_X86_64 */

static const struct cpa_data cpa_ops[CPA_OP_NR] = {
	[CPA_OP_RO]	= { .mask_clr = __pgprot(_PAGE_RW | _PAGE_DIRTY) },
	[CPA_OP_RW]	= { .mask_set = __pgprot(_PAGE_RW) },
	[CPA_OP_X]	= { .mask_clr = __pgprot(_PAGE_NX) },
	[CPA_OP_NX]	= { .mask_set = __pgprot(_PAGE_NX) },
	[CPA_OP_ROX]	= {
		.mask_clr = __pgprot(_PAGE_RW | _PAGE_DIRTY | _PAGE_NX),
		.flags = CPA_REQ_COLLAPSE },
	[CPA_OP_INVALID] = {
		.mask_clr = __pgprot(_PAGE_PRESENT | _PAGE_RW | _PAGE_DIRTY) },
	[CPA_OP_DEFAULT] = { .mask_set = __pgprot(_PAGE_PRESENT | _PAGE_RW) },
};

int arch_cpa_prepare(struct cpa_data *cpa, enum cpa_op op)
{
	cpa_init_op(cpa, &cpa_ops[op]);
	cpa_supported_masks(cpa);
	return 0;
}

/* The direct map, and on 64-bit the high kernel mapping */
static struct cpa_alias aliases[2] __ro_after_init;

/*
 * The direct map always has NX set, and the high kernel mapping also covers
 * data: the aliases keep their NX bit.
 */
static struct cpa_arch_info cpa_info __ro_after_init = {
	.aliases = aliases,
	.alias_bits = __pgprot(~_PAGE_NX),
};

const struct cpa_arch_info * __init arch_cpa_setup(void)
{
	struct cpa_alias *direct_map = &aliases[0];

	/* On 32-bit, the direct map ends with the low memory */
	direct_map->addr = PAGE_OFFSET;
	if (IS_ENABLED(CONFIG_X86_64))
		direct_map->nr_pages = PHYS_PFN(DIRECT_MAP_PHYSMEM_END) + 1;
	else
		direct_map->nr_pages = max_low_pfn;
	cpa_info.nr_aliases = 1;

#ifdef CONFIG_X86_64
	aliases[1].addr = (unsigned long)_text;
	aliases[1].pfn = highmap_start_pfn();
	aliases[1].nr_pages = highmap_end_pfn() - aliases[1].pfn + 1;
	cpa_info.nr_aliases = 2;
#endif

	return &cpa_info;
}

#ifdef CONFIG_PROC_FS
void arch_report_meminfo(struct seq_file *m)
{
	unsigned long sizes = BIT(PAGE_SHIFT) | BIT(PMD_SHIFT);

	if (direct_gbpages_enabled())
		sizes |= BIT(PUD_SHIFT);

	cpa_report_meminfo(m, sizes);
}
#endif

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
	/*
	 * No need to flush, when we did not set any of the caching
	 * attributes:
	 */
	int cache = !!pgprot2cachemode(cpa->mask_set);
	bool flush_all = flush->alias;

	/*
	 * Outside the direct map, flush everything also when the alias did not
	 * change: flushing each page costs more from a few pages on.
	 */
	if (!within(cpa->addr, PAGE_OFFSET,
		    PAGE_OFFSET + (max_pfn_mapped << PAGE_SHIFT)))
		flush_all = true;

	cpa_flush(cpa, flush_all, cache);
}

int set_memory_np(unsigned long addr, int numpages)
{
	return change_page_attr_clear(&addr, numpages, __pgprot(_PAGE_PRESENT));
}

int set_memory_np_noalias(unsigned long addr, int numpages)
{
	return change_page_attr_set_clr(&addr, numpages, __pgprot(0),
					__pgprot(_PAGE_PRESENT), 0,
					CPA_NO_CHECK_ALIAS);
}

int set_memory_p(unsigned long addr, int numpages)
{
	return change_page_attr_set(&addr, numpages, __pgprot(_PAGE_PRESENT));
}

int set_memory_4k(unsigned long addr, int numpages)
{
	return change_page_attr_set_clr(&addr, numpages,
					__pgprot(_PAGE_KERNEL_4K),
					__pgprot(0), 1, 0);
}

int set_memory_nonglobal(unsigned long addr, int numpages)
{
	return change_page_attr_clear(&addr, numpages,
				      __pgprot(_PAGE_GLOBAL));
}

int set_memory_global(unsigned long addr, int numpages)
{
	return change_page_attr_set(&addr, numpages,
				    __pgprot(_PAGE_GLOBAL));
}

/*
 * __set_memory_enc_pgtable() is used for the hypervisors that get
 * informed about "encryption" status via page tables.
 */
static int __set_memory_enc_pgtable(unsigned long addr, int numpages, bool enc)
{
	struct cpa_flush_info changed = { };
	pgprot_t empty = __pgprot(0);
	struct cpa_data cpa;
	int ret;

	/* Should not be working on unaligned addresses */
	if (WARN_ONCE(addr & ~PAGE_MASK, "misaligned address: %#lx\n", addr))
		addr &= PAGE_MASK;

	memset(&cpa, 0, sizeof(cpa));
	cpa.addr = addr;
	cpa.numpages = numpages;
	cpa.mask_set = enc ? pgprot_encrypted(empty) : pgprot_decrypted(empty);
	cpa.mask_clr = enc ? pgprot_decrypted(empty) : pgprot_encrypted(empty);

	/* Must avoid aliasing mappings in the highmem code */
	kmap_flush_unused();
	vm_unmap_aliases();

	/* Flush the caches as needed before changing the encryption attribute. */
	if (x86_platform.guest.enc_tlb_flush_required(enc))
		cpa_flush(&cpa, false,
			  x86_platform.guest.enc_cache_flush_required());

	/* Notify hypervisor that we are about to set/clr encryption attribute. */
	ret = x86_platform.guest.enc_status_change_prepare(addr, numpages, enc);
	if (ret)
		goto vmm_fail;

	ret = change_page_attr_noflush(&cpa, &changed);

	/*
	 * After changing the encryption attribute, we need to flush TLBs again
	 * in case any speculative TLB caching occurred (but no need to flush
	 * caches again).  We could just use cpa_flush_all(), but in case TLB
	 * flushing gets optimized in the cpa_flush() path use the same logic
	 * as above.
	 */
	cpa_flush(&cpa, changed.alias, 0);

	if (ret)
		return ret;

	/* Notify hypervisor that we have successfully set/clr encryption attribute. */
	ret = x86_platform.guest.enc_status_change_finish(addr, numpages, enc);
	if (ret)
		goto vmm_fail;

	return 0;

vmm_fail:
	WARN_ONCE(1, "CPA VMM failure to convert memory (addr=%p, numpages=%d) to %s: %d\n",
		  (void *)addr, numpages, enc ? "private" : "shared", ret);

	return ret;
}

/*
 * The lock serializes conversions between private and shared memory.
 *
 * It is taken for read on conversion. A write lock guarantees that no
 * concurrent conversions are in progress.
 */
static DECLARE_RWSEM(mem_enc_lock);

/*
 * Stop new private<->shared conversions.
 *
 * Taking the exclusive mem_enc_lock waits for in-flight conversions to complete.
 * The lock is not released to prevent new conversions from being started.
 */
bool set_memory_enc_stop_conversion(void)
{
	/*
	 * In a crash scenario, sleep is not allowed. Try to take the lock.
	 * Failure indicates that there is a race with the conversion.
	 */
	if (oops_in_progress)
		return down_write_trylock(&mem_enc_lock);

	down_write(&mem_enc_lock);

	return true;
}

static int __set_memory_enc_dec(unsigned long addr, int numpages, bool enc)
{
	int ret = 0;

	if (cc_platform_has(CC_ATTR_MEM_ENCRYPT)) {
		if (!down_read_trylock(&mem_enc_lock))
			return -EBUSY;

		ret = __set_memory_enc_pgtable(addr, numpages, enc);

		up_read(&mem_enc_lock);
	}

	return ret;
}

int set_memory_encrypted(unsigned long addr, int numpages)
{
	return __set_memory_enc_dec(addr, numpages, true);
}
EXPORT_SYMBOL_GPL(set_memory_encrypted);

int set_memory_decrypted(unsigned long addr, int numpages)
{
	return __set_memory_enc_dec(addr, numpages, false);
}
EXPORT_SYMBOL_GPL(set_memory_decrypted);

int set_pages_uc(struct page *page, int numpages)
{
	unsigned long addr = (unsigned long)page_address(page);

	return set_memory_uc(addr, numpages);
}
EXPORT_SYMBOL(set_pages_uc);

static int _set_pages_array(struct page **pages, int numpages,
		enum page_cache_mode new_type)
{
	unsigned long start;
	unsigned long end;
	enum page_cache_mode set_type;
	int i;
	int free_idx;
	int ret;

	for (i = 0; i < numpages; i++) {
		if (PageHighMem(pages[i]))
			continue;
		start = page_to_pfn(pages[i]) << PAGE_SHIFT;
		end = start + PAGE_SIZE;
		if (memtype_reserve(start, end, new_type, NULL))
			goto err_out;
	}

	/* If WC, set to UC- first and then WC */
	set_type = (new_type == _PAGE_CACHE_MODE_WC) ?
				_PAGE_CACHE_MODE_UC_MINUS : new_type;

	ret = cpa_set_pages_array(pages, numpages,
				  cachemode2pgprot(set_type));
	if (!ret && new_type == _PAGE_CACHE_MODE_WC)
		ret = change_page_attr_pages(pages, numpages,
				cachemode2pgprot(_PAGE_CACHE_MODE_WC),
				__pgprot(_PAGE_CACHE_MASK));
	if (ret)
		goto err_out;
	return 0; /* Success */
err_out:
	free_idx = i;
	for (i = 0; i < free_idx; i++) {
		if (PageHighMem(pages[i]))
			continue;
		start = page_to_pfn(pages[i]) << PAGE_SHIFT;
		end = start + PAGE_SIZE;
		memtype_free(start, end);
	}
	return -EINVAL;
}

int set_pages_array_uc(struct page **pages, int numpages)
{
	return _set_pages_array(pages, numpages, _PAGE_CACHE_MODE_UC_MINUS);
}
EXPORT_SYMBOL(set_pages_array_uc);

int set_pages_array_wc(struct page **pages, int numpages)
{
	return _set_pages_array(pages, numpages, _PAGE_CACHE_MODE_WC);
}
EXPORT_SYMBOL(set_pages_array_wc);

int set_pages_wb(struct page *page, int numpages)
{
	unsigned long addr = (unsigned long)page_address(page);

	return set_memory_wb(addr, numpages);
}
EXPORT_SYMBOL(set_pages_wb);

int set_pages_array_wb(struct page **pages, int numpages)
{
	int retval;
	unsigned long start;
	unsigned long end;
	int i;

	/* WB cache mode is hard wired to all cache attribute bits being 0 */
	retval = cpa_clear_pages_array(pages, numpages,
			__pgprot(_PAGE_CACHE_MASK));
	if (retval)
		return retval;

	for (i = 0; i < numpages; i++) {
		if (PageHighMem(pages[i]))
			continue;
		start = page_to_pfn(pages[i]) << PAGE_SHIFT;
		end = start + PAGE_SIZE;
		memtype_free(start, end);
	}

	return 0;
}
EXPORT_SYMBOL(set_pages_array_wb);

int set_pages_ro(struct page *page, int numpages)
{
	unsigned long addr = (unsigned long)page_address(page);

	return set_memory_ro(addr, numpages);
}

int set_pages_rw(struct page *page, int numpages)
{
	unsigned long addr = (unsigned long)page_address(page);

	return set_memory_rw(addr, numpages);
}

#ifdef CONFIG_DEBUG_PAGEALLOC
static int kernel_map_pte(pte_t *ptep, unsigned long addr, void *data)
{
	int *enable = data;
	pte_t pte = ptep_get(ptep);
	pgprot_t prot = pte_pgprot(pte);

	if (*enable)
		pgprot_val(prot) |= _PAGE_PRESENT | _PAGE_RW;
	else
		pgprot_val(prot) &= ~(_PAGE_PRESENT | _PAGE_RW | _PAGE_DIRTY);
	prot = pgprot_clear_protnone_bits(prot);
	set_pte_atomic(ptep, pfn_pte(pte_pfn(pte), prot));

	return 0;
}

void __kernel_map_pages(struct page *page, int numpages, int enable)
{
	unsigned long addr = (unsigned long)page_address(page);

	if (PageHighMem(page))
		return;
	if (!enable) {
		debug_check_no_locks_freed(page_address(page),
					   numpages * PAGE_SIZE);
	}

	/*
	 * This runs in any context the page allocator does, so it can't take
	 * cpa_lock. Nothing else changes the PTEs of pages owned by the
	 * allocator, and with debug_pagealloc the direct map is mapped with
	 * 4K pages (see probe_page_size_mask()), so there are no splits or
	 * collapses to race with.
	 */
	apply_to_existing_page_range(&init_mm, addr, numpages * PAGE_SIZE,
				     kernel_map_pte, &enable);

	/*
	 * We should perform an IPI and flush all tlbs, but that can
	 * deadlock, settle for a local flush.
	 *
	 * Not doing a global TLB flush means that remote CPUs will retain
	 * stale TLB entries. In case of P->NP (on free) this means the remote
	 * CPUs will not take the faults, making the debug scheme less
	 * reliable. On the NP->P (on alloc) this means the remote CPUs can
	 * take a spurious fault. However spurious_kernel_fault() will observe
	 * *_present() and fix it up.
	 *
	 * Preemption needs to be disabled around __flush_tlb_all() due to CR3
	 * reload in __native_flush_tlb().
	 */
	preempt_disable();
	__flush_tlb_all();
	preempt_enable();

	arch_flush_lazy_mmu_mode();
}
#endif /* CONFIG_DEBUG_PAGEALLOC */

bool kernel_page_present(struct page *page)
{
	unsigned int level;
	pte_t *pte;

	if (PageHighMem(page))
		return false;

	pte = lookup_address((unsigned long)page_address(page), &level);
	return (pte_val(*pte) & _PAGE_PRESENT);
}
