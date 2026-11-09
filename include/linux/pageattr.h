/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PAGEATTR_H
#define _LINUX_PAGEATTR_H

#include <linux/mm.h>
#include <linux/pgtable.h>

struct seq_file;

/**
 * struct cpa_data - a request to change the protection of kernel mappings
 * @addr: the virtual address of the first page
 * @pgd: the page tables to change, NULL for init_mm
 * @mask_set: the protection bits to set, in the architecture's PTE format
 * @mask_clr: the protection bits to clear, in the architecture's PTE format
 * @numpages: the number of pages
 * @pfn: the pfn to populate a hole with, when the architecture populates
 *	holes
 * @curpage: the index of the first page of the current step of the walk
 * @curpages: the number of pages of the current step
 * @curpfn: the pfn of the first page of the current step
 * @flags: CPA_REQ_* flags set by the caller
 * @state: CPA_ST_* flags set by the core and the hooks
 * @pages: the pages to change with CPA_REQ_PAGES_ARRAY, @addr is ignored then
 */
struct cpa_data {
	unsigned long	addr;
	pgd_t		*pgd;
	pgprot_t	mask_set;
	pgprot_t	mask_clr;
	unsigned long	numpages;
	unsigned long	pfn;
	unsigned long	curpage;
	unsigned long	curpages;
	unsigned long	curpfn;
	unsigned int	flags;
	unsigned int	state;
	struct page	**pages;
};

/**
 * struct cpa_leaf - a mapping found by the lookup
 * @kpte: the page table entry, the first one of a group of entries
 * @level: the level of @kpte
 * @addr: the first virtual address that @kpte maps
 * @size: the size of the mapping: the size of the level, or of a group of
 *	entries that the architecture treats as one mapping
 * @pfn: the first pfn that @kpte maps
 * @prot: the protection of the mapping in the architecture's PTE format, as
 *	decoded by arch_cpa_decode_leaf()
 */
struct cpa_leaf {
	pte_t			*kpte;
	enum pgtable_level	level;
	unsigned long		addr;
	unsigned long		size;
	unsigned long		pfn;
	pgprot_t		prot;
};

/* cpa_data::flags */
#define CPA_REQ_PAGES_ARRAY	0x01
#define CPA_REQ_NO_CHECK_ALIAS	0x02 /* Do not search for aliases */
#define CPA_REQ_COLLAPSE	0x04 /* try to collapse large pages */
#define CPA_REQ_SPLIT		0x08 /* split large pages */
/*
 * The range is mapped with PAGE_SIZE entries that nothing splits or collapses
 * concurrently: no lock, no sleep, no split and no aliases.
 * change_page_attr_noflush() only.
 */
#define CPA_REQ_ATOMIC		0x10

/* cpa_data::state, bits from 0x100 up belong to the architecture */
#define CPA_ST_FLUSHTLB		0x01
#define CPA_ST_FLUSH_ALL	0x02
#define CPA_ST_ALIAS		0x04
#define CPA_ST_INIT_MM_LOCKED	0x08

#include <asm/pageattr.h>

static inline pgprot_t cpa_req_prot(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	unsigned long prot = pgprot_val(leaf->prot);

	prot &= ~pgprot_val(cpa->mask_clr);
	prot |= pgprot_val(cpa->mask_set);

	return __pgprot(prot);
}

static inline pgd_t *cpa_pgd(struct cpa_data *cpa, unsigned long address)
{
	if (!cpa->pgd)
		return pgd_offset_k(address);

	return cpa->pgd + pgd_index(address);
}

/*
 * The functions below are for the architecture implementation of
 * set_memory_*() and set_direct_map_*(); everything else uses those.
 */
unsigned long cpa_addr(struct cpa_data *cpa, unsigned long idx);
pte_t *cpa_lookup(struct cpa_data *cpa, unsigned long address,
		  struct cpa_leaf *leaf);
int cpa_process_fault(struct cpa_data *cpa, struct cpa_leaf *leaf);
int cpa_change_alias(struct cpa_data *cpa, struct cpa_data *alias);

/**
 * change_page_attr_noflush() - change the protection of kernel mappings
 * @cpa: the request
 *
 * The caller flushes the TLB and excludes a concurrent collapse of large
 * pages.
 *
 * Return: 0 on success, -errno on failure.
 */
int change_page_attr_noflush(struct cpa_data *cpa);

/**
 * change_page_attr() - change the protection of kernel mappings and flush the
 *	TLB
 * @cpa: the request
 *
 * Changes the page tables under the init_mm read lock and, with
 * CPA_REQ_COLLAPSE, collapses large pages after the flush.
 *
 * Return: 0 on success, -errno on failure.
 */
int change_page_attr(struct cpa_data *cpa);

void direct_map_count_update(enum pgtable_level level, long pages);
void direct_map_count_split(enum pgtable_level level);
void direct_map_count_collapse(enum pgtable_level level);
void cpa_report_meminfo(struct seq_file *m, unsigned long levels);

/**
 * DOC: CPA architecture hooks
 *
 * The hooks run with cpa_lock held, except arch_cpa_alloc_pgtable(), which
 * may sleep, arch_cpa_process_alias() and arch_cpa_flush().
 */

/**
 * arch_cpa_decode_leaf() - decode a page table entry
 * @leaf: the mapping to decode
 *
 * Fill @leaf->pfn and @leaf->prot from the entry @leaf->kpte at @leaf->level
 * and extend @leaf to the group of entries the entry belongs to.
 */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf);

/**
 * arch_cpa_modify_leaf() - change the protection of a mapping
 * @leaf: the mapping to change
 * @prot: the new protection
 *
 * Store the entry, or every entry of the group, of @leaf with @prot without
 * flushing the TLB.
 */
void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot);

/**
 * arch_cpa_flush() - flush the TLB for the pages of a request
 * @cpa: the request
 *
 * CPA_ST_FLUSH_ALL in @cpa->state means an alias of the pages changed as
 * well, or the request failed.
 */
void arch_cpa_flush(struct cpa_data *cpa);

/**
 * arch_cpa_new_prot() - compute the protection a request results in
 * @cpa: the request
 * @leaf: the mapping to change
 *
 * A large page is split when the result differs from cpa_req_prot().
 *
 * Return: the new protection of @leaf.
 */
#ifndef arch_cpa_new_prot
static inline pgprot_t arch_cpa_new_prot(struct cpa_data *cpa,
					 struct cpa_leaf *leaf)
{
	return cpa_req_prot(cpa, leaf);
}
#endif

/**
 * arch_cpa_split_leaf() - split a large page
 * @cpa: the request
 * @leaf: the large page
 * @table: the page table from arch_cpa_alloc_pgtable(), NULL for a group of
 *	entries
 *
 * Replace @leaf with @table, filled with entries that map the same memory
 * with the same protection, so that no CPU keeps using a translation of the
 * old size afterwards. A group of entries is split by making every entry a
 * mapping of its own.
 *
 * Return: 0 on success, -errno on failure.
 */
#ifndef arch_cpa_split_leaf
static inline int arch_cpa_split_leaf(struct cpa_data *cpa,
				      struct cpa_leaf *leaf, void *table)
{
	return -EINVAL;
}
#endif

/**
 * arch_cpa_can_split() - check if a large page can be split
 * @cpa: the request
 * @leaf: the large page
 *
 * Called before the page table for the split is allocated.
 *
 * Return: true if arch_cpa_split_leaf() can split @leaf.
 */
#ifndef arch_cpa_can_split
static inline bool arch_cpa_can_split(struct cpa_data *cpa,
				      struct cpa_leaf *leaf)
{
#ifdef arch_cpa_split_leaf
	return true;
#else
	return false;
#endif
}
#endif

#ifndef arch_cpa_alloc_pgtable
/**
 * arch_cpa_alloc_pgtable() - allocate the page table for a split
 * @cpa: the request
 * @leaf: the large page to split
 *
 * An architecture overrides both arch_cpa_alloc_pgtable() and
 * arch_cpa_free_pgtable() or none.
 *
 * Return: the page table, ERR_PTR() on failure.
 */
void *arch_cpa_alloc_pgtable(struct cpa_data *cpa, struct cpa_leaf *leaf);

/**
 * arch_cpa_free_pgtable() - free a page table from arch_cpa_alloc_pgtable()
 * @leaf: the large page the table was allocated for
 * @table: the page table, may be NULL
 */
void arch_cpa_free_pgtable(struct cpa_leaf *leaf, void *table);
#endif

/**
 * cpa_is_direct_map() - check if an address is in the direct map
 * @addr: the virtual address
 *
 * Return: true if @addr is in the range of the direct map, which may have
 * holes.
 */
#ifndef cpa_is_direct_map
static inline bool cpa_is_direct_map(unsigned long addr)
{
	return addr >= PAGE_OFFSET && addr < (unsigned long)high_memory;
}
#endif

/**
 * arch_cpa_process_fault() - handle a page without a mapping
 * @cpa: the request, its current page has no mapping
 * @leaf: @leaf->level is the level of the empty entry
 *
 * A hole in the direct map is skipped, with @cpa->curpages set to the pages
 * the empty entry would have mapped.
 *
 * Return: 0 to continue the walk, -errno to fail the request.
 */
#ifndef arch_cpa_process_fault
static inline int arch_cpa_process_fault(struct cpa_data *cpa,
					 struct cpa_leaf *leaf)
{
	return cpa_process_fault(cpa, leaf);
}
#endif

/**
 * arch_cpa_process_alias() - change the aliases of the current pages
 * @cpa: the request
 *
 * Change the aliases of the @cpa->curpages pages at @cpa->curpfn that the
 * current step of the walk processed. Each alias is changed with
 * cpa_change_alias() on a copy of @cpa with the address and the masks of
 * the alias.
 *
 * Return: 0 on success, -errno on failure.
 */
#ifndef arch_cpa_process_alias
static inline int arch_cpa_process_alias(struct cpa_data *cpa)
{
	return 0;
}
#endif

/**
 * arch_cpa_collapse() - collapse the large pages of a request
 * @cpa: the request
 *
 * Called with init_mm write locked and cpa_lock held after a successful
 * CPA_REQ_COLLAPSE request was flushed.
 */
#ifndef arch_cpa_collapse
static inline void arch_cpa_collapse(struct cpa_data *cpa)
{
}
#endif

/* Operations of the set_memory() and set_direct_map() entry points */
#define CPA_OP_RO			BIT(0)
#define CPA_OP_RW			BIT(1)
#define CPA_OP_X			BIT(2)
#define CPA_OP_NX			BIT(3)
#define CPA_OP_NP			BIT(4)
#define CPA_OP_P			BIT(5)
#define CPA_OP_PTE			BIT(6)
#define CPA_OP_DIRECT_MAP_INVALID	BIT(7)
#define CPA_OP_DIRECT_MAP_DEFAULT	BIT(8)

/**
 * arch_set_memory_masks() - translate set_memory() operations to a request
 * @cpa: the request with the address and the number of pages
 * @ops: CPA_OP_* operations
 *
 * Fill @cpa->mask_set, @cpa->mask_clr and @cpa->flags for @ops. A request
 * with empty masks succeeds without changing anything.
 *
 * An architecture that defines arch_set_memory_masks before it includes
 * asm-generic/set_memory.h gets the generic set_memory_*() and
 * set_direct_map_*_noflush() functions.
 *
 * Return: 0 on success, -errno to refuse the request.
 */
int arch_set_memory_masks(struct cpa_data *cpa, unsigned int ops);

#ifndef arch_set_memory_enter
/**
 * arch_set_memory_enter() - start a request of the generic entry points
 *
 * The generic set_memory_*() and set_direct_map_*_noflush() call it before
 * the request and arch_set_memory_leave() after it.
 */
static inline void arch_set_memory_enter(void)
{
}
#endif

#ifndef arch_set_memory_leave
static inline void arch_set_memory_leave(void)
{
}
#endif

#endif /* _LINUX_PAGEATTR_H */
