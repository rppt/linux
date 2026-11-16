/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PAGEATTR_H
#define _LINUX_PAGEATTR_H

#include <linux/mm.h>
#include <linux/pgtable.h>

#include <asm/tlbflush.h>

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
 * @state: CPA_ST_* flags set by the core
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
#define CPA_REQ_NO_FLUSH	0x10 /* the request only makes entries valid */

/* cpa_data::state */
#define CPA_ST_FLUSHTLB		0x01
#define CPA_ST_FLUSH_ALL	0x02
#define CPA_ST_ALIAS		0x04
#define CPA_ST_INIT_MM_LOCKED	0x08

struct cpa_op_prot;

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
void cpa_flush_tlb_kernel_range(struct cpa_data *cpa);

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
 * The hooks run with cpa_lock held, except arch_cpa_init_op(),
 * arch_cpa_alloc_pgtable(), which may sleep, and arch_cpa_flush().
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
#ifndef arch_cpa_flush
static inline void arch_cpa_flush(struct cpa_data *cpa)
{
	if (cpa->state & CPA_ST_FLUSH_ALL) {
		flush_tlb_all();
		return;
	}

	cpa_flush_tlb_kernel_range(cpa);
}
#endif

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

#ifndef arch_cpa_alloc_pgtable
/**
 * arch_cpa_alloc_pgtable() - allocate the page table for a split
 * @cpa: the request
 * @leaf: the large page to split
 *
 * An architecture overrides both arch_cpa_alloc_pgtable() and
 * arch_cpa_free_pgtable() or none.
 *
 * Return: the page table, NULL on failure.
 */
void *arch_cpa_alloc_pgtable(struct cpa_data *cpa, struct cpa_leaf *leaf);

/**
 * arch_cpa_free_pgtable() - free a page table from arch_cpa_alloc_pgtable()
 * @leaf: the large page the table was allocated for
 * @table: the page table, NULL for a group of entries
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
 * cpa_pfn_in_direct_map() - check if a pfn has an alias in the direct map
 * @pfn: the pfn
 *
 * Memory that is not RAM, like ioremap(), has no alias in the direct map.
 *
 * Return: true if the direct map maps @pfn.
 */
#ifndef cpa_pfn_in_direct_map
static inline bool cpa_pfn_in_direct_map(unsigned long pfn)
{
	return pfn_valid(pfn) && !PageHighMem(pfn_to_page(pfn));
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

/* Operations of the generic set_memory_*() and set_direct_map_*_noflush() */
enum cpa_op {
	CPA_OP_RO,
	CPA_OP_RW,
	CPA_OP_X,
	CPA_OP_NX,
	CPA_OP_ROX,
	CPA_OP_DIRECT_MAP_INVALID,
	CPA_OP_DIRECT_MAP_DEFAULT,
	CPA_OP_NR
};

/**
 * struct cpa_op_prot - the request of a set_memory() operation
 * @set: the protection bits to set, in the architecture's PTE format
 * @clr: the protection bits to clear, in the architecture's PTE format
 * @req: CPA_REQ_* flags of the request
 */
struct cpa_op_prot {
	pgprot_t	set;
	pgprot_t	clr;
	unsigned int	req;
};

static inline void cpa_init_op(struct cpa_data *cpa,
			       const struct cpa_op_prot *prot)
{
	cpa->mask_set = prot->set;
	cpa->mask_clr = prot->clr;
	cpa->flags |= prot->req;
}

/**
 * arch_cpa_init_op() - fill a set_memory() or set_direct_map() request
 * @cpa: the request with the address and the number of pages
 * @prot: the entry of the operation in pageattr_info::ops
 *
 * An architecture that does not change some addresses checks them here and
 * then fills @cpa with cpa_init_op(). A request it leaves empty succeeds
 * without changing anything.
 *
 * Return: 0 on success, -errno to refuse the request.
 */
#ifndef arch_cpa_init_op
static inline int arch_cpa_init_op(struct cpa_data *cpa,
				   const struct cpa_op_prot *prot)
{
	cpa_init_op(cpa, prot);

	return 0;
}
#endif

/**
 * struct cpa_alias - another mapping of the memory a request changes
 * @pfn_start: the first pfn the alias maps
 * @pfn_end: the pfn after the last one
 * @vaddr: the virtual address that maps @pfn_start
 * @prot: the protection bits whose changes follow to the alias
 * @flags: CPA_ALIAS_* flags
 *
 * With CPA_ALIAS_DIRECT_MAP, @pfn_start, @pfn_end and @vaddr are not used:
 * the alias is the direct map and covers the pfns cpa_pfn_in_direct_map()
 * accepts.
 *
 * A request for an address outside of the alias changes the alias of each
 * page it changes with the bits of @prot in its masks.
 */
struct cpa_alias {
	unsigned long	pfn_start;
	unsigned long	pfn_end;
	unsigned long	vaddr;
	pgprot_t	prot;
	unsigned int	flags;
};

/* cpa_alias::flags */
#define CPA_ALIAS_DIRECT_MAP	0x01 /* the alias is the direct map */
#define CPA_ALIAS_NO_SPLIT	0x02 /* CPA_REQ_SPLIT does not follow */
#define CPA_ALIAS_IGNORE_ERRORS	0x04 /* the alias range is imprecise */
#define CPA_ALIAS_FLUSH		0x08 /* flush the alias after each step */

/**
 * struct pageattr_info - the kernel mappings as the CPA core sees them
 * @ops: the request of each set_memory() and set_direct_map() operation. An
 *	empty entry makes the operation succeed without changing anything.
 * @aliases: the other mappings a change follows to
 * @nr_aliases: the number of entries in @aliases
 * @split_levels: BIT() of the levels arch_cpa_split_leaf() can split
 * @flags: CPA_INFO_* flags
 */
struct pageattr_info {
	struct cpa_op_prot	ops[CPA_OP_NR];
	const struct cpa_alias	*aliases;
	unsigned int		nr_aliases;
	unsigned int		split_levels;
	unsigned int		flags;
};

/* pageattr_info::flags */
#define CPA_INFO_LAZY_MMU	0x01 /* run operations in lazy MMU mode */

/**
 * pageattr_arch_setup() - describe the kernel mappings to the CPA core
 *
 * Called once before the first request, from mm_core_init() or earlier by
 * the architecture with pageattr_init().
 *
 * Return: the description of the kernel mappings.
 */
const struct pageattr_info *pageattr_arch_setup(void);

void pageattr_init(void);

#endif /* _LINUX_PAGEATTR_H */
