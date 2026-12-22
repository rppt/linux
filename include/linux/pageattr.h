/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The interface between the generic set_memory_*() and set_direct_map_*()
 * code in mm/pageattr.c and the architectures that use it.
 */
#ifndef _LINUX_PAGEATTR_H
#define _LINUX_PAGEATTR_H

#include <linux/pgtable.h>

struct seq_file;

/* The operations of set_memory_*() and set_direct_map_*_noflush() */
enum cpa_op {
	CPA_OP_RO,
	CPA_OP_RW,
	CPA_OP_X,
	CPA_OP_NX,
	CPA_OP_ROX,
	CPA_OP_RW_NX,
	CPA_OP_DIRECT_MAP_INVALID,
	CPA_OP_DIRECT_MAP_DEFAULT,
	CPA_OP_NR
};

/* The bits to set and to clear, in the format of a PTE */
struct cpa_masks {
	pgprot_t	set;
	pgprot_t	clr;
};

/* A mapping of @nr_pages from @pfn at @addr */
struct cpa_alias {
	unsigned long	addr;
	unsigned long	pfn;
	unsigned long	nr_pages;
};

/* What the core needs to know about the architecture */
struct cpa_arch_info {
	/*
	 * The masks of each op. The core never looks at the bits, it only
	 * applies them to a leaf's prot.
	 */
	struct cpa_masks	masks[CPA_OP_NR];
	/*
	 * The sizes of the leaves that map the direct map, a mask of their
	 * shifts, for the DirectMap lines of /proc/meminfo
	 */
	unsigned long		direct_map_sizes;
	/*
	 * The mappings that requests change along with their range, like the
	 * direct map and a mapping of the kernel image outside of it
	 */
	const struct cpa_alias	*aliases;
	unsigned int		nr_aliases;
};

/*
 * A leaf: a PTE, a large page, or a group of contiguous entries that the
 * architecture maps as one.
 *
 * @kpte points to the entry at @level, whatever its type is. For a group,
 * the architecture's decode makes it point to the first entry and widens
 * @addr and @size.
 * @prot has the format of a PTE at every level, without the pfn and
 * without the bits that tell a large page from a PTE.
 */
struct cpa_leaf {
	void			*kpte;
	enum pgtable_level	level;
	unsigned long		addr;
	unsigned long		size;
	unsigned long		pfn;
	pgprot_t		prot;
};

/* Request flags */
#define CPA_REQ_NOFLUSH		BIT(0)	/* the caller flushes the TLB */
#define CPA_REQ_SPLIT		BIT(1)	/* split to the smallest leaves */
#define CPA_REQ_SKIP_HOLES	BIT(2)	/* skip holes instead of failing */
#define CPA_REQ_COLLAPSE	BIT(3)	/* collapse the range afterwards */

/*
 * What the caller asks for. The architecture makes requests of its own for
 * what the generic ops don't cover.
 */
struct cpa_request {
	unsigned long		addr;
	unsigned long		numpages;
	struct cpa_masks	masks;
	struct cpa_masks	alias_masks;
	unsigned int		flags;
};

/* What a request changed, for the TLB flush */
struct cpa_flush_info {
	/* the changed leaves of the range; empty when the caller flushes */
	unsigned long	start;
	unsigned long	end;
	/* the changed leaves of the aliases */
	unsigned long	alias_start;
	unsigned long	alias_end;
	/* the number of large pages split */
	unsigned int	splits;
};

#include <asm/pageattr.h>

/* Describe the architecture, once its boot features are known */
struct cpa_arch_info *cpa_arch_setup(void);

/*
 * Fill in the pfn and the prot of @leaf, whose entry the core found at
 * @leaf->level. The entry is never empty, but it may be not present.
 */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf);

/* Write @prot to the entry of @leaf */
void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot);

/*
 * Flush the TLB after a request; cpa_flush_tlb_kernel_range() is the
 * default
 */
void arch_cpa_flush(const struct cpa_flush_info *flush);

/*
 * Replace @leaf with @table, filled with entries that map the same memory
 * with the same prot. A group of contiguous entries that is one leaf gets
 * no table, it splits into its entries. An architecture that can't split
 * @leaf, or can't split at all, returns false from arch_cpa_can_split(),
 * and requests that need the split fail.
 */
#ifndef arch_cpa_can_split
static inline bool arch_cpa_can_split(const struct cpa_leaf *leaf)
{
	return false;
}

static inline void arch_cpa_split_leaf(struct cpa_leaf *leaf, void *table)
{
}
#endif

int change_page_attr(const struct cpa_request *req);
/*
 * The part of @prot, the prot that a request wants for @leaf, that the
 * architecture allows there. A large leaf that doesn't allow all of @prot
 * is split, so that the smaller leaves can take what they allow.
 */
#ifndef arch_cpa_allowed_prot
static inline pgprot_t arch_cpa_allowed_prot(const struct cpa_leaf *leaf,
					     pgprot_t prot)
{
	return prot;
}
#endif

/*
 * Make the leaves from @start to @end large again where they can be, after
 * a CPA_REQ_COLLAPSE request changed them. set_memory_rox() asks for it.
 */
#ifndef arch_cpa_collapse
static inline void arch_cpa_collapse(unsigned long start, unsigned long end)
{
}
#endif

void cpa_flush_tlb_kernel_range(const struct cpa_flush_info *flush);
void *cpa_alloc_pgtable(enum pgtable_level level, unsigned long addr);

/*
 * The direct map counters behind the DirectMap lines of /proc/meminfo. The
 * architecture counts the leaves of @size that it maps (@nr > 0) and
 * unmaps (@nr < 0), and the core counts the splits.
 */
void direct_map_count_update(unsigned long size, long nr);

#endif /* _LINUX_PAGEATTR_H */
