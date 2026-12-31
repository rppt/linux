/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PAGEATTR_H
#define _LINUX_PAGEATTR_H

#include <linux/mm.h>
#include <linux/pgtable.h>

struct seq_file;

struct cpa_data {
	unsigned long	addr;
	pgprot_t	mask_set;
	pgprot_t	mask_clr;
	unsigned long	numpages;
	unsigned int	flags;

	/* The walk, set by the core */
	unsigned long	end;
	unsigned long	curaddr;
};

/*
 * A group of contiguous entries that the architecture maps as one is one
 * leaf, and @kpte points to its first entry.
 */
struct cpa_leaf {
	void			*kpte;
	enum pgtable_level	level;
	unsigned long		addr;
	unsigned long		size;
	unsigned long		pfn;
	pgprot_t		prot;
};

/* cpa_data::flags */
#define CPA_REQ_NO_CHECK_ALIAS	0x01 /* Do not change the aliases */
#define CPA_REQ_SPLIT		0x02 /* Split all the large pages */
#define CPA_REQ_SKIP_HOLES	0x04 /* Skip holes instead of failing */
#define CPA_REQ_COLLAPSE	0x08 /* Collapse large pages afterwards */

/* A range of addresses, empty when @start == @end */
struct cpa_span {
	unsigned long	start;
	unsigned long	end;
};

/* What requests changed, for the TLB flush */
struct cpa_flush_info {
	struct cpa_span	range;	/* the leaves of the range that changed */
	bool		alias;	/* a leaf of an alias changed */
	bool		split;	/* a large page was split */
};

enum cpa_op {
	CPA_OP_RO,
	CPA_OP_RW,
	CPA_OP_X,
	CPA_OP_NX,
	CPA_OP_ROX,
	CPA_OP_INVALID,
	CPA_OP_DEFAULT,
	CPA_OP_NR
};

/* A mapping of @nr_pages from @pfn at @addr */
struct cpa_alias {
	unsigned long	addr;
	unsigned long	pfn;
	unsigned long	nr_pages;
};

/*
 * What the core needs to know about the architecture: the requests of
 * set_memory_*() and set_direct_map_*(), and the mappings that requests
 * change along with their range, like the direct map. The aliases follow
 * only the bits in @alias_bits.
 */
struct cpa_arch_info {
	struct cpa_data		ops[CPA_OP_NR];
	const struct cpa_alias	*aliases;
	unsigned int		nr_aliases;
	pgprot_t		alias_bits;
};

#include <asm/pageattr.h>

static inline bool cpa_span_empty(const struct cpa_span *span)
{
	return span->start == span->end;
}

/* A leaf of the range or of an alias changed */
static inline bool cpa_leaves_changed(const struct cpa_flush_info *flush)
{
	if (!cpa_span_empty(&flush->range))
		return true;

	return flush->alias;
}

/* The caller flushes what changed, the core still flushes the splits */
int change_page_attr_noflush(struct cpa_data *cpa,
			     struct cpa_flush_info *changed);
int change_page_attr(struct cpa_data *cpa);

/*
 * The architecture counts the direct map leaves it maps and unmaps, the core
 * counts the splits.
 */
void direct_map_count_update(unsigned long size, long nr);
void cpa_report_meminfo(struct seq_file *m, unsigned long sizes);

/* Describe the architecture, once its boot features are known */
const struct cpa_arch_info *arch_cpa_setup(void);

/* mm_core_init() calls it, an architecture with earlier requests first */
void cpa_init(void);

/* The hooks run with cpa_lock held */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf);
void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot);

/* Runs without cpa_lock, so that concurrent requests flush in parallel */
void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush);

#ifndef arch_cpa_flush_alias
static inline void arch_cpa_flush_alias(const struct cpa_span *changed)
{
}
#endif

#ifndef arch_cpa_flush_split
static inline void arch_cpa_flush_split(void)
{
}
#endif

/*
 * 0 when the page tables map @cpa's range, 1 when the architecture maps it
 * without them and the request does nothing, or the error it fails with
 */
#ifndef arch_cpa_check_range
static inline int arch_cpa_check_range(struct cpa_data *cpa)
{
	return 0;
}
#endif

/* The part of @prot that @leaf allows, a large leaf allowing less is split */
#ifndef arch_cpa_adjust_prot
static inline pgprot_t arch_cpa_adjust_prot(const struct cpa_leaf *leaf,
					    pgprot_t prot)
{
	return prot;
}
#endif

/* @table is NULL for a group of contiguous entries */
#ifndef arch_cpa_split_leaf
static inline bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf)
{
	return false;
}

static inline int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table)
{
	return -EINVAL;
}
#endif

/* Declared for the KUnit static stub */
void *cpa_alloc_pgtable(const struct cpa_leaf *leaf);

#ifndef arch_cpa_collapse
static inline void arch_cpa_collapse(struct cpa_data *cpa)
{
}
#endif

/*
 * A request changes the page tables between arch_cpa_begin() and
 * arch_cpa_end(), and it may sleep there to allocate page tables.
 */
#ifndef arch_cpa_begin
static inline void arch_cpa_begin(void)
{
}

static inline void arch_cpa_end(void)
{
}
#endif

#endif /* _LINUX_PAGEATTR_H */
