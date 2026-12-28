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
	unsigned int	state;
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

/*
 * cpa_data::state, bits from 0x100 up belong to the architecture. The walks
 * set CPA_ST_UPDATE_WALK and CPA_ST_ALIAS, the rest tells arch_cpa_flush()
 * what the request did.
 */
#define CPA_ST_UPDATE_WALK	0x01 /* the walk that changes the protections */
#define CPA_ST_ALIAS		0x02 /* the walk of an alias */
#define CPA_ST_CHANGED		0x04 /* a mapping in the range changed */
#define CPA_ST_ALIAS_CHANGED	0x08 /* a mapping in an alias changed */
#define CPA_ST_SPLIT		0x10 /* a large page was split */
#define CPA_ST_NOFLUSH		0x20 /* the caller flushes the range */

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

extern const struct cpa_data arch_cpa_ops[CPA_OP_NR];

#include <asm/pageattr.h>

static inline pgprot_t cpa_req_prot(struct cpa_data *cpa, struct cpa_leaf *leaf)
{
	unsigned long prot = pgprot_val(leaf->prot);

	prot &= ~pgprot_val(cpa->mask_clr);
	prot |= pgprot_val(cpa->mask_set);

	return __pgprot(prot);
}

int cpa_change_alias(struct cpa_data *cpa, struct cpa_data *alias);
int change_page_attr_noflush(struct cpa_data *cpa);
int change_page_attr(struct cpa_data *cpa);

/*
 * The architecture counts the direct map leaves it maps and unmaps, the core
 * counts the splits.
 */
void direct_map_count_update(unsigned long size, long nr);
void cpa_report_meminfo(struct seq_file *m, unsigned long sizes);

/* The hooks run with cpa_lock held, except arch_cpa_adjust_masks() */
#ifndef arch_cpa_adjust_masks
static inline void arch_cpa_adjust_masks(struct cpa_data *cpa)
{
}
#endif

void arch_cpa_decode_leaf(struct cpa_leaf *leaf);
void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot);
void arch_cpa_flush(struct cpa_data *cpa);

#ifndef arch_cpa_flush_split
static inline void arch_cpa_flush_split(struct cpa_data *cpa)
{
}
#endif

#ifndef arch_cpa_new_prot
static inline pgprot_t arch_cpa_new_prot(struct cpa_data *cpa,
					 struct cpa_leaf *leaf)
{
	return cpa_req_prot(cpa, leaf);
}
#endif

#ifndef arch_cpa_split_leaf
static inline bool arch_cpa_can_split_leaf(struct cpa_data *cpa,
					   struct cpa_leaf *leaf)
{
	return false;
}

static inline int arch_cpa_split_leaf(struct cpa_data *cpa,
				      struct cpa_leaf *leaf, void *table)
{
	return -EINVAL;
}
#endif

#ifndef arch_cpa_alloc_pgtable
void *arch_cpa_alloc_pgtable(struct cpa_data *cpa, struct cpa_leaf *leaf);
void arch_cpa_free_pgtable(struct cpa_leaf *leaf, void *table);
#endif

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

#ifndef cpa_is_direct_map
static inline bool cpa_is_direct_map(unsigned long addr)
{
	return addr >= PAGE_OFFSET && addr < (unsigned long)high_memory;
}
#endif

#ifndef arch_cpa_process_alias
static inline int arch_cpa_process_alias(struct cpa_data *cpa,
					 unsigned long addr, unsigned long pfn,
					 unsigned long numpages)
{
	return 0;
}
#endif

#endif /* _LINUX_PAGEATTR_H */
