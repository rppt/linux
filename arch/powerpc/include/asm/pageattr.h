/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_POWERPC_PAGEATTR_H
#define _ASM_POWERPC_PAGEATTR_H

#include <linux/err.h>

struct cpa_data;
struct cpa_leaf;

/*
 * Large mappings are not split, and the generic page table allocation needs
 * GFP_PGTABLE_KERNEL, which powerpc does not have.
 */
static inline void *arch_cpa_alloc_pgtable(struct cpa_data *cpa,
					   struct cpa_leaf *leaf)
{
	return ERR_PTR(-EINVAL);
}
#define arch_cpa_alloc_pgtable arch_cpa_alloc_pgtable

static inline void arch_cpa_free_pgtable(struct cpa_leaf *leaf, void *table)
{
}

#endif /* _ASM_POWERPC_PAGEATTR_H */
