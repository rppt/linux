/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_S390_PAGEATTR_H
#define _ASM_S390_PAGEATTR_H

const struct cpa_arch_info *arch_cpa_setup(void);
#define arch_cpa_setup arch_cpa_setup

/* Splits run before the page allocator is up */
void *arch_cpa_alloc_pgtable(const struct cpa_leaf *leaf);
void arch_cpa_free_pgtable(const struct cpa_leaf *leaf, void *table);
#define arch_cpa_alloc_pgtable arch_cpa_alloc_pgtable

/* Large leaves exist only where the machine can split them */
static inline bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf)
{
	return true;
}

int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arch_cpa_collapse(struct cpa_data *cpa);
#define arch_cpa_collapse arch_cpa_collapse

#endif /* _ASM_S390_PAGEATTR_H */
