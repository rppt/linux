/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PAGEATTR_H
#define _ASM_X86_PAGEATTR_H

const struct cpa_arch_info *arch_cpa_setup(void);
#define arch_cpa_setup arch_cpa_setup

pgprot_t arch_cpa_new_prot(const struct cpa_data *cpa,
			   const struct cpa_leaf *leaf);
#define arch_cpa_new_prot arch_cpa_new_prot

void *arch_cpa_alloc_pgtable(const struct cpa_leaf *leaf);
void arch_cpa_free_pgtable(const struct cpa_leaf *leaf, void *table);
#define arch_cpa_alloc_pgtable arch_cpa_alloc_pgtable

bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf);
int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arch_cpa_flush_split(void);
#define arch_cpa_flush_split arch_cpa_flush_split

void arch_cpa_collapse(struct cpa_data *cpa);
#define arch_cpa_collapse arch_cpa_collapse

#endif /* _ASM_X86_PAGEATTR_H */
