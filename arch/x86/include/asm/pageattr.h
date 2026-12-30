/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PAGEATTR_H
#define _ASM_X86_PAGEATTR_H

pgprot_t arch_cpa_adjust_prot(const struct cpa_leaf *leaf, pgprot_t prot);
#define arch_cpa_adjust_prot arch_cpa_adjust_prot

bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf);
int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arch_cpa_flush_split(void);
#define arch_cpa_flush_split arch_cpa_flush_split

void arch_cpa_collapse(struct cpa_data *cpa);
#define arch_cpa_collapse arch_cpa_collapse

#endif /* _ASM_X86_PAGEATTR_H */
