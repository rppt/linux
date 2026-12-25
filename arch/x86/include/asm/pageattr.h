/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PAGEATTR_H
#define _ASM_X86_PAGEATTR_H

#define arch_cpa_can_split arch_cpa_can_split
bool arch_cpa_can_split(const struct cpa_leaf *leaf);
void arch_cpa_split_leaf(struct cpa_leaf *leaf, void *table);

#define arch_cpa_allowed_prot arch_cpa_allowed_prot
pgprot_t arch_cpa_allowed_prot(const struct cpa_leaf *leaf, pgprot_t prot);

#define arch_cpa_collapse arch_cpa_collapse
void arch_cpa_collapse(unsigned long start, unsigned long end);

#endif /* _ASM_X86_PAGEATTR_H */
