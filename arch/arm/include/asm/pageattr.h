/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_ARM_PAGEATTR_H
#define _ASM_ARM_PAGEATTR_H

int arch_cpa_check_range(struct cpa_data *cpa);
#define arch_cpa_check_range arch_cpa_check_range

pgprot_t arch_cpa_adjust_prot(const struct cpa_leaf *leaf, pgprot_t prot);
#define arch_cpa_adjust_prot arch_cpa_adjust_prot

#endif /* _ASM_ARM_PAGEATTR_H */
