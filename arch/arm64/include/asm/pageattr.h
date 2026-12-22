/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_ARM64_PAGEATTR_H
#define _ASM_ARM64_PAGEATTR_H

#define arch_cpa_can_split arch_cpa_can_split
bool arch_cpa_can_split(const struct cpa_leaf *leaf);
void arch_cpa_split_leaf(struct cpa_leaf *leaf, void *table);

#endif /* _ASM_ARM64_PAGEATTR_H */
