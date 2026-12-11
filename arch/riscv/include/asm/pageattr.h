/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_RISCV_PAGEATTR_H
#define _ASM_RISCV_PAGEATTR_H

#ifdef CONFIG_64BIT
#define arch_cpa_can_split arch_cpa_can_split
bool arch_cpa_can_split(const struct cpa_leaf *leaf);
void arch_cpa_split_leaf(struct cpa_leaf *leaf, void *table);
#endif

#endif /* _ASM_RISCV_PAGEATTR_H */
