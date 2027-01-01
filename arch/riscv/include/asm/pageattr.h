/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_RISCV_PAGEATTR_H
#define _ASM_RISCV_PAGEATTR_H

const struct cpa_arch_info *arch_cpa_setup(void);
#define arch_cpa_setup arch_cpa_setup

#ifdef CONFIG_64BIT
bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf);
int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size);
#define arch_cpa_split_leaf arch_cpa_split_leaf
void arch_cpa_flush_split(void);
#define arch_cpa_flush_split arch_cpa_flush_split
#endif

#endif /* _ASM_RISCV_PAGEATTR_H */
