/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_ARM64_PAGEATTR_H
#define _ASM_ARM64_PAGEATTR_H

const struct cpa_arch_info *arch_cpa_setup(void);
#define arch_cpa_setup arch_cpa_setup

bool arch_cpa_can_split_leaf(const struct cpa_leaf *leaf);
int arch_cpa_split_leaf(const struct cpa_leaf *leaf, void *table,
			unsigned long *size);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arch_cpa_flush_alias(const struct cpa_span *changed);
#define arch_cpa_flush_alias arch_cpa_flush_alias

/* The lazy MMU mode of arm64 allows sleeping */
static inline void arch_cpa_begin(void)
{
	lazy_mmu_mode_enable();
}

static inline void arch_cpa_end(void)
{
	lazy_mmu_mode_disable();
}
#define arch_cpa_begin arch_cpa_begin

#endif /* _ASM_ARM64_PAGEATTR_H */
