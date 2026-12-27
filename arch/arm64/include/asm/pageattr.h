/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_ARM64_PAGEATTR_H
#define _ASM_ARM64_PAGEATTR_H

void arch_cpa_adjust_masks(struct cpa_data *cpa);
#define arch_cpa_adjust_masks arch_cpa_adjust_masks

bool arch_cpa_can_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf);
int arch_cpa_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf,
			void *table);
#define arch_cpa_split_leaf arch_cpa_split_leaf

int arch_cpa_process_alias(struct cpa_data *cpa, unsigned long addr,
			   unsigned long pfn, unsigned long numpages);
#define arch_cpa_process_alias arch_cpa_process_alias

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
