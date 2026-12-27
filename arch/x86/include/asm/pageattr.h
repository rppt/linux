/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PAGEATTR_H
#define _ASM_X86_PAGEATTR_H

static inline bool cpa_is_direct_map(unsigned long addr)
{
	return addr >= PAGE_OFFSET &&
	       addr < PAGE_OFFSET + (max_pfn_mapped << PAGE_SHIFT);
}
#define cpa_is_direct_map cpa_is_direct_map

void arch_cpa_adjust_masks(struct cpa_data *cpa);
#define arch_cpa_adjust_masks arch_cpa_adjust_masks

pgprot_t arch_cpa_new_prot(struct cpa_data *cpa, struct cpa_leaf *leaf);
#define arch_cpa_new_prot arch_cpa_new_prot

bool arch_cpa_can_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf);
int arch_cpa_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf,
			void *table);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arch_cpa_flush_split(struct cpa_data *cpa);
#define arch_cpa_flush_split arch_cpa_flush_split

int arch_cpa_process_alias(struct cpa_data *cpa, unsigned long addr,
			   unsigned long pfn, unsigned long numpages);
#define arch_cpa_process_alias arch_cpa_process_alias

void arch_cpa_collapse(struct cpa_data *cpa);
#define arch_cpa_collapse arch_cpa_collapse

#endif /* _ASM_X86_PAGEATTR_H */
