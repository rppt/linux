/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_PAGEATTR_H
#define __ASM_PAGEATTR_H

#define cpa_is_direct_map(addr)	__is_lm_address(__tag_reset(addr))

int arch_cpa_split_leaf(struct cpa_data *cpa, struct cpa_leaf *leaf,
			void *table);
#define arch_cpa_split_leaf arch_cpa_split_leaf

void arm64_pageattr_update_ops(void);

#endif /* __ASM_PAGEATTR_H */
