/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PAGEATTR_H
#define _ASM_X86_PAGEATTR_H

static inline bool cpa_is_direct_map(unsigned long addr)
{
	return addr >= PAGE_OFFSET &&
	       addr < PAGE_OFFSET + (max_pfn_mapped << PAGE_SHIFT);
}

#endif /* _ASM_X86_PAGEATTR_H */
