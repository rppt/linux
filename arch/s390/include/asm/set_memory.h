/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASMS390_SET_MEMORY_H
#define _ASMS390_SET_MEMORY_H

#define arch_set_memory_masks arch_set_memory_masks
#include <asm-generic/set_memory.h>

#define __SET_MEMORY_FUNC(fname)					\
static inline int __##fname(void *start, void *end)			\
{									\
	unsigned long numpages;						\
									\
	numpages = (end - start) >> PAGE_SHIFT;				\
	return fname((unsigned long)start, numpages);			\
}

__SET_MEMORY_FUNC(set_memory_ro)
__SET_MEMORY_FUNC(set_memory_rw)
__SET_MEMORY_FUNC(set_memory_nx)
__SET_MEMORY_FUNC(set_memory_x)
__SET_MEMORY_FUNC(set_memory_rox)
__SET_MEMORY_FUNC(set_memory_rw_nx)
__SET_MEMORY_FUNC(set_memory_pte)

bool kernel_page_present(struct page *page);

#endif
