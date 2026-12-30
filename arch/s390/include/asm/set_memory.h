/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASMS390_SET_MEMORY_H
#define _ASMS390_SET_MEMORY_H

#include <linux/types.h>
#include <vdso/page.h>

int __must_check set_memory_ro(unsigned long addr, int numpages);
int __must_check set_memory_rw(unsigned long addr, int numpages);
int __must_check set_memory_nx(unsigned long addr, int numpages);
int __must_check set_memory_x(unsigned long addr, int numpages);
int __must_check set_memory_rox(unsigned long addr, int numpages);
int __must_check set_memory_4k(unsigned long addr, int numpages);

/*
 * Generate a variant of each set_memory() function:
 *
 * __set_memory_yy(void *start, void *end);
 *
 * It exists for convenience to avoid the usual (unsigned long) casts.
 */
#define __SET_MEMORY_FUNC(fname)					\
static inline int __must_check __##fname(void *start, void *end)	\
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
__SET_MEMORY_FUNC(set_memory_4k)

struct page;

int set_direct_map_invalid_noflush(struct page *page, unsigned int nr);
int set_direct_map_default_noflush(struct page *page, unsigned int nr);
bool kernel_page_present(struct page *page);

#endif
