/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_POWERPC_SET_MEMORY_H
#define _ASM_POWERPC_SET_MEMORY_H

#define SET_MEMORY_NP	4	/* Set memory non present */
#define SET_MEMORY_P	5	/* Set memory present */

int change_memory_attr(unsigned long addr, int numpages, long action);

int __must_check set_memory_ro(unsigned long addr, int numpages);
int __must_check set_memory_rw(unsigned long addr, int numpages);
int __must_check set_memory_nx(unsigned long addr, int numpages);
int __must_check set_memory_x(unsigned long addr, int numpages);

static inline int __must_check set_memory_np(unsigned long addr, int numpages)
{
	return change_memory_attr(addr, numpages, SET_MEMORY_NP);
}

static inline int __must_check set_memory_p(unsigned long addr, int numpages)
{
	return change_memory_attr(addr, numpages, SET_MEMORY_P);
}

#endif
