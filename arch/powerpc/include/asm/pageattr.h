/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_POWERPC_PAGEATTR_H
#define _ASM_POWERPC_PAGEATTR_H

pgprot_t arch_cpa_new_prot(const struct cpa_data *cpa,
			   const struct cpa_leaf *leaf);
#define arch_cpa_new_prot arch_cpa_new_prot

#endif /* _ASM_POWERPC_PAGEATTR_H */
