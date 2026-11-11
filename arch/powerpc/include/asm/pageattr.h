/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_POWERPC_PAGEATTR_H
#define _ASM_POWERPC_PAGEATTR_H

void arch_cpa_flush(struct cpa_data *cpa);
#define arch_cpa_flush arch_cpa_flush

int arch_cpa_init_op(struct cpa_data *cpa, const struct cpa_op_prot *prot);
#define arch_cpa_init_op arch_cpa_init_op

#endif /* _ASM_POWERPC_PAGEATTR_H */
