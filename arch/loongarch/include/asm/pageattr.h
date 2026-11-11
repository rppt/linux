/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_LOONGARCH_PAGEATTR_H
#define _ASM_LOONGARCH_PAGEATTR_H

int arch_cpa_init_op(struct cpa_data *cpa, const struct cpa_op_prot *prot);
#define arch_cpa_init_op arch_cpa_init_op

#endif /* _ASM_LOONGARCH_PAGEATTR_H */
