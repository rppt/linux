/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_LOONGARCH_PAGEATTR_H
#define _ASM_LOONGARCH_PAGEATTR_H

int arch_cpa_check_range(struct cpa_data *cpa);
#define arch_cpa_check_range arch_cpa_check_range

#endif /* _ASM_LOONGARCH_PAGEATTR_H */
