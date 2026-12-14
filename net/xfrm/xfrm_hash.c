// SPDX-License-Identifier: GPL-2.0
/* xfrm_hash.c: Common hash table code.
 *
 * Copyright (C) 2006 David S. Miller (davem@davemloft.net)
 */

#include <linux/slab.h>
#include <linux/xfrm.h>

#include "xfrm_hash.h"

struct hlist_head *xfrm_hash_alloc(unsigned int sz)
{
	return kvzalloc(sz, GFP_KERNEL);
}

void xfrm_hash_free(struct hlist_head *n, unsigned int sz)
{
	kvfree(n);
}
