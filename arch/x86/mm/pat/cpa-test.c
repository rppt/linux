// SPDX-License-Identifier: GPL-2.0
/*
 * self test for change_page_attr.
 *
 * Clears the a test pte bit on random pages in the direct mapping,
 * then reverts and compares page tables forwards and afterwards.
 */
#include <linux/kthread.h>
#include <linux/random.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/pageattr.h>
#include <linux/vmalloc.h>

/*
 * Only print the results of the first pass:
 */
static __read_mostly int print = 1;

enum {
	NTEST			= 3 * 100,
	NPAGES			= 100,
};

static unsigned long cpa_test_pfns(void)
{
	return PFN_DOWN(__pa(high_memory));
}

static pte_t *cpa_test_lookup(unsigned long addr, struct cpa_leaf *leaf)
{
	struct cpa_data cpa = { };

	return cpa_lookup(&cpa, addr, leaf);
}

static bool cpa_test_present(struct cpa_leaf *leaf)
{
	enum pgtable_level level = leaf->level;
	pte_t *kpte = leaf->kpte;

	switch (level) {
	case PGTABLE_LEVEL_PTE:
		return pte_present(ptep_get(kpte));
	case PGTABLE_LEVEL_PMD:
		return pmd_present(pmdp_get((pmd_t *)kpte));
	case PGTABLE_LEVEL_PUD:
		return pud_present(pudp_get((pud_t *)kpte));
	default:
		return false;
	}
}

static bool cpa_test_bit(struct cpa_leaf *leaf)
{
	return pgprot_val(leaf->prot) & pgprot_val(PAGE_CPA_TEST);
}

/*
 * The test bit is a software bit of the direct map, so the request needs
 * none of the preparations of the set_memory_*() wrappers.
 */
static int cpa_test_set_clr(unsigned long addr, struct page **pages,
			    int numpages, bool set)
{
	struct cpa_data cpa = {
		.addr = addr,
		.pages = pages,
		.numpages = numpages,
		.flags = pages ? CPA_REQ_PAGES_ARRAY : 0,
	};

	if (set)
		cpa.mask_set = PAGE_CPA_TEST;
	else
		cpa.mask_clr = PAGE_CPA_TEST;

	return change_page_attr(&cpa);
}

struct split_state {
	long lpg, gpg, spg;
};

static int print_split(struct split_state *s)
{
	unsigned long max_pfn = cpa_test_pfns();
	unsigned long i, missed = 0;

	s->lpg = s->gpg = s->spg = 0;
	for (i = 0; i < max_pfn; ) {
		unsigned long addr = (unsigned long)__va(i << PAGE_SHIFT);
		struct cpa_leaf leaf;

		if (!cpa_test_lookup(addr, &leaf)) {
			missed++;
			i++;
			continue;
		}

		if (leaf.level == PGTABLE_LEVEL_PUD)
			s->gpg++;
		else if (leaf.level == PGTABLE_LEVEL_PMD)
			s->lpg++;
		else
			s->spg++;
		i += leaf.size >> PAGE_SHIFT;
	}
	if (print) {
		printk(KERN_INFO " 4k %lu large %lu gb %lu miss %lu\n",
			s->spg, s->lpg, s->gpg, missed);
	}

	return 0;
}

static unsigned long addr[NTEST];
static unsigned int len[NTEST];

static struct page *pages[NPAGES];

/* Change the test bit on random pages in the direct mapping */
static int pageattr_test(void)
{
	unsigned long max_pfn = cpa_test_pfns();
	struct split_state sa, sb, sc;
	struct cpa_leaf leaf, leaf0;
	unsigned long *bm;
	int failed = 0;
	pte_t *pte;
	int i, k;
	int err;

	if (print)
		printk(KERN_INFO "CPA self-test:\n");

	bm = vzalloc((max_pfn + 7) / 8);
	if (!bm) {
		printk(KERN_ERR "CPA Cannot vmalloc bitmap\n");
		return -ENOMEM;
	}

	failed += print_split(&sa);

	for (i = 0; i < NTEST; i++) {
		unsigned long pfn = get_random_u32_below(max_pfn);

		addr[i] = (unsigned long)__va(pfn << PAGE_SHIFT);
		len[i] = get_random_u32_below(NPAGES);
		len[i] = min_t(unsigned long, len[i], max_pfn - pfn - 1);

		if (len[i] == 0)
			len[i] = 1;

		for (k = 0; k < len[i]; k++) {
			pte = cpa_test_lookup(addr[i] + k*PAGE_SIZE, &leaf);
			if (!pte || pgprot_val(leaf.prot) == 0 ||
			    !cpa_test_present(&leaf)) {
				addr[i] = 0;
				break;
			}
			if (k == 0) {
				leaf0 = leaf;
			} else {
				if (pgprot_val(leaf.prot) !=
					pgprot_val(leaf0.prot)) {
					len[i] = k;
					break;
				}
			}
			if (test_bit(pfn + k, bm)) {
				len[i] = k;
				break;
			}
			__set_bit(pfn + k, bm);
			pages[k] = pfn_to_page(pfn + k);
		}
		if (!addr[i] || !k) {
			addr[i] = 0;
			continue;
		}

		switch (i % 2) {
		case 0:
			err = cpa_test_set_clr(addr[i], NULL, len[i], true);
			break;

		case 1:
			err = cpa_test_set_clr(0, pages, len[i], true);
			break;
		}


		if (err < 0) {
			printk(KERN_ERR "CPA %d failed %d\n", i, err);
			failed++;
		}

		pte = cpa_test_lookup(addr[i], &leaf);
		if (!pte || !cpa_test_bit(&leaf)) {
			printk(KERN_ERR "CPA %lx: bad pte %Lx\n", addr[i],
				pte ? (u64)pgprot_val(leaf.prot) : 0ULL);
			failed++;
		}
		if (pte && leaf.level != PGTABLE_LEVEL_PTE) {
			printk(KERN_ERR "CPA %lx: unexpected level %d\n",
				addr[i], leaf.level);
			failed++;
		}

	}
	vfree(bm);

	failed += print_split(&sb);

	for (i = 0; i < NTEST; i++) {
		if (!addr[i])
			continue;
		pte = cpa_test_lookup(addr[i], &leaf);
		if (!pte) {
			printk(KERN_ERR "CPA lookup of %lx failed\n", addr[i]);
			failed++;
			continue;
		}
		err = cpa_test_set_clr(addr[i], NULL, len[i], false);
		if (err < 0) {
			printk(KERN_ERR "CPA reverting failed: %d\n", err);
			failed++;
		}
		pte = cpa_test_lookup(addr[i], &leaf);
		if (!pte || cpa_test_bit(&leaf)) {
			printk(KERN_ERR "CPA %lx: bad pte after revert %Lx\n",
				addr[i],
				pte ? (u64)pgprot_val(leaf.prot) : 0ULL);
			failed++;
		}

	}

	failed += print_split(&sc);

	if (failed) {
		WARN(1, KERN_ERR "NOT PASSED. Please report.\n");
		return -EINVAL;
	} else {
		if (print)
			printk(KERN_INFO "ok.\n");
	}

	return 0;
}

static int do_pageattr_test(void *__unused)
{
	while (!kthread_should_stop()) {
		schedule_timeout_interruptible(HZ*30);
		if (pageattr_test() < 0)
			break;
		if (print)
			print--;
	}
	return 0;
}

static int start_pageattr_test(void)
{
	struct task_struct *p;

	p = kthread_create(do_pageattr_test, NULL, "pageattr-test");
	if (!IS_ERR(p))
		wake_up_process(p);
	else
		WARN_ON(1);

	return 0;
}
device_initcall(start_pageattr_test);
