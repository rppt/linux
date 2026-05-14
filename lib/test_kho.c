// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Test module for KHO - worst case performance evaluation
 * Copyright (c) 2025 Microsoft Corporation.
 *
 * Authors:
 *   Saurabh Sengar <ssengar@microsoft.com>
 *   Mike Rapoport <rppt@kernel.org>
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/kexec.h>
#include <linux/libfdt.h>
#include <linux/memblock.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/vmalloc.h>
#include <linux/kexec_handover.h>
#include <linux/kho/abi/kexec_handover.h>

#include <net/checksum.h>

#define KHO_TEST_MAGIC	0x4b484f21	/* KHO! */
#define KHO_TEST_FDT	"kho_test"
#define KHO_TEST_COMPAT "kho-test-v1"

/* Number of large contiguous ranges to allocate from memblock */
#define KHO_TEST_NR_RANGES	2

/*
 * Amount of memory to allocate for worst-case test (per range).
 * Configurable via kho_test_mem= kernel parameter.
 * Default: 1GB per range (4GB total).
 */
static unsigned long kho_test_range_size __initdata = SZ_1G;

static int __init kho_test_mem_setup(char *str)
{
	kho_test_range_size = memparse(str, NULL);
	return 1;
}
__setup("kho_test_mem=", kho_test_mem_setup);

struct kho_test_range {
	phys_addr_t base;
	unsigned long size;
	unsigned long nr_preserved; /* number of preserved (even) pages */
};

struct kho_test_state {
	unsigned int nr_folios;
	struct folio **folios;
	phys_addr_t *folios_info;
	struct kho_vmalloc folios_info_phys;
	int nr_folios_preserved;
	struct folio *fdt;
	__wsum csum;

	/* Early init ranges for worst-case pattern */
	struct kho_test_range ranges[KHO_TEST_NR_RANGES];
	unsigned int nr_ranges;
	bool early_init_done;
};

static struct kho_test_state kho_test_state;

static void kho_test_unpreserve_data(struct kho_test_state *state)
{
	for (int i = 0; i < state->nr_folios_preserved; i++)
		kho_unpreserve_folio(state->folios[i]);

	kho_unpreserve_vmalloc(&state->folios_info_phys);
	vfree(state->folios_info);
}

static int kho_test_preserve_data(struct kho_test_state *state)
{
	struct kho_vmalloc folios_info_phys;
	phys_addr_t *folios_info;
	int err;

	folios_info = vmalloc_array(state->nr_folios, sizeof(*folios_info));
	if (!folios_info)
		return -ENOMEM;

	err = kho_preserve_vmalloc(folios_info, &folios_info_phys);
	if (err)
		goto err_free_info;

	state->folios_info_phys = folios_info_phys;
	state->folios_info = folios_info;

	for (int i = 0; i < state->nr_folios; i++) {
		struct folio *folio = state->folios[i];
		unsigned int order = folio_order(folio);

		folios_info[i] = virt_to_phys(folio_address(folio)) | order;
		err = kho_preserve_folio(folio);
		if (err)
			goto err_unpreserve;
		state->nr_folios_preserved++;
	}

	return 0;

err_unpreserve:
	/*
	 * kho_test_unpreserve_data frees folio_info, bail out immediately to
	 * avoid double free
	 */
	kho_test_unpreserve_data(state);
	return err;

err_free_info:
	vfree(folios_info);
	return err;
}

static int kho_test_prepare_fdt(struct kho_test_state *state, ssize_t fdt_size)
{
	const char compatible[] = KHO_TEST_COMPAT;
	unsigned int magic = KHO_TEST_MAGIC;
	void *fdt = folio_address(state->fdt);
	int err;

	err = fdt_create(fdt, fdt_size);
	err |= fdt_finish_reservemap(fdt);
	err |= fdt_begin_node(fdt, "");
	err |= fdt_property(fdt, "compatible", compatible, sizeof(compatible));
	err |= fdt_property(fdt, "magic", &magic, sizeof(magic));

	err |= fdt_begin_node(fdt, "data");
	err |= fdt_property(fdt, "nr_folios", &state->nr_folios,
			    sizeof(state->nr_folios));
	err |= fdt_property(fdt, "folios_info", &state->folios_info_phys,
			    sizeof(state->folios_info_phys));
	err |= fdt_property(fdt, "csum", &state->csum, sizeof(state->csum));
	err |= fdt_end_node(fdt);

	err |= fdt_end_node(fdt);
	err |= fdt_finish(fdt);

	return err;
}

static int kho_test_preserve(struct kho_test_state *state)
{
	ssize_t fdt_size;
	int err;

	fdt_size = state->nr_folios * sizeof(phys_addr_t) + PAGE_SIZE;
	state->fdt = folio_alloc(GFP_KERNEL, get_order(fdt_size));
	if (!state->fdt)
		return -ENOMEM;

	pr_info("fdt order: %d\n", get_order(fdt_size));

	err = kho_preserve_folio(state->fdt);
	if (err)
		goto err_free_fdt;

	err = kho_test_preserve_data(state);
	if (err)
		goto err_unpreserve_fdt;

	err = kho_test_prepare_fdt(state, fdt_size);
	if (err)
		goto err_unpreserve_data;

	err = kho_add_subtree(KHO_TEST_FDT, folio_address(state->fdt),
			      fdt_totalsize(folio_address(state->fdt)));
	if (err)
		goto err_unpreserve_data;

	return 0;

err_unpreserve_data:
	kho_test_unpreserve_data(state);
err_unpreserve_fdt:
	kho_unpreserve_folio(state->fdt);
err_free_fdt:
	folio_put(state->fdt);
	return err;
}

/*
 * Worst-case data generation using pages from early memblock allocation.
 * Every second page from pre-allocated ranges is preserved, creating
 * maximum fragmentation in the KHO radix tree.
 */
static int kho_test_generate_data(struct kho_test_state *state)
{
	__wsum csum = 0;
	unsigned int r;

	if (!state->early_init_done) {
		pr_err("early init was not done, cannot generate data\n");
		return -EINVAL;
	}

	for (r = 0; r < state->nr_ranges; r++) {
		struct kho_test_range *range = &state->ranges[r];
		unsigned long pfn = PHYS_PFN(range->base);
		unsigned long nr_pages = range->size >> PAGE_SHIFT;
		unsigned long p;

		for (p = 0; p < nr_pages; p += 2) {
			struct page *page = pfn_to_page(pfn + p);
			struct folio *folio = page_folio(page);
			void *addr = page_address(page);

			state->folios[state->nr_folios++] = folio;
			memset(addr, (pfn + p) & 0xff, PAGE_SIZE);
			csum = csum_partial(addr, PAGE_SIZE, csum);
		}
	}

	state->csum = csum;
	return 0;
}

static int kho_test_save(void)
{
	struct kho_test_state *state = &kho_test_state;
	unsigned long max_nr = 0;
	struct folio **folios;
	unsigned int r;
	int err;

	/* Count total preserved pages across all ranges */
	for (r = 0; r < state->nr_ranges; r++)
		max_nr += state->ranges[r].nr_preserved;

	if (!max_nr) {
		pr_err("no pages to preserve\n");
		return -EINVAL;
	}

	folios = kvmalloc_objs(*state->folios, max_nr);
	if (!folios)
		return -ENOMEM;
	state->folios = folios;

	err = kho_test_generate_data(state);
	if (err)
		goto err_free_folios;

	pr_info("preserving %u pages from %u ranges\n",
		state->nr_folios, state->nr_ranges);

	err = kho_test_preserve(state);
	if (err)
		goto err_free_folios;

	return 0;

err_free_folios:
	kvfree(folios);
	return err;
}

static int kho_test_restore_data(const void *fdt, int node)
{
	const struct kho_vmalloc *folios_info_phys;
	const unsigned int *nr_folios;
	phys_addr_t *folios_info;
	const __wsum *old_csum;
	__wsum csum = 0;
	int len;

	node = fdt_path_offset(fdt, "/data");

	nr_folios = fdt_getprop(fdt, node, "nr_folios", &len);
	if (!nr_folios || len != sizeof(*nr_folios))
		return -EINVAL;

	old_csum = fdt_getprop(fdt, node, "csum", &len);
	if (!old_csum || len != sizeof(*old_csum))
		return -EINVAL;

	folios_info_phys = fdt_getprop(fdt, node, "folios_info", &len);
	if (!folios_info_phys || len != sizeof(*folios_info_phys))
		return -EINVAL;

	folios_info = kho_restore_vmalloc(folios_info_phys);
	if (!folios_info)
		return -EINVAL;

	for (int i = 0; i < *nr_folios; i++) {
		unsigned int order = folios_info[i] & ~PAGE_MASK;
		phys_addr_t phys = folios_info[i] & PAGE_MASK;
		unsigned int size = PAGE_SIZE << order;
		struct folio *folio;

		folio = kho_restore_folio(phys);
		if (!folio)
			break;

		if (folio_order(folio) != order)
			break;

		csum = csum_partial(folio_address(folio), size, csum);
		folio_put(folio);
	}

	vfree(folios_info);

	if (csum != *old_csum)
		return -EINVAL;

	return 0;
}

static int kho_test_restore(phys_addr_t fdt_phys)
{
	void *fdt = phys_to_virt(fdt_phys);
	const unsigned int *magic;
	int node, len, err;

	node = fdt_path_offset(fdt, "/");
	if (node < 0)
		return -EINVAL;

	if (fdt_node_check_compatible(fdt, node, KHO_TEST_COMPAT))
		return -EINVAL;

	magic = fdt_getprop(fdt, node, "magic", &len);
	if (!magic || len != sizeof(*magic))
		return -EINVAL;

	if (*magic != KHO_TEST_MAGIC)
		return -EINVAL;

	err = kho_test_restore_data(fdt, node);
	if (err)
		return err;

	return 0;
}

/*
 * kho_test_early_init - allocate worst-case memory layout from memblock.
 *
 * Called from mm_core_init() on the first (non-KHO) boot to allocate
 * large contiguous ranges and free every other page, creating maximum
 * fragmentation for the KHO radix tree on the subsequent kexec'd boot.
 */
void __init kho_test_early_init(void)
{
	struct kho_test_state *state = &kho_test_state;
	unsigned int r;

	/* Only run on first boot (preparing for kexec), not on KHO boot */
	if (is_kho_boot())
		return;

	if (!kho_is_enabled())
		return;

	pr_info("early init: allocating %u ranges of %lu bytes\n",
		KHO_TEST_NR_RANGES, kho_test_range_size);

	for (r = 0; r < KHO_TEST_NR_RANGES; r++) {
		struct kho_test_range *range = &state->ranges[r];
		unsigned long nr_pages, p;
		phys_addr_t base;

		base = memblock_phys_alloc(kho_test_range_size, PAGE_SIZE);
		if (!base) {
			pr_warn("early init: failed to allocate range %u\n", r);
			break;
		}

		range->base = base;
		range->size = kho_test_range_size;
		nr_pages = kho_test_range_size >> PAGE_SHIFT;

		/* /\* Free every odd page back to memblock *\/ */
		/* for (p = 1; p < nr_pages; p += 2) */
		/* 	memblock_phys_free(base + p * PAGE_SIZE, PAGE_SIZE); */

		range->nr_preserved = (nr_pages + 1) / 2;
		state->nr_ranges++;
	}

	if (state->nr_ranges) {
		unsigned long total_preserved = 0;

		for (r = 0; r < state->nr_ranges; r++)
			total_preserved += state->ranges[r].nr_preserved;

		state->early_init_done = true;
		pr_info("early init: %u ranges, %lu pages to preserve\n",
			state->nr_ranges, total_preserved);
	}
}

static int __init kho_test_init(void)
{
	phys_addr_t fdt_phys;
	int err;

	if (!kho_is_enabled())
		return 0;

	err = kho_retrieve_subtree(KHO_TEST_FDT, &fdt_phys, NULL);
	if (!err) {
		err = kho_test_restore(fdt_phys);
		if (err)
			pr_err("KHO restore failed\n");
		else
			pr_info("KHO restore succeeded\n");

		return err;
	}

	if (err != -ENOENT) {
		pr_warn("failed to retrieve %s FDT: %d\n", KHO_TEST_FDT, err);
		return err;
	}

	if (!kho_test_state.early_init_done) {
		pr_info("no early init data, skipping save\n");
		return 0;
	}

	return kho_test_save();
}
module_init(kho_test_init);

static void kho_test_cleanup(void)
{
	struct kho_test_state *state = &kho_test_state;

	/* unpreserve and free the data stored in folios */
	kho_test_unpreserve_data(state);
	for (int i = 0; i < state->nr_folios; i++)
		folio_put(state->folios[i]);

	kvfree(state->folios);

	/* Unpreserve and release the FDT folio */
	kho_unpreserve_folio(state->fdt);
	folio_put(state->fdt);
}

static void __exit kho_test_exit(void)
{
	if (kho_test_state.fdt) {
		kho_remove_subtree(folio_address(kho_test_state.fdt));
		kho_test_cleanup();
	}
}
module_exit(kho_test_exit);

MODULE_AUTHOR("Mike Rapoport <rppt@kernel.org>");
MODULE_DESCRIPTION("KHO test module");
MODULE_LICENSE("GPL");
