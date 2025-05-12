// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2015, Mike Rapoport, Microsoft
 *
 * Based on e820 pmem driver:
 * Copyright (c) 2015, Christoph Hellwig.
 * Copyright (c) 2015, Intel Corporation.
 */
#include <linux/platform_device.h>
#include <linux/memory_hotplug.h>
#include <linux/libnvdimm.h>
#include <linux/module.h>
#include <linux/numa.h>
#include <linux/of.h>

#include <uapi/linux/ndctl.h>

#define NSINDEX_SIG_LEN 16
#define NSINDEX_ALIGN 256

struct namespace_index {
	char sig[NSINDEX_SIG_LEN]; /* must be "NAMESPACE_INDEX\0" */
	u32 flags; /* see flag bits below */
	u32 seq; /* sequence number for this index */
	u64 myoff; /* offset of this index in label area */
	u64 mysize; /* size of this index struct */
	u64 otheroff; /* offset of other index */
	u64 labeloff; /* offset of first label slot */
	u32 nslot; /* total number of label slots */
	u16 major; /* label area major version */
	u16 minor; /* label area minor version */
	u64 checksum; /* Fletcher64 of all fields */
	/* u8 free[]; /\* bitmap, nlabel bits *\/ */
/*
 * The size of free[] is rounded up so the total struct size
 * is a multiple of NSINDEX_ALIGN bytes. Any bits this
 * allocates beyond nlabel bits must be zero.
 */
};

#define NSLABEL_UUID_LEN 16
#define NSLABEL_NAME_LEN 64
struct namespace_label {
	u8 uuid[NSLABEL_UUID_LEN]; /* UUID per RFC 4122 */
	char name[NSLABEL_NAME_LEN]; /* optional name (NULL-terminated) */
	u32 flags; /* see flag bits below */
	u16 nlabel; /* num labels to describe this ns */
	u16 position; /* labels position in set */
	u64 isetcookie; /* interleave set cookie */
	u64 lbasize; /* LBA size in bytes or 0 for pmem */
	u64 dpa; /* DPA of NVM range on this DIMM */
	u64 rawsize; /* size of namespace */
	u32 slot; /* slot of this label in label area */
	u32 unused; /* must be zero */
};

#define NSLABEL_COUNT	((SZ_128K - 2 * NSINDEX_ALIGN) / sizeof(struct namespace_label))

struct namespace_label_storage {
	struct namespace_index ns_idx0;
	u8 __pad0[NSINDEX_ALIGN - sizeof(struct namespace_index)];

	struct namespace_index ns_idx1;
	u8 __pad1[NSINDEX_ALIGN - sizeof(struct namespace_index)];

	struct namespace_label labes[NSLABEL_COUNT];
};

/*
 * Definitions for flags mask for namespace_label struct above.
 */
#define NSLABEL_FLAG_ROLABEL 0x00000001 /* read-only label */
#define NSLABEL_FLAG_LOCAL 0x00000002 /* DIMM-local namespace */
#define NSLABEL_FLAG_BTT 0x00000004 /* namespace contains a BTT */
#define NSLABEL_FLAG_UPDATING 0x00000008 /* label being updated */

struct namespace_label_storage nsls = {
	.ns_idx0 = {
		.sig = "NAMESPACE_INDEX",
		.seq = 0,
		.myoff = 0,
		.mysize = 256,
		.otheroff = 256,
		.labeloff = 512,
		.nslot = NSLABEL_COUNT,
		.major = 1,
		.minor = 1,
	},

	.ns_idx1 = {
		.sig = "NAMESPACE_INDEX",
		.seq = 0,
		.myoff = 256,
		.mysize = 256,
		.otheroff = 0,
		.labeloff = 512,
		.nslot = NSLABEL_COUNT,
		.major = 1,
		.minor = 1,
	},
};

#define LABEL_AREA_SIZE	SZ_128K

struct pmem_emu_dimm {
	struct nvdimm *nvdimm;
	void __iomem *label_area;
};

/* static int pmem_emu_init_label_area(struct pmem_emu_dimm *dimm) */
/* { */
/*     dimm->label_area = memremap(dimm->start + dimm->size - LABEL_AREA_SIZE, */
/*                                LABEL_AREA_SIZE, MEMREMAP_WB); */
/*     if (!dimm->label_area) */
/*         return -ENOMEM; */

/*     return 0; */
/* } */


static void pmem_emu_remove(struct platform_device *pdev)
{
	struct nvdimm_bus *nvdimm_bus = platform_get_drvdata(pdev);

	nvdimm_bus_unregister(nvdimm_bus);
}

/* FIXME: allocate nd_set per region */
static struct nd_interleave_set pmem_emu_nd_set = {
	.cookie1 = 0xfd423b0b671b5172,
	.cookie2 = 0xaabce8cae35b1d8d,
};

static int pmem_emu_register_one_region(struct resource *res,
				    struct nvdimm *nvdimm,
				    struct nvdimm_bus *nvdimm_bus)
{
	struct nd_mapping_desc mapping;
	struct nd_region_desc ndr_desc;
	int nid = phys_to_target_node(res->start);

	memset(&mapping, 0, sizeof(mapping));
	mapping.nvdimm = nvdimm;
	mapping.start = 0;
	mapping.size = resource_size(res); // XXX: potential overflow?

	memset(&ndr_desc, 0, sizeof(ndr_desc));
	ndr_desc.res = res;
	ndr_desc.numa_node = numa_map_to_online_node(nid);
	ndr_desc.target_node = nid;

	ndr_desc.num_mappings = 1;
	ndr_desc.mapping = &mapping;

	ndr_desc.nd_set = &pmem_emu_nd_set;

	/* set_bit(ND_REGION_PAGEMAP, &ndr_desc.flags); */
	if (!nvdimm_pmem_region_create(nvdimm_bus, &ndr_desc))
		return -ENXIO;
	return 0;
}

static int pmem_emu_register_one(struct resource *res, void *data)
{
	unsigned long flags = 0, cmd_mask = 0;
	struct nvdimm_bus *nvdimm_bus = data;
	struct pmem_emu_dimm *dimm;
	int err;

	dimm = kzalloc(sizeof(*dimm), GFP_KERNEL);
	if (!dimm)
		return -ENOMEM;

	set_bit(NDD_LABELING, &flags);
	set_bit(NDD_REGISTER_SYNC, &flags);
	set_bit(ND_CMD_GET_CONFIG_SIZE, &cmd_mask);
	set_bit(ND_CMD_GET_CONFIG_DATA, &cmd_mask);
	set_bit(ND_CMD_SET_CONFIG_DATA, &cmd_mask);
	dimm->nvdimm = __nvdimm_create(nvdimm_bus, dimm,
				       /* dimm_attribute_groups */ NULL,
				       flags, cmd_mask, 0, NULL, "pmem-emu",
				       NULL, NULL);
	if (!dimm->nvdimm) {
		err = -ENOMEM;
		goto err_free_dimm;
	}

	err = pmem_emu_register_one_region(res, dimm->nvdimm, nvdimm_bus);
	if (err)
		goto err_remove_nvdimm;

	return 0;

err_remove_nvdimm:
	nvdimm_delete(dimm->nvdimm);
err_free_dimm:
	kfree(dimm);
	return err;
}

static int pmem_emu_cfg_data_get(struct nvdimm *nvdimm, int len,
				  struct nd_cmd_get_config_data_hdr *hdr)
{
	void *in_buf_ptr = (char *)&nsls + hdr->in_offset;

	WARN_ON(len < sizeof(*hdr));

	/* pr_info("===> GET: hdr: %px out: %px off: %x len: %d in_len: %d\n", hdr, hdr->out_buf, hdr->in_offset, len, hdr->in_length); */

	len = hdr->in_length; /* - sizeof(*hdr); */
	if (hdr->in_offset + hdr->in_length > sizeof(nsls))
		len = sizeof(nsls) - hdr->in_offset;

	/* pr_info("===> GET: out: %px in: %px len: %x\n", hdr->out_buf, in_buf_ptr, len); */
	memcpy(hdr->out_buf, in_buf_ptr, len);

	return 0;
}

static int pmem_emu_cfg_data_set(struct nvdimm *nvdimm, int len,
				  struct nd_cmd_set_config_hdr *hdr)
{
	void *out_buf_ptr = (char *)&nsls + hdr->in_offset;

	WARN_ON(len < sizeof(*hdr));

	/* pr_info("===> SET: hdr: %px out: %px off: %x len: %d in_len: %d\n", hdr, hdr->in_buf, hdr->in_offset, len, hdr->in_length); */

	len = hdr->in_length; /* - sizeof(*hdr); */
	if (hdr->in_offset + hdr->in_length > sizeof(nsls))
		len = sizeof(nsls) - hdr->in_offset;

	/* pr_info("===> SET: out: %px in: %px len: %x\n", hdr->in_buf, out_buf_ptr, len); */
	memcpy(out_buf_ptr, hdr->in_buf, len);

	return 0;
}

static int pmem_emu_nvdimm_ctl(struct nvdimm *nvdimm, unsigned int cmd,
			       void *buf, unsigned int buf_len)
{
	unsigned long cmd_mask = nvdimm_cmd_mask(nvdimm);

	if (!test_bit(cmd, &cmd_mask))
		return -ENOTTY;

	/* dump_stack(); */

	switch (cmd) {
	case ND_CMD_GET_CONFIG_SIZE:
		struct nd_cmd_get_config_size cfg = {
			.status = 0,
			.config_size = SZ_128K,
			.max_xfer = 8,
		};

		memcpy(buf, &cfg, min(sizeof(cfg), buf_len));
		/* pr_info("===> %s: GET_CONFIG_SIZE\n", __func__); */
		return 0;
	case ND_CMD_GET_CONFIG_DATA:
		/* pr_info("===> %s: GET_CONFIG_DATA: %d\n", __func__, buf_len); */
		return pmem_emu_cfg_data_get(nvdimm, buf_len, buf);
		/* print_hex_dump(KERN_INFO, "nvdimm in  ", DUMP_PREFIX_OFFSET, */
		/* 	       4, 4, buf, min_t(u32, 256, buf_len), true); */
	case ND_CMD_SET_CONFIG_DATA:
		/* pr_info("===> %s: SET_CONFIG_DATA\n", __func__); */
		return pmem_emu_cfg_data_set(nvdimm, buf_len, buf);
	default:
		return -ENOTTY;
	}
}

static int pmem_emu_ctl(struct nvdimm_bus_descriptor *nd_desc,
			 struct nvdimm *nvdimm, unsigned int cmd, void *buf,
			 unsigned int buf_len, int *cmd_rc)
{
	/*
	 * No firmware response to translate, let the transport error
	 * code take precedence.
	 */
	*cmd_rc = 0;

	if (!nvdimm)
		return -ENOTTY;
	return pmem_emu_nvdimm_ctl(nvdimm, cmd, buf, buf_len);
}

static void pmem_dump_resource(struct resource *res)
{
	pr_info("===> resource: %s at %llx-%llx\n", res->name, res->start, res->end);
	pr_info("===> size: %llx, type: %lx\n", resource_size(res), resource_type(res));
	pr_info("===> raw flags: %lx, desc %lx\n", res->flags, res->desc);
}

static int pmem_emu_probe_of(struct platform_device *pdev,
			     struct nvdimm_bus *bus, struct device_node *np)
{
	int err;

	for (int i = 0; i < pdev->num_resources; i++) {
		struct resource *res = &pdev->resource[i];

		pmem_dump_resource(res);
		err = pmem_emu_register_one(res, bus);
		if (err)
			goto err_unregister;
	}

	return 0;

err_unregister:
	/* FIXME */
	return err;
}

static int pmem_emu_probe(struct platform_device *pdev)
{
	static struct nvdimm_bus_descriptor nd_desc;
	struct device *dev = &pdev->dev;
	struct nvdimm_bus *nvdimm_bus;
	struct device_node *np;
	int rc = -ENXIO;

	pr_info("===> %s\n", __func__);

	nd_desc.provider_name = "pmem_emu";
	nd_desc.module = THIS_MODULE;
	nd_desc.ndctl = pmem_emu_ctl;
	nvdimm_bus = nvdimm_bus_register(dev, &nd_desc);
	if (!nvdimm_bus)
		goto err;

	dev_info(&pdev->dev, "%s:\n", __func__);

	np = dev_of_node(&pdev->dev);
	if (np)
		rc = pmem_emu_probe_of(pdev, nvdimm_bus, np);
	else
		rc = walk_iomem_res_desc(IORES_DESC_PERSISTENT_MEMORY_LEGACY,
					 IORESOURCE_MEM, 0, -1, nvdimm_bus,
					 pmem_emu_register_one);
	if (rc)
		goto err;

	platform_set_drvdata(pdev, nvdimm_bus);

	return 0;
err:
	nvdimm_bus_unregister(nvdimm_bus);
	dev_err(dev, "failed to register legacy persistent memory ranges\n");
	return rc;
}

#ifdef CONFIG_OF
static const struct of_device_id pmem_emu_of_matches[] = {
	{ .compatible = "pmem-region", },
	{ },
};
MODULE_DEVICE_TABLE(of, pmem_emu_of_matches);
#endif

static struct platform_driver pmem_emu_driver = {
	.probe = pmem_emu_probe,
	.remove = pmem_emu_remove,
	.driver = {
		.name = "e820_pmem",
		.of_match_table = of_match_ptr(pmem_emu_of_matches),
	},
};

module_platform_driver(pmem_emu_driver);

MODULE_ALIAS("platform:pmem_emu*");
MODULE_DESCRIPTION("NVDIMM support for e820 type-12 memory and OF pmem-dimm");
MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Microsoft Corporation");
