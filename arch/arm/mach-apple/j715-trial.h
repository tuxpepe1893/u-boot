// SPDX-License-Identifier: GPL-2.0+
/* Trial U-Boot only. The configured, signed U-Boot must stay unchanged.
 * Include from arch/arm/mach-apple/board.c after apple_seed_has_pk().
 * The release build must supply independently approved, signed-image pins.
 */
#include <mapmem.h>
#include <u-boot/sha256.h>
#include "j715-trial-pins.h"

#define J715_STAGE2 "m1n1/j715-try.bin"
#define J715_UKI "EFI/BOOT/J715TRY.EFI"
#define J715_SPENT "spent\n" J715_STAGE2 "\n"

_Static_assert(sizeof(j715_prior) == SHA256_SUM_LEN, "prior pin length");
_Static_assert(sizeof(j715_candidate) == SHA256_SUM_LEN, "candidate pin length");

static bool j715_prop(ofnode node, const char *name, const char *expected)
{
	int len;
	const char *val;

	if (!ofnode_valid(node))
		return false;
	val = ofnode_get_property(node, name, &len);
	return val && len == (int)strlen(expected) + 1 &&
	       !memcmp(val, expected, len);
}

static bool j715_spent(const char *dev)
{
	char buf[sizeof(J715_SPENT) - 1];
	loff_t size, got;

	return !fs_set_blk_dev("nvme", dev, FS_TYPE_FAT) &&
	       !fs_size("aura-try", &size) && size == sizeof(buf) &&
	       !fs_set_blk_dev("nvme", dev, FS_TYPE_FAT) &&
	       !fs_read("aura-try", map_to_sysmem(buf), 0, sizeof(buf), &got) &&
	       got == size && !memcmp(buf, J715_SPENT, sizeof(buf));
}

/* Use the stock, bounded load path including its LMB and EFI device handling.
 * Check the exact memory buffer that bootefi will receive. Never load again
 * between this check and bootefi. A digest never substitutes for db/dbx.
 */
static bool j715_uki(char *dev, char *path, const u8 *pin)
{
	u8 digest[SHA256_SUM_LEN];
	char limit[17];
	char *args[] = {"load", "nvme", dev, env_get("kernel_addr_r"), path, limit};
	ulong addr = env_get_hex("kernel_addr_r", 0);
	loff_t size;
	void *image;
	size_t bytes;

	if (!addr || !args[3] || fs_set_blk_dev("nvme", dev, FS_TYPE_FAT) ||
	    fs_size(path, &size) || size < 1 || size > SZ_128M)
		return false;
	snprintf(limit, sizeof(limit), "%lx", (ulong)size);
	efi_clear_bootdev();
	if (do_load(NULL, 0, ARRAY_SIZE(args), args, FS_TYPE_FAT))
		return false;
	efi_get_image_parameters(&image, &bytes);
	if (!image || bytes != (size_t)size || map_to_sysmem(image) != addr)
		return false;
	sha256_csum_wd(image, bytes, digest, CHUNKSZ_SHA256);
	return !memcmp(digest, pin, sizeof(digest));
}

/* A reconfig name alone does not imply a second, usable Linux resource.
 * Require the J715 layout after Aura publishes its WD2 handoff. This checks
 * the description only. It does not prove that the watchdog is running.
 */
static bool j715_wdt_resources(ofnode wdt)
{
	static const char names[] = "wdt\0reconfig";
	fdt_size_t primary_size, route_size;
	fdt_addr_t primary, route;
	const char *list;
	int len;

	list = ofnode_get_property(wdt, "reg-names", &len);
	if (!list || len != (int)sizeof(names) || memcmp(list, names, sizeof(names)) ||
	    ofnode_read_size(wdt, "u-boot,noautostart") != 0 ||
	    ofnode_read_size(wdt, "reg") != 4 * sizeof(u64))
		return false;

	primary = ofnode_get_addr_size_index(wdt, 0, &primary_size);
	if (primary != 0x3882b0000ULL || primary_size != 0x4000)
		return false;
	route = ofnode_get_addr_size_index(wdt, 1, &route_size);
	return route && route != FDT_ADDR_T_NONE && !(route & 3) &&
	       route_size == sizeof(u32) &&
	       (route < primary || route >= primary + 0x30);
}

static bool j715_trial_ready(void)
{
	ofnode top = ofnode_path("/chosen/aurora,boot-security");
	ofnode chosen = ofnode_path("/chosen");
	ofnode wdt = ofnode_path("/soc/watchdog@3882b0000");
	char *dev = asahi_esp_devpart();
	static const u8 zero[SHA256_SUM_LEN];

	if (!IS_ENABLED(CONFIG_EFI_SECURE_BOOT) ||
	    !IS_ENABLED(CONFIG_EFI_AURORA_MEASURE) ||
	    !CONFIG_IS_ENABLED(ENV_IS_NOWHERE) ||
	    !apple_boot_enforced() || !apple_seed_has_pk() ||
	    !of_machine_is_compatible("apple,j715") ||
	    !ofnode_valid(wdt) || !ofnode_is_enabled(wdt) ||
	    !ofnode_device_is_compatible(wdt, "apple,t8132-wdt") ||
	    !ofnode_read_bool(wdt, "u-boot,noautostart") ||
	    ofnode_stringlist_search(wdt, "reg-names", "reconfig") != 1 ||
	    !j715_wdt_resources(wdt) ||
	    !j715_prop(top, "stage", "stage2") ||
	    !j715_prop(top, "policy", "enforce") ||
	    !j715_prop(top, "state", "verified") ||
	    !j715_prop(top, "flavour", "secure") ||
	    !j715_prop(top, "stage1-flavour", "secure") ||
	    !j715_prop(chosen, "aurora,trial", J715_STAGE2) ||
	    !j715_prop(chosen, "aurora,efi-system-partition", j715_esp_uuid) ||
	    !uuid_str_valid(j715_esp_uuid) || !dev || !*dev || asahi_esp_moved ||
	    strcasecmp(asahi_esp_uuid, j715_esp_uuid) ||
	    !memcmp(j715_prior, zero, sizeof(zero)) ||
	    !memcmp(j715_candidate, zero, sizeof(zero)) ||
	    !memcmp(j715_prior, j715_candidate, sizeof(zero)))
		return false;

	return efi_init_obj_list() == EFI_SUCCESS &&
	       efi_secure_boot_enabled() && !efi_secure_boot_audit() &&
	       j715_spent(dev) &&
	       j715_uki(dev, ASAHI_EFI_LOADER, j715_prior) &&
	       j715_uki(dev, J715_UKI, j715_candidate);
}

static int do_j715_trial(struct cmd_tbl *cmdtp, int flag, int argc,
			 char *const argv[])
{
	return j715_trial_ready() ? CMD_RET_SUCCESS : CMD_RET_FAILURE;
}

U_BOOT_CMD(j715_trial, 1, 0, do_j715_trial,
	   "select the pinned J715 trial UKI after Aura spends its attempt", "");
