//
// SPDX-FileCopyrightText: 2026 Roger Ortiz <roger@r0rt1z2.com>
// SPDX-FileCopyrightText: 2026 SoulSpark <spark_soul@mail.ru>
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <board_ops.h>
#include <lib/spoof.h>
#include <lib/bootloader_message.h>
#include <arch/arm.h>
#include <wdt/mtk_wdt.h>

// Bootloader lock spoofing, added on top of the init-only baseline.
//
// Runtime patches, all gated behind is_spoofing_enabled():
//   1. seccfg_get_lock_state reports LKS_LOCK to TEE/Keymaster.
//   2. LK's own AVB gate is neutralised so the locked report does not make
//      it demand image authentication (which a patched LK cannot pass).
//   3. androidboot.verifiedbootstate is forced to orange for the kernel.
//   4. Fastboot security/unlock gates and download policy are relaxed so
//      fastboot remains usable while the spoofed state reports locked.
//
// Boot warning patches are unconditional: the orange-state helper and the
// dm-verity corruption warning are visual-only and otherwise add a 5-second
// delay/prompt on unlocked/custom boot setups.
//
// platform_init() runs the DTBO/AVB security flow before its own ENV init
// call (0x48203B84), and the env-init-done printf is after that. Waiting for
// the stock env init would therefore apply the spoofing patches too late.
// stage1 has already initialized storage, so board_early_init() runs the
// stock ENV init early and NOPs the later duplicate call. That keeps the
// stock env parsing/checksum semantics while making get_env() usable before
// platform_init() runs.
//
// The DTBO auth bypass is not env-gated and must be installed from
// board_early_init(): the stock platform_init() path loads and authenticates
// dtbo before ENV init even runs, so installing it later would be too late.
//
// The custom fastboot menu is installed from board_late_init() only when
// the bootloader was entered in fastboot mode, matching the other MediaTek
// Realme/LK targets.
//
// --- androidboot.verifiedbootstate ----------------------------------------
//
// The dispatch function at 0x4825D00C reads a state index and selects one of
// four string stubs with a tbb table:
//
//   0x4825D00C: push  {r3, lr}
//   0x4825D00E: ldr   r3, [pc, #68]   ; literal at 0x4825D054 -> __add_pc base
//   0x4825D010: add   r3, pc          ; -> 0x0010FE78 + 0x4825D014 = 0x4836CE8C
//   0x4825D012: ldr   r3, [r3, #0]
//   0x4825D014: ldr   r3, [r3, #0]   ; <-- state index; PATCHED HERE
//   0x4825D016: cmp   r3, #3
//   0x4825D018: bhi   0x4825D02A      ; index > 3 appends nothing
//   0x4825D01A: tbb   [pc, r3]
//   0x4825D01E: 14 02 0e 08          ; table
//
// index -> branch target -> string:
//   0 -> 0x4825D046 -> androidboot.verifiedbootstate=green   (0x482CCAC0)
//   1 -> 0x4825D022 -> androidboot.verifiedbootstate=yellow  (0x482CCA74)
//   2 -> 0x4825D03A -> androidboot.verifiedbootstate=orange  (0x482CCA4C)
//   3 -> 0x4825D02E -> androidboot.verifiedbootstate=red     (0x482CCA9C)
//
// A v21 build wrote movs r3, #0 (0x2300) here assuming index 0 was orange. Index 0
// is green, so the patch ran but changed nothing observable: the device is already
// in state 0. Orange is index 2, i.e. 0x2302.
//
// The state global's literal 0x0010FE78 occurs at exactly one place in the image
// (0x4825D054), so this function is its only reader and forcing the index here
// cannot desynchronise any other consumer. The cmp/bhi guard is left intact and
// index 2 passes it.
//
// Deliberately applied as patch 3 in apply_spoof_patches() below:
//   PATCH_MEM(0x4825D014, 0x2302);
//
// Do NOT edit the four .rodata strings in place. They are selected by pointer, and
// overwriting them previously caused Tier9 boot-loops.

#define LK_DTBO_IMG_AUTH_REQUIRED_CALL 0x48234858
#define LK_IMG_AUTH_REQUIRED_ADDR      0x4821BA18
#define LK_IMG_AUTH_REQUIRED_CALL2     0x482752A6
#define LK_DL_POLICY_ADDR              0x4821BA24
#define LK_FASTBOOT_CMD_GATE           0x48231584
#define LK_FASTBOOT_FAIL_SECURITY      0x482315EE
#define LK_FASTBOOT_FAIL_LOCKED        0x482315FA
#define LK_GET_SBOOT_STATE_ADDR        0x48285D74
#define LK_SECCFG_INIT_ADDR            0x48286B2C
#define LK_SECCFG_PTR_ADDR             0x4836D0E4
#define LK_SECCFG_LOCK_STATE_OFFSET    0x0C
#define LK_DTBO_UNLOCKED_SBOOT_STATE   0x1
#define LK_ENV_INIT_ADDR               0x48264D60
#define LK_ENV_INIT_CALL               0x48203B84
#define LK_ORANGE_WARNING_ADDR         0x4825CE94
#define LK_DM_VERITY_WARNING_ADDR      0x48274D78

// Stock MTK partition API, already initialized by platform_init()/init_storage.
// stage1 uses the same partition_read() to load kaeru from 'lk'. Use stock's
// table instead of kaeru's GPT parser here because this device has 4096-byte
// UFS logical blocks, while lib/storage's GPT parser assumes 512-byte blocks.
#define LK_PARTITION_READ_ADDR         0x48265F54
#define LK_PARTITION_WRITE_ADDR        0x482660A0

// load_dtbo_buffer_by_name calls img_auth_required(policy_idx) at
// 0x48234858 and only takes its raw-DTBO path when the result is zero.
// That path already handles Android DTBO (big-endian magic 0xd7b7ab1e,
// big-endian total_size, total_size < 0x8000001) and passes the buffer
// starting at the magic to parse_dtbo_tbl.
//
// The default security policy still demands SBC authentication for dtbo
// on an unlocked device (sboot_state=1, lock_state=3), which makes a raw
// DTBO fail with 0x7027. Skip only that dtbo auth gate when the device is
// actually unlocked; otherwise keep the stock policy result (and its MTK
// SBC verification) untouched.
//
// Read the real lock state directly because spoof patch 1 below replaces
// seccfg_get_lock_state (0x48286B68) while spoofing is enabled. The state
// we read is the same seccfg field get_vfy_policy consumes.
static uint32_t dtbo_img_auth_required(uint32_t policy_idx) {
    uint32_t sboot_state = 0;
    uint32_t lock_state = LKS_LOCK;

    ((int (*)(uint32_t *))(LK_GET_SBOOT_STATE_ADDR | 1))(&sboot_state);

    if (((int (*)(void))(LK_SECCFG_INIT_ADDR | 1))() == 0) {
        uint32_t seccfg = *(volatile uint32_t *)LK_SECCFG_PTR_ADDR;
        if (seccfg)
            lock_state = *(volatile uint32_t *)(seccfg + LK_SECCFG_LOCK_STATE_OFFSET);
    }

    if (sboot_state == LK_DTBO_UNLOCKED_SBOOT_STATE && lock_state == LKS_UNLOCK)
        return 0;

    return ((uint32_t (*)(uint32_t))(LK_IMG_AUTH_REQUIRED_ADDR | 1))(policy_idx);
}

// --- Custom fastboot menu ------------------------------------------------
//
// Stock cupida LK only draws "[Fastboot Mode]" and waits for USB commands.
// Spawn a small polled menu when booted into fastboot so the keys can also
// continue to system, reboot to recovery, or power off the device, like the
// other Realme/MediaTek kaeru targets.
//
// Addresses resolved from the stock cupida LK image:
//   0x48249090  video_clean_screen()
//   0x48249078  video_get_rows()
//   0x48248E24  video_set_cursor(row, col)
//   0x48205EC8  mt_disp_show_boot_logo()
//   0x4826DB48  mdelay(ms)  (thunk to 0x4826DB2C)
//   0x482326BC  stock fastboot "continue" command handler
//   0x482328F8  stock fastboot "reboot-recovery" command handler
//   0x4822017C  mt_power_off() (new PMIC shutdown routine)

#define FB_MENU_VOLUME_UP   17
#define FB_MENU_VOLUME_DOWN 1
#define FB_MENU_POWER_KEY   8

static void fb_video_clean_screen(void) {
    ((void (*)(void))(0x48249090 | 1))();
}

static int fb_video_get_rows(void) {
    return ((int (*)(void))(0x48249078 | 1))();
}

static void fb_video_set_cursor(int row, int col) {
    ((void (*)(int, int))(0x48248E24 | 1))(row, col);
}

static void fb_mt_disp_show_boot_logo(void) {
    ((void (*)(void))(0x48205EC8 | 1))();
}

static void fb_mdelay(unsigned long msecs) {
    ((void (*)(unsigned long))(0x4826DB48 | 1))(msecs);
}

static void fb_cmd_continue(void) {
    ((void (*)(void))(0x482326BC | 1))();
}

static void fb_cmd_reboot_recovery(void) {
    ((void (*)(void))(0x482328F8 | 1))();
}

static void fb_mt_power_off(void) {
    ((void (*)(void))(0x4822017C | 1))();
}

static void fb_show_basic_menu(void) {
    fb_video_clean_screen();
    fb_mt_disp_show_boot_logo();
    fb_video_set_cursor(fb_video_get_rows() / 2, 0);
    video_printf("========= Fastboot Mode ========= \n");
    video_printf("--------------------------------- \n");
    video_printf("BL Spoof    - %s\n", is_spoofing_enabled() ? "Enabled" : "Disabled");
    video_printf("Volume UP   - Continue to System  \n");
    video_printf("Volume Down - Reboot to Recovery  \n");
    video_printf("Power Key   - Turn OFF Device     \n");
    video_printf("--------------------------------- \n");
    video_printf("\n");
}

static int fb_menu_thread(void *arg) {
    (void)arg;

    mtk_wdt_disable();
    fb_show_basic_menu();
    fb_mdelay(2500);

    for (;;) {
        if (mtk_detect_key(FB_MENU_VOLUME_UP)) {
            fb_video_clean_screen();
            fb_mdelay(50);
            fb_video_set_cursor(fb_video_get_rows() / 2, 0);
            video_printf("Booting to system... Please Wait\n");
            fb_cmd_continue();
        } else if (mtk_detect_key(FB_MENU_VOLUME_DOWN)) {
            fb_video_clean_screen();
            fb_mdelay(50);
            fb_video_set_cursor(fb_video_get_rows() / 2, 0);
            video_printf("Rebooting to Recovery... Please Wait\n");
            fb_mdelay(1500);
            fb_cmd_reboot_recovery();
        } else if (mtk_detect_key(FB_MENU_POWER_KEY)) {
            fb_video_clean_screen();
            fb_mdelay(50);
            fb_video_set_cursor(fb_video_get_rows() / 2, 0);
            video_printf("Turning OFF... Please Wait\n");
            fb_mdelay(1500);
            fb_mt_power_off();
        } else {
            fb_mdelay(50);
        }
    }

    return 0;
}

static void fb_thread_inject(void) {
#ifdef CONFIG_THREAD_SUPPORT
    thread_t *thr = thread_create("kaeru_fbmenu", fb_menu_thread, NULL,
                                  DEFAULT_PRIORITY, DEFAULT_STACK_SIZE);
    if (!thr) {
        video_printf("Can't create thread and you are in Fastboot mode now !\n");
        return;
    }
    thread_resume(thr);
#else
    video_printf("Thread skipped and you are in Fastboot mode now !\n");
#endif
}

// Applies the env-gated spoofing patches before platform_init() starts its
// security/AVB flow. get_env() is usable because board_early_init() has
// already run the stock ENV init.
static void apply_spoof_patches(void) {
    printf("Kaeru: bootloader lock spoofing enabled.\n");

    // --- 1. Report LKS_LOCK to TEE/Keymaster -------------------------
    // seccfg_get_lock_state (0x48286B68), verified Thumb:
    //   movs r1, #4    (0x2104) LKS_LOCK
    //   str  r1, [r0]  (0x6001) *lock_state = 4
    //   movs r0, #0    (0x2000) return 0 / SUCCESS
    //   bx   lr        (0x4770)
    PATCH_MEM(0x48286B68, 0x2104, 0x6001, 0x2000, 0x4770);

    // --- 2. Stop LK from enforcing AVB because of that lock state ----
    // Reporting LKS_LOCK makes LK demand image authentication, which a
    // patched LK cannot satisfy. v18 died here:
    //   [SEC_POLICY] lock_state = 0x4
    //   [avb] img_auth_required = 1
    //   ERROR: vbmeta: Public key used to sign data rejected.
    //   panic ... ASSERT at boot_info.c:617: g_boot_info.hdr_loaded
    //
    // FUN_48274E70 computes img_auth_required from get_vfy_policy and
    // prints it. Its only two callers are 0x48275012 and 0x482752A6.
    // The consumer normalises the first result immediately:
    //   0x48275012: bl   0x48274E70
    //   0x48275016: clz  r6, r0
    //   0x4827501C: lsrs r6, r6, #5
    // clz(x)>=26 for every x!=0, so (clz(x)>>5)&1 is 1 only when x==0.
    // r6 is therefore "auth not required". Replacing the call with
    // "movs r0, #0" (0x2000) makes r6 = 1 unconditionally, so LK loads
    // boot/recovery without verifying vbmeta, while patch 1 above still
    // reports lock_state 0x4 to TEE.
    //
    // Patch the second caller as well; it checks the result for zero, so
    // leaving it stock sends the spoofed path into the auth-required
    // rollback flow after the boot state turns green.
    //
    // The bl is two halfwords (0xF7FF 0xFF2D). v19 wrote only the first
    // one, so 0xFF2D survived and desynced the stream into a bogus
    // vpmin.u32 + bge.w; LK hung at the realme logo instead. Both
    // halfwords must be replaced, hence the trailing nop.
    PATCH_MEM(0x48275012, 0x2000, 0xBF00);
    PATCH_MEM(LK_IMG_AUTH_REQUIRED_CALL2, 0x2000, 0xBF00);

    // --- 3. Report unlocked state to the kernel cmdline ------------------
    // 0x4825D014 is `ldr r3, [r3, #0]` inside the androidboot.verifiedbootstate
    // dispatch at 0x4825D00C. It loads the state index that the tbb table at
    // 0x4825D01E then selects:
    //   0 -> green   1 -> yellow   2 -> orange   3 -> red
    // v21 wrote movs r3, #0 here, which is green — the state this device is
    // already in, so it looked like a no-op. Orange is index 2. The `cmp r3,#3`
    // / `bhi` guard at 0x4825D016 is untouched and index 2 passes it.
    //
    // The state global's __add_pc literal 0x0010FE78 appears at exactly one
    // place in the image (0x4825D054), so this function is its only reader and
    // forcing the index cannot desynchronise another subsystem.
    //
    // This is independent of patch 1: the lock_state spoof goes to TEE/Keymaster,
    // this only changes the string the kernel sees. Unlocked devices report
    // orange, so 2 is also the semantically correct value.
    PATCH_MEM(0x4825D014, 0x2302);

    // --- 4. Keep fastboot usable while the spoofed state reports locked ---
    // seccfg_get_lock_state is the common lock-state source in LK. Once it
    // reports LKS_LOCK, LK's fastboot checks reject commands and may exit
    // fastboot mode. The checks live in the fastboot command processor:
    //   - bypass its security/locked branches (0x48231494: branch at
    //     0x48231584 straight to the handler setup, and NOP the two
    //     fastboot_fail calls at 0x482315EE / 0x482315FA for "not support on
    //     security" / "not allowed in locked state");
    //   - force get_dl_policy (0x4821BA24) to return 0 so flashing is not
    //     treated as download-forbidden while spoofed.
    //
    // Do not patch img_auth_required (0x4821BA18) itself: the DTBO helper
    // above falls back to the stock policy for locked devices.
    //
    // 0x48247FA0 must never be touched: it is the CCCI modem-load wrapper
    // (logs "[ccci] using default loading method" or branches to the full
    // loader at 0x48261204), not a fastboot unlock check. Forcing it to return
    // leaves the modem image unloaded and kills all CCCI/mobile-network
    // devices even though the Android system itself still boots.
    PATCH_MEM(LK_FASTBOOT_CMD_GATE, 0xE006);
    NOP(LK_FASTBOOT_FAIL_SECURITY, 2);
    NOP(LK_FASTBOOT_FAIL_LOCKED, 2);
    FORCE_RETURN(LK_DL_POLICY_ADDR, 0);
}

// Visual-only warnings that otherwise add a 5-second delay/prompt on boot.
// Keep these independent of lock-state spoofing.
static void apply_boot_warning_patches(void) {
    // 0x4825CFBC dispatches on the LK boot-state global; state 2 calls the
    // helper at 0x4825CE94 to draw "Orange State", "Your device has been
    // unlocked and can't be trusted", and wait 5000 ms. Make that helper
    // return 0 so only orange is skipped (yellow/red paths are untouched).
    FORCE_RETURN(LK_ORANGE_WARNING_ADDR, 0);

    // 0x48274D78 draws "dm-verity corruption / Your device is corrupt" and
    // waits up to 5 seconds for a key before powering off. It is visual-only
    // here; match the other targets and skip it.
    FORCE_RETURN(LK_DM_VERITY_WARNING_ADDR, 0);
}

void board_early_init(void) {
    printf("Entering early init for Realme X7 Max 5G (cupida)\n");

    // Must run regardless of spoofing: an unlocked device has to boot a
    // raw custom dtbo even when lock-state spoofing is disabled.
    // Installed here because platform_init() loads dtbo before late init.
    PATCH_CALL(LK_DTBO_IMG_AUTH_REQUIRED_CALL, (void *)dtbo_img_auth_required, TARGET_THUMB);

    apply_boot_warning_patches();

    // Initialise the environment now (storage is ready from stage1) so
    // is_spoofing_enabled() works before platform_init()'s AVB flow. Skip
    // the stock call at 0x48203B84 so it does not run a second time.
    ((void (*)(void))(LK_ENV_INIT_ADDR | 1))();
    PATCH_MEM(LK_ENV_INIT_CALL, 0xBF00, 0xBF00);

    if (is_spoofing_enabled()) {
        apply_spoof_patches();
    } else {
        printf("Kaeru: bootloader lock spoofing disabled.\n");
    }
}

// Android writes bootonce-bootloader to misc for adb reboot bootloader.
// Stock cupida LK only checks boot-recovery, --reason= and boot-fastboot,
// so pick up the fastboot-target AOSP commands here, before the stock boot
// app runs, and consume the one-shot command.
static bool handle_bootloader_message(void) {
    static struct bootloader_message boot;

    long read = ((long (*)(const char *, long long, void *, size_t))
                 (LK_PARTITION_READ_ADDR | 1))("misc", 0, &boot, sizeof(boot));
    if (read != (long)sizeof(boot)) {
        printf("Failed to read misc bootloader message\n");
        return false;
    }

    if (!strncasecmp(boot.command, "bootonce-bootloader", 19) ||
        !strncasecmp(boot.command, "boot-bootloader", 15)) {
        set_bootmode(BOOTMODE_FASTBOOT);
        memset(boot.command, 0, sizeof(boot.command));

        long written = ((long (*)(const char *, long long, void *, size_t))
                        (LK_PARTITION_WRITE_ADDR | 1))("misc", 0, &boot,
                                                       sizeof(boot));
        if (written != (long)sizeof(boot))
            printf("Failed to clear misc bootloader message\n");
        return true;
    }

    if (!strncasecmp(boot.command, "fastboot_please", 15)) {
        set_bootmode(BOOTMODE_FASTBOOT);
        return true;
    }

    return false;
}

void board_late_init(void) {
    printf("Entering late init for Realme X7 Max 5G (cupida)\n");

    handle_bootloader_message();

    fastboot_publish("is-spoofing", is_spoofing_enabled() ? "1" : "0");
    fastboot_register("oem bldr_spoof", cmd_spoof_bootloader_lock, 1);

    if (get_bootmode() == BOOTMODE_FASTBOOT)
        fb_thread_inject();
}
