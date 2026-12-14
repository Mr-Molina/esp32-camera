//! Binary entrypoint for `esp32-cam-bootloader`.

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

// DEVIATION R8-8: Bare-metal no_std attribute for Xtensa/RISC-V targets.
// Approved by Jose Molina on 2026-12-12.
#![cfg_attr(any(target_arch = "xtensa", target_arch = "riscv32"), no_std)]
// DEVIATION R8-8: Bare-metal no_main attribute for Xtensa/RISC-V targets.
// Approved by Jose Molina on 2026-12-12.
#![cfg_attr(any(target_arch = "xtensa", target_arch = "riscv32"), no_main)]
// DEVIATION R8-8: Experimental asm feature for Xtensa inline assembly.
// Approved by Jose Molina on 2026-12-12.
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

/// Reset entry called by the 1st-stage Mask ROM.
///
/// The ROM enters on its own stack (around `0x3FFE_0000..0x3FFE_4000`),
/// which lies inside the application DRAM load window. Before any Rust code
/// runs, this masks Xtensa CPU interrupts (`rsil` + `wsr.intenable = 0`),
/// switches `a1` (SP) to `_stack_top` in bootloader-reserved DRAM, discards
/// the ROM's register-window frames so a later window overflow can never spill
/// into memory that application segments are copied over, and zeroes
/// `[_bss_start, _bss_end)` in assembly outside Rust's provenance model.
///
/// # Safety
///
/// Must be entered exclusively as the ESP32 2nd-stage reset vector from the
/// 1st-stage Mask ROM (PRO CPU single-core, `PS.WOE = 1`, windowed `callx8`
/// entry). Calling `_start` from Rust code destroys caller register windows,
/// resets `a1` (SP), and zeroes `.bss`.
// DEVIATION R9-1: Bare-metal reset vector requires unsafe extern "C" entry.
// Approved by Jose Molina on 2026-12-12.
// DEVIATION R8-8: Target architecture gate selects Xtensa reset entry.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Reset vector ABI requires a naked/assembly-initialized
// entry point before any Rust stack or `.bss` invariants exist.
#[cfg(target_arch = "xtensa")]
#[no_mangle]
pub unsafe extern "C" fn _start() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports the 16-byte aligned
    // stack top and the 8-byte aligned `.bss` bounds inside bootloader DRAM.
    extern "C" {
        static _stack_top: u8;
        static _bss_start: u8;
        static _bss_end: u8;
    }

    // DEVIATION R9-1: Inline asm required for Xtensa stack/window/bss init.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask interrupts, move SP to `_stack_top`, clear prior
    // register windows, and zero `.bss` in asm before Rust code runs.
    // SAFETY: Runs first at reset; `_stack_top` (0x3FFF_7FF0) is 16-byte
    // aligned with >= 0x2000 free below; `[_bss_start, _bss_end)` is 8-byte
    // aligned inside `dram_seg` below `_stack_bottom`. `a8`..`a11` are not
    // clobbered by `callx4`. `nomem` is omitted as a memory barrier; `noreturn`
    // prevents observing modified registers.
    unsafe {
        core::arch::asm!(
            "rsil a0, 15",
            "movi a0, 0",
            "wsr.intenable a0",
            "rsync",
            "rsr.windowbase a0",
            "ssl a0",
            "movi a0, 1",
            "sll a0, a0",
            "wsr.windowstart a0",
            "rsync",
            "movi a0, 0",
            "mov a1, a8",
            "2:",
            "bgeu a10, a11, 3f",
            "s32i a0, a10, 0",
            "addi a10, a10, 4",
            "j 2b",
            "3:",
            "callx4 a9",
            in("a8") core::ptr::addr_of!(_stack_top) as usize,
            in("a9") start_rust as extern "C" fn() -> !,
            in("a10") core::ptr::addr_of!(_bss_start) as usize,
            in("a11") core::ptr::addr_of!(_bss_end) as usize,
            options(noreturn),
        );
    }
}

/// RISC-V reset entry called by the 1st-stage Mask ROM.
///
/// Masks machine interrupts, switches `sp` to `_stack_top` in bootloader DRAM,
/// zeroes `[_bss_start, _bss_end)`, and jumps to `start_rust`.
///
/// # Safety
///
/// Must be entered exclusively as the RISC-V 2nd-stage reset vector from the
/// 1st-stage Mask ROM.
// DEVIATION R9-1: Bare-metal reset vector requires unsafe extern "C" entry.
// Approved by Jose Molina on 2026-12-12.
// DEVIATION R8-8: Target architecture gate selects RISC-V reset entry.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Reset vector ABI requires a naked/assembly-initialized
// entry point before any Rust stack or `.bss` invariants exist.
#[cfg(target_arch = "riscv32")]
#[no_mangle]
pub unsafe extern "C" fn _start() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports the 16-byte aligned
    // stack top and the 8-byte aligned `.bss` bounds inside bootloader DRAM.
    extern "C" {
        static _stack_top: u8;
        static _bss_start: u8;
        static _bss_end: u8;
    }

    // DEVIATION R9-1: Inline asm required for RISC-V stack/bss init.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Interrupts must be masked, `sp` moved to `_stack_top`,
    // and `.bss` zeroed in assembly before any Rust code accesses static
    // storage.
    // SAFETY: Runs first at reset with `_stack_top` 16-byte aligned and
    // `[_bss_start, _bss_end)` 8-byte aligned inside `dram_seg`.
    unsafe {
        core::arch::asm!(
            "csrw mie, zero",
            "csrci mstatus, 8",
            "mv sp, a0",
            "2:",
            "bgeu a1, a2, 3f",
            "sw zero, 0(a1)",
            "addi a1, a1, 4",
            "j 2b",
            "3:",
            "jr a3",
            in("a0") core::ptr::addr_of!(_stack_top) as usize,
            in("a1") core::ptr::addr_of!(_bss_start) as usize,
            in("a2") core::ptr::addr_of!(_bss_end) as usize,
            in("a3") start_rust as extern "C" fn() -> !,
            options(noreturn),
        );
    }
}

/// Rust-side reset continuation running on the bootloader stack.
///
/// `_start` masks interrupts, switches `sp` to `_stack_top`, and zeroes
/// `[_bss_start, _bss_end)` in assembly before calling this function, so all
/// `.bss` statics are initialized before any Rust code executes.
// DEVIATION R8-8: Target arch gate enables embedded Rust continuation.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R8-8: Target-only ELF metadata note for xtask validation.
// Approved by Jose Molina on 2026-12-13.
// DEVIATION R8-8: Target-only ELF metadata note for xtask validation.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[link_section = ".note.esp_boot_cfg"]
#[no_mangle]
#[used]
pub static ESP_BOOT_CFG_NOTE: [u8; 16] = esp32_cam_bootloader::config::encode_boot_cfg_note(
    esp32_cam_bootloader::soc::ACTIVE_SOC.chip_id(),
    esp32_cam_bootloader::soc::ACTIVE_SOC.bootloader_flash_offset(),
    esp32_cam_bootloader::config::ACTIVE_BOOT_CONFIG.part_offset,
    esp32_cam_bootloader::config::active_journal_sectors(),
);

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline(never)]
extern "C" fn start_rust() -> ! {
    // DEVIATION R8-8: Retain .note.esp_boot_cfg metadata under fat LTO.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    let _ = core::hint::black_box(&ESP_BOOT_CFG_NOTE);
    esp32_cam_bootloader::run_bootloader()
}

// DEVIATION R8-8: Target arch gate provides bare-metal panic handler.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // JUSTIFICATION: Mask ROM UART0 flush drains pending bytes before reset
    // without requiring the `RomCache` singleton.
    // SAFETY: Matches Mask ROM `STATUS uart_tx_flush(uint8_t)` in `linkall.x`.
    extern "C" {
        fn uart_tx_flush(uart_no: u8) -> i32;
    }

    // DEVIATION R9-1: Panic reset steals TargetWdtMmio to record breadcrumb.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Diverging panic handler records a forensic breadcrumb and
    // triggers a software reset even if `TargetWdtMmio` was already claimed.
    // SAFETY: Single-core boot CPU with interrupts masked; execution diverges
    // immediately inside `sw_reset_and_halt`.
    let mut wdt = unsafe { esp32_cam_bootloader::TargetWdtMmio::steal() };
    esp32_cam_bootloader::record_boot_stage(&mut wdt, esp32_cam_bootloader::BOOT_FAIL_PANIC);
    // DEVIATION R9-1: Mask ROM uart_tx_flush FFI call requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Drain UART0 TX FIFO before reset latches.
    // SAFETY: Valid UART ID 0; return status is ignored on panic.
    let _ = unsafe { uart_tx_flush(0) }; // Intentionally ignore flush status.
    esp32_cam_bootloader::sw_reset_and_halt(&mut wdt)
}

// DEVIATION R8-8: Host placeholder main for non-embedded build checks.
// Approved by Jose Molina on 2026-12-12.
#[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
fn main() {
    // Host executable placeholder for workspace compilation verification.
}

#[cfg(test)]
mod tests {
    /// Models the exact Xtensa `_start` `.bss` zeroing loop:
    /// `2: bgeu a10, a11, 3f; s32i a0, a10, 0; addi a10, a10, 4; j 2b; 3:`.
    fn run_xtensa_bss_zero_loop(
        dram: &mut [u32],
        base_addr: u32,
        bss_start: u32,
        bss_end: u32,
    ) -> usize {
        let mut a10 = bss_start;
        let a11 = bss_end;
        let mut writes = 0usize;
        while a10 < a11 {
            let byte_offset = a10.checked_sub(base_addr).expect("a10 below DRAM base");
            assert_eq!(byte_offset % 4, 0, "s32i requires 4-byte alignment");
            let word_idx = (byte_offset / 4) as usize;
            dram[word_idx] = 0;
            a10 = a10.wrapping_add(4);
            writes += 1;
        }
        writes
    }

    #[test]
    fn start_zeros_bss_in_asm_before_rust_entry() {
        let full_src = include_str!("main.rs");
        let prod_src = full_src
            .split("#[cfg(test)]")
            .next()
            .expect("main.rs must contain production source before #[cfg(test)]");

        let asm_start = prod_src
            .find("core::arch::asm!(")
            .expect("_start must contain inline assembly block");
        let asm_block = &prod_src[asm_start..];
        let asm_end = asm_block
            .find(");")
            .expect("inline assembly block must terminate with `);`");
        let asm_block = &asm_block[..asm_end];

        let bgeu_pos = asm_block
            .find("bgeu a10, a11, 3f")
            .expect("_start asm must guard .bss loop with bgeu");
        let store_pos = asm_block
            .find("s32i a0, a10, 0")
            .expect("_start asm must zero .bss words with s32i");
        let step_pos = asm_block
            .find("addi a10, a10, 4")
            .expect("_start asm must advance cursor by 4 bytes");
        let call_pos = asm_block
            .find("callx4 a9")
            .expect("_start asm must transfer control via callx4");

        assert!(
            bgeu_pos < store_pos && store_pos < step_pos && step_pos < call_pos,
            ".bss zeroing loop must execute inside _start before callx4 enters start_rust"
        );
        assert!(
            !prod_src.contains("cursor.add("),
            "production code must not advance .bss pointer with inbounds pointer::add"
        );
        assert!(
            !prod_src.contains("write_volatile"),
            "production code must not zero .bss via Rust write_volatile across linker symbols"
        );
        assert!(
            !prod_src.contains("static mut _bss_"),
            "linker .bss symbols must not be declared as Rust static mut objects"
        );
        assert!(
            asm_block.contains("options(noreturn)")
                && !asm_block.contains("nomem")
                && !asm_block.contains("readonly"),
            "_start asm block must use options(noreturn) without nomem/readonly"
        );
    }

    #[test]
    fn bss_asm_loop_handles_empty_minimal_multi_word_and_inverted_bounds() {
        const BASE: u32 = 0x3FFF_0000;
        const CANARY: u32 = 0xDEAD_BEEF;

        // Empty .bss: start == end -> 0 stores, all words untouched.
        let mut dram = [CANARY; 8];
        let writes = run_xtensa_bss_zero_loop(&mut dram, BASE, BASE + 4, BASE + 4);
        assert_eq!(writes, 0);
        assert_eq!(dram, [CANARY; 8]);

        // Minimal 8-byte aligned .bss (2 words, matching linkall.x ALIGN(8)):
        // zeroes both words without touching pre/post canaries.
        let mut dram = [CANARY; 6];
        let writes = run_xtensa_bss_zero_loop(&mut dram, BASE, BASE + 4, BASE + 12);
        assert_eq!(writes, 2);
        assert_eq!(dram, [CANARY, 0, 0, CANARY, CANARY, CANARY]);

        // Multi-word aligned .bss (16 words / 64 bytes) bounded by canaries.
        let mut dram = [CANARY; 18];
        let writes = run_xtensa_bss_zero_loop(&mut dram, BASE, BASE + 4, BASE + 68);
        assert_eq!(writes, 16);
        assert_eq!(dram[0], CANARY);
        assert!(dram[1..17].iter().all(|&word| word == 0));
        assert_eq!(dram[17], CANARY);

        // Inverted bounds (start > end): bgeu exits immediately with 0 stores.
        let mut dram = [CANARY; 4];
        let writes = run_xtensa_bss_zero_loop(&mut dram, BASE, BASE + 12, BASE + 4);
        assert_eq!(writes, 0);
        assert_eq!(dram, [CANARY; 4]);
    }

    #[test]
    fn start_is_unsafe_masks_interrupts_and_panic_records_breadcrumb() {
        let prod_src = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("main.rs production source");
        assert!(prod_src.contains("pub unsafe extern \"C\" fn _start() -> !"));
        let rsil_pos = prod_src
            .find("rsil a0, 15")
            .expect("_start must mask interrupts with rsil");
        let intenable_pos = prod_src
            .find("wsr.intenable a0")
            .expect("_start must clear INTENABLE");
        let winstart_pos = prod_src
            .find("wsr.windowstart a0")
            .expect("_start must reset WINDOWSTART");
        assert!(rsil_pos < intenable_pos && intenable_pos < winstart_pos);

        let panic_fn = prod_src
            .split("fn panic(")
            .nth(1)
            .expect("panic handler must exist");
        assert!(panic_fn.contains("TargetWdtMmio::steal()"));
        assert!(panic_fn.contains("BOOT_FAIL_PANIC"));
        assert!(panic_fn.contains("uart_tx_flush(0)"));
        assert!(panic_fn.contains("sw_reset_and_halt(&mut wdt)"));
        assert!(!prod_src.contains(concat!("#", "[allow(")));
    }
}
