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
/// which lies inside the application DRAM load window. Because `_start` is
/// naked, no compiler prologue writes to the ROM stack before switching `a1`
/// (SP). This masks Xtensa CPU interrupts (`rsil` + `wsr.intenable = 0`),
/// discards the ROM's register-window frames so a later window overflow can
/// never spill into memory that application segments are copied over, switches
/// `a1` (SP) to `_stack_top` in bootloader-reserved DRAM, and zeroes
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
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn _start() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports the 16-byte aligned
    // stack top and the 8-byte aligned `.bss` bounds inside bootloader DRAM.
    extern "C" {
        static _stack_top: u8;
        static _bss_start: u8;
        static _bss_end: u8;
    }

    // JUSTIFICATION: Mask interrupts, clear prior register windows, move SP to
    // `_stack_top`, and zero `.bss` in naked asm before any Rust prologue runs.
    // SAFETY: Runs first at reset; `_stack_top` (0x3FFF_7FF0) is 16-byte
    // aligned with >= 0x2000 free below; `[_bss_start, _bss_end)` is 8-byte
    // aligned inside `dram_seg` below `_stack_bottom`. `a8`..`a11` are not
    // clobbered by `callx4`.
    core::arch::naked_asm!(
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
        "movi a8, {stack_top}",
        "movi a9, {start_rust}",
        "movi a10, {bss_start}",
        "movi a11, {bss_end}",
        "mov a1, a8",
        "2:",
        "bgeu a10, a11, 3f",
        "s32i a0, a10, 0",
        "addi a10, a10, 4",
        "j 2b",
        "3:",
        "callx4 a9",
        stack_top = sym _stack_top,
        start_rust = sym start_rust,
        bss_start = sym _bss_start,
        bss_end = sym _bss_end,
    )
}

/// RISC-V reset entry called by the 1st-stage Mask ROM.
///
/// Naked entrypoint: masks machine interrupts, switches `sp` to `_stack_top`
/// in bootloader DRAM, zeroes `[_bss_start, _bss_end)`, and jumps to
/// `start_rust` with zero compiler-emitted prologue on the ROM stack.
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
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn _start() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports the 16-byte aligned
    // stack top and the 8-byte aligned `.bss` bounds inside bootloader DRAM.
    extern "C" {
        static _stack_top: u8;
        static _bss_start: u8;
        static _bss_end: u8;
    }

    // JUSTIFICATION: Interrupts must be masked, `sp` moved to `_stack_top`,
    // and `.bss` zeroed in naked assembly before any Rust prologue or static
    // storage access runs.
    // SAFETY: Runs first at reset with `_stack_top` 16-byte aligned and
    // `[_bss_start, _bss_end)` 8-byte aligned inside `dram_seg`.
    core::arch::naked_asm!(
        "csrw mie, zero",
        "csrci mstatus, 8",
        "la sp, {stack_top}",
        "la a1, {bss_start}",
        "la a2, {bss_end}",
        "2:",
        "bgeu a1, a2, 3f",
        "sw zero, 0(a1)",
        "addi a1, a1, 4",
        "j 2b",
        "3:",
        "la a3, {start_rust}",
        "jr a3",
        stack_top = sym _stack_top,
        bss_start = sym _bss_start,
        bss_end = sym _bss_end,
        start_rust = sym start_rust,
    )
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

/// Byte offset of `UART_STATUS_REG` from the UART peripheral base address.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32", test))]
const UART_STATUS_OFFSET: u32 = 0x001C;

/// Mask covering `UART_TXFIFO_CNT` (`[23:16]`) and `UART_ST_UTX_OUT` (`[27:24]`).
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32", test))]
const UART_TX_BUSY_MASK: u32 = 0x0FFF_0000;

/// Maximum poll iterations when draining the active UART TX FIFO on panic.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32", test))]
const PANIC_UART_TX_DRAIN_MAX_POLLS: u32 = 500_000;

/// Returns the `UART_STATUS_REG` MMIO address to drain on panic, or `None`
/// when UART flushing is skipped (`log-none` or USB-Serial-JTAG console).
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32", test))]
const fn panic_uart_status_reg_addr(
    log_level: esp32_cam_bootloader::BootLogLevel,
    usb_jtag_enabled: bool,
    soc: &esp32_cam_bootloader::soc::SocProfile,
    uart_num: u8,
) -> Option<u32> {
    if matches!(log_level, esp32_cam_bootloader::BootLogLevel::None) || usb_jtag_enabled {
        return None;
    }
    match esp32_cam_bootloader::console::uart_base_for_soc(soc, uart_num) {
        Some(base) if base != 0 => base.checked_add(UART_STATUS_OFFSET),
        _ => None,
    }
}

/// Polls a UART status source up to `max_polls` times until `UART_TX_BUSY_MASK`
/// clears, returning `true` if the TX FIFO drained or `false` on timeout.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32", test))]
fn drain_uart_tx_bounded<F>(max_polls: u32, mut read_status: F) -> bool
where
    F: FnMut() -> u32,
{
    let mut polls = 0u32;
    while polls < max_polls {
        if (read_status() & UART_TX_BUSY_MASK) == 0 {
            return true;
        }
        polls += 1;
    }
    false
}

// DEVIATION R8-8: Target arch gate provides bare-metal panic handler.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // DEVIATION R9-1: Panic reset steals TargetWdtMmio to record breadcrumb.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Diverging panic handler records a forensic breadcrumb and
    // triggers a software reset even if `TargetWdtMmio` was already claimed.
    // SAFETY: Single-core boot CPU with interrupts masked; execution diverges
    // immediately inside `sw_reset_and_halt`.
    let mut wdt = unsafe { esp32_cam_bootloader::TargetWdtMmio::steal() };
    esp32_cam_bootloader::record_boot_stage(&mut wdt, esp32_cam_bootloader::BOOT_FAIL_PANIC);
    if let Some(status_addr) = panic_uart_status_reg_addr(
        esp32_cam_bootloader::ACTIVE_BOOT_LOG_LEVEL,
        esp32_cam_bootloader::USB_JTAG_CONSOLE_ENABLED,
        &esp32_cam_bootloader::soc::ACTIVE_SOC,
        esp32_cam_bootloader::ACTIVE_BOOT_CONFIG.uart_num,
    ) {
        let status_reg = status_addr as *const u32;
        // JUSTIFICATION: Bounded MMIO poll drains the active UART TX FIFO
        // before reset without blocking indefinitely if UART is unclocked.
        // SAFETY: `status_addr` is derived from `ACTIVE_SOC.uart{0,1}_base + 0x1C`
        // (non-zero 4-byte-aligned MMIO address) with interrupts masked.
        let _ = drain_uart_tx_bounded(PANIC_UART_TX_DRAIN_MAX_POLLS, || unsafe {
            core::ptr::read_volatile(status_reg)
        });
    }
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

        assert_eq!(
            prod_src.matches("#[unsafe(naked)]").count(),
            2,
            "both Xtensa and RISC-V _start entrypoints must be #[unsafe(naked)]"
        );
        assert!(
            !prod_src.contains("core::arch::asm!("),
            "production _start must not use non-naked core::arch::asm!"
        );
        assert!(
            !prod_src.contains("in(\"a8\")") && !prod_src.contains("in(\"a0\")"),
            "_start must load symbols directly in naked_asm! without Rust input operands"
        );

        let asm_start = prod_src
            .find("core::arch::naked_asm!(")
            .expect("_start must contain naked assembly block");
        let asm_block = &prod_src[asm_start..];
        let asm_end = asm_block
            .find(')')
            .expect("naked assembly block must terminate with `)`");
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
        assert!(panic_fn.contains("drain_uart_tx_bounded"));
        assert!(panic_fn.contains("PANIC_UART_TX_DRAIN_MAX_POLLS"));
        assert!(!prod_src.contains("uart_tx_flush"));
        assert!(panic_fn.contains("sw_reset_and_halt(&mut wdt)"));
        assert!(!prod_src.contains(concat!("#", "[allow(")));
    }

    #[test]
    fn panic_uart_status_reg_addr_respects_console_mode_and_uart_num() {
        use esp32_cam_bootloader::{soc::ESP32_PROFILE, BootLogLevel};

        assert_eq!(
            super::panic_uart_status_reg_addr(BootLogLevel::None, false, &ESP32_PROFILE, 0),
            None
        );
        assert_eq!(
            super::panic_uart_status_reg_addr(BootLogLevel::Error, true, &ESP32_PROFILE, 0),
            None
        );
        assert_eq!(
            super::panic_uart_status_reg_addr(BootLogLevel::Info, false, &ESP32_PROFILE, 0),
            Some(ESP32_PROFILE.uart0_base + super::UART_STATUS_OFFSET)
        );
        assert_eq!(
            super::panic_uart_status_reg_addr(BootLogLevel::Info, false, &ESP32_PROFILE, 1),
            Some(ESP32_PROFILE.uart1_base + super::UART_STATUS_OFFSET)
        );
        assert_eq!(
            super::panic_uart_status_reg_addr(BootLogLevel::Info, false, &ESP32_PROFILE, 2),
            None
        );
    }

    #[test]
    fn drain_uart_tx_bounded_terminates_on_idle_and_timeout() {
        assert_eq!(super::PANIC_UART_TX_DRAIN_MAX_POLLS, 500_000);

        let mut idle_polls = 0u32;
        assert!(super::drain_uart_tx_bounded(8, || {
            idle_polls += 1;
            0
        }));
        assert_eq!(idle_polls, 1);

        let mut drain_polls = 0u32;
        assert!(super::drain_uart_tx_bounded(8, || {
            drain_polls += 1;
            if drain_polls < 3 {
                super::UART_TX_BUSY_MASK
            } else {
                0
            }
        }));
        assert_eq!(drain_polls, 3);

        let mut stuck_polls = 0u32;
        assert!(!super::drain_uart_tx_bounded(5, || {
            stuck_polls += 1;
            super::UART_TX_BUSY_MASK
        }));
        assert_eq!(stuck_polls, 5);
    }
}
