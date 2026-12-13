//! Build script for `esp32-cam-bootloader`.
//!
//! Generates `linkall.x` with SRAM-only memory geometry and Mask ROM symbols
//! when targeting `xtensa-esp32-none-elf`.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const SUPPORTED_XTENSA_TARGET: &str = "xtensa-esp32-none-elf";
const SUPPORTED_ESP32S2_TARGET: &str = "xtensa-esp32s2-none-elf";
const SUPPORTED_ESP32S3_TARGET: &str = "xtensa-esp32s3-none-elf";
const SUPPORTED_ESP32C3_TARGET: &str = "riscv32imc-unknown-none-elf";
const SUPPORTED_ESP32C6_TARGET: &str = "riscv32imac-unknown-none-elf";
const LINK_SEARCH_KIND: &str = "native";
const BOOTLOADER_BIN_NAME: &str = "esp32-cam-bootloader";
const NOSTARTFILES_LINK_ARG: &str = "-nostartfiles";
const LINKER_SCRIPT_LINK_ARG: &str = "-Tlinkall.x";
const ORPHAN_HANDLING_LINK_ARG: &str = "-Wl,--orphan-handling=error";
const RISCV_ORPHAN_HANDLING_LINK_ARG: &str = "--orphan-handling=error";

const LINKER_SCRIPT: &str = r#"MEMORY
{
  iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000
  dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0
}
ENTRY(_start)
PROVIDE(Cache_Read_Disable_rom = 0x40009ab8);
PROVIDE(Cache_Flush_rom = 0x40009a14);
PROVIDE(Cache_Read_Init_rom = 0x40009950);
PROVIDE(mmu_init = 0x400095a4);
PROVIDE(cache_flash_mmu_set_rom = 0x400095e0);
PROVIDE(Cache_Read_Enable_rom = 0x40009a84);
PROVIDE(uart_tx_flush = 0x40009258);
PROVIDE(ets_printf = 0x40007d54);
PROVIDE(ets_delay_us = 0x40008534);
PROVIDE(esp_rom_spiflash_attach = 0x40062a6c);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40062b64);
PROVIDE(esp_rom_spiflash_config_clk = 0x40062bc8);
PROVIDE(esp_rom_spiflash_config_param = 0x40063238);
PROVIDE(esp_rom_spiflash_read = 0x40062ed8);
PROVIDE(esp_rom_spiflash_write = 0x40062d50);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40062e78);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40062ccc);
PROVIDE(esp_rom_spiflash_read_status = 0x4006226c);
PROVIDE(esp_rom_spiflash_write_status = 0x400622f0);
PROVIDE(esp_rom_spiflash_wait_idle = 0x400622c0);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x400621b0);
PROVIDE(rom_i2c_writeReg = 0x400041a4);
PROVIDE(ets_update_cpu_frequency_rom = 0x40008550);
PROVIDE(ets_efuse_get_spiconfig = 0x40008658);
PROVIDE(gpio_matrix_in = 0x40009edc);
PROVIDE(gpio_matrix_out = 0x40009f0c);
PROVIDE(g_rom_flashchip = 0x3ffae270);
PROVIDE(g_rom_spiflash_dummy_len_plus = 0x3ffae290);
PROVIDE(rtc_get_reset_reason = 0x400081d4);
PROVIDE(calc_rtc_memory_crc = 0x40008170);
SECTIONS
{
  .iram.text : ALIGN(4)
  {
    _iram_start = ABSOLUTE(.);
    *(.literal .text .literal.* .text.*)
    . = ALIGN(4);
    _iram_end = ABSOLUTE(.);
  } > iram_seg
  .dram.data : ALIGN(16)
  {
    _data_start = ABSOLUTE(.);
    *(.rodata .rodata.* .data .data.*)
    . = ALIGN(4);
    _data_end = ABSOLUTE(.);
  } > dram_seg
  .bss (NOLOAD) : ALIGN(8)
  {
    _bss_start = ABSOLUTE(.);
    *(.bss .bss.* COMMON)
    . = ALIGN(8);
    _bss_end = ABSOLUTE(.);
  } > dram_seg
  /* Bootloader stack: grows down from _stack_top inside bootloader-reserved
     DRAM (0x3FFF0000..0x3FFF8000). dram_seg starts at 0x3FFF0030 (reserving
     the lower 0x30 bytes) and ends at _stack_bottom (0x3FFF5FF0) so MEMORY
     overflow catches any section encroaching on the stack.
     _start loads _stack_top into a1 before any Rust code runs and discards
     the ROM register-window frames, so nothing is ever written to the ROM
     stack once app segments are being copied. At least _stack_size bytes
     are guaranteed free below _stack_top. */
  _stack_top = 0x3FFF7FF0;
  _stack_size = 0x2000;
  _stack_bottom = _stack_top - _stack_size;
  ASSERT((_stack_top & 0xF) == 0, "_stack_top must be 16-byte aligned")
  ASSERT(_stack_top <= 0x3FFF8000, "_stack_top must stay inside bootloader DRAM")
  ASSERT(_data_start >= 0x3FFF0030, ".dram.data starts below reserved DRAM floor")
  ASSERT(_data_end <= _bss_start, ".dram.data overlaps .bss")
  ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom, "dram_seg overlaps the bootloader stack")
  ASSERT(_bss_end <= _stack_bottom, ".bss collides with the bootloader stack")
  ASSERT(_data_end <= _stack_bottom, ".dram.data collides with the bootloader stack")
  /* Non-allocatable compiler metadata and DWARF sections mapped explicitly
     so --orphan-handling=error rejects any unexpected allocatable section. */
  .comment 0 : { KEEP(*(.comment)) }
  .xtensa.info 0 : { *(.xtensa.info) }
  .xt.lit 0 : { *(.xt.lit .xt.lit.* .gnu.linkonce.p.*) }
  .xt.prop 0 : { *(.xt.prop .xt.prop.* .gnu.linkonce.prop.*) }
  .debug_abbrev 0 : { *(.debug_abbrev) }
  .debug_addr 0 : { *(.debug_addr) }
  .debug_aranges 0 : { *(.debug_aranges) }
  .debug_frame 0 : { *(.debug_frame) }
  .debug_info 0 : { *(.debug_info .gnu.linkonce.wi.*) }
  .debug_line 0 : { *(.debug_line .debug_line.* .debug_line_end) }
  .debug_line_str 0 : { *(.debug_line_str) }
  .debug_loc 0 : { *(.debug_loc) }
  .debug_loclists 0 : { *(.debug_loclists) }
  .debug_macinfo 0 : { *(.debug_macinfo) }
  .debug_macro 0 : { *(.debug_macro) }
  .debug_pubnames 0 : { *(.debug_pubnames) }
  .debug_pubtypes 0 : { *(.debug_pubtypes) }
  .debug_ranges 0 : { *(.debug_ranges) }
  .debug_rnglists 0 : { *(.debug_rnglists) }
  .debug_str 0 : { *(.debug_str) }
  .debug_str_offsets 0 : { *(.debug_str_offsets) }
  .debug_types 0 : { *(.debug_types) }
  /DISCARD/ :
  {
    *(.eh_frame*)
    *(.note*)
  }
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocTarget {
    Esp32,
    Esp32S2,
    Esp32S3,
    Esp32C3,
    Esp32C6,
}

impl SocTarget {
    const fn is_riscv(self) -> bool {
        matches!(self, Self::Esp32C3 | Self::Esp32C6)
    }

    const fn iram_origin(self) -> u32 {
        match self {
            Self::Esp32 => 0x4007_8000,
            Self::Esp32S2 => 0x4004_A000,
            Self::Esp32S3 => 0x403C_8700,
            Self::Esp32C3 => 0x403C_BF10,
            Self::Esp32C6 => 0x4086_B910,
        }
    }

    const fn iram_len(self) -> u32 {
        match self {
            Self::Esp32 => 0x8000,
            Self::Esp32S2 => 0xB000,
            Self::Esp32S3 => 0xA000,
            Self::Esp32C3 => 0x9800,
            Self::Esp32C6 => 0x9D00,
        }
    }

    const fn dram_origin(self) -> u32 {
        match self {
            Self::Esp32 => 0x3FFF_0030,
            Self::Esp32S2 => 0x3FFE_5000,
            Self::Esp32S3 => 0x3FCE_2700,
            Self::Esp32C3 => 0x3FCD_5710,
            Self::Esp32C6 => 0x4087_5610,
        }
    }

    const fn dram_len(self) -> u32 {
        match self {
            Self::Esp32 => 0x5FC0,
            Self::Esp32S2 => 0x5B00,
            Self::Esp32S3 | Self::Esp32C3 | Self::Esp32C6 => 0x5000,
        }
    }

    const fn stack_top(self) -> u32 {
        match self {
            Self::Esp32 => 0x3FFF_7FF0,
            Self::Esp32S2 => 0x3FFE_CB00,
            Self::Esp32S3 => 0x3FCE_96F0,
            Self::Esp32C3 => 0x3FCD_C700,
            Self::Esp32C6 => 0x4087_C600,
        }
    }

    const fn rom_provides(self) -> &'static str {
        match self {
            Self::Esp32 => "",
            Self::Esp32S2 => {
                "PROVIDE(Cache_Disable_ICache = 0x40018c2c);\n\
                 PROVIDE(Cache_Enable_ICache = 0x40018cf8);\n\
                 PROVIDE(Cache_Invalidate_ICache_All = 0x40018420);\n\
                 PROVIDE(uart_tx_flush = 0x40012b40);\n\
                 PROVIDE(ets_printf = 0x4000fee0);\n\
                 PROVIDE(ets_delay_us = 0x4000d888);\n\
                 PROVIDE(esp_rom_spiflash_attach = 0x40017004);\n\
                 PROVIDE(ets_update_cpu_frequency_rom = 0x4000d8a4);\n\
                 PROVIDE(ets_efuse_get_spiconfig = 0x4000e4a0);\n\
                 PROVIDE(rtc_get_reset_reason = 0x4000ff58);\n"
            }
            Self::Esp32S3 => {
                "PROVIDE(Cache_Disable_ICache = 0x4000186c);\n\
                 PROVIDE(Cache_Enable_ICache = 0x40001878);\n\
                 PROVIDE(Cache_Invalidate_ICache_All = 0x400016d4);\n\
                 PROVIDE(uart_tx_flush = 0x40000690);\n\
                 PROVIDE(ets_printf = 0x400005d0);\n\
                 PROVIDE(ets_delay_us = 0x40000600);\n\
                 PROVIDE(esp_rom_spiflash_read = 0x40000a20);\n\
                 PROVIDE(esp_rom_spiflash_write = 0x40000a14);\n\
                 PROVIDE(esp_rom_spiflash_write_encrypted = 0x4000096c);\n\
                 PROVIDE(esp_rom_spiflash_erase_sector = 0x400009fc);\n\
                 PROVIDE(esp_rom_spiflash_wait_idle = 0x40000960);\n\
                 PROVIDE(esp_rom_spiflash_config_param = 0x40000a50);\n\
                 PROVIDE(esp_rom_spiflash_config_clk = 0x40000a98);\n\
                 PROVIDE(esp_rom_spiflash_config_readmode = 0x40000aa4);\n\
                 PROVIDE(esp_rom_spiflash_read_status = 0x40000ab0);\n\
                 PROVIDE(esp_rom_spiflash_write_status = 0x40000ac8);\n\
                 PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000a5c);\n\
                 PROVIDE(ets_update_cpu_frequency_rom = 0x40001a4c);\n\
                 PROVIDE(ets_efuse_get_spiconfig = 0x40001f74);\n\
                 PROVIDE(rtc_get_reset_reason = 0x4000057c);\n"
            }
            Self::Esp32C3 => {
                "PROVIDE(Cache_Disable_ICache = 0x4000051c);\n\
                 PROVIDE(Cache_Enable_ICache = 0x40000520);\n\
                 PROVIDE(Cache_Invalidate_ICache_All = 0x400004d8);\n\
                 PROVIDE(uart_tx_flush = 0x40000080);\n\
                 PROVIDE(ets_printf = 0x40000040);\n\
                 PROVIDE(ets_delay_us = 0x40000050);\n\
                 PROVIDE(esp_rom_spiflash_attach = 0x40000164);\n\
                 PROVIDE(esp_rom_spiflash_read = 0x40000130);\n\
                 PROVIDE(esp_rom_spiflash_write = 0x4000012c);\n\
                 PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000110);\n\
                 PROVIDE(esp_rom_spiflash_erase_sector = 0x40000128);\n\
                 PROVIDE(esp_rom_spiflash_wait_idle = 0x4000010c);\n\
                 PROVIDE(esp_rom_spiflash_config_param = 0x40000134);\n\
                 PROVIDE(esp_rom_spiflash_config_clk = 0x40000150);\n\
                 PROVIDE(esp_rom_spiflash_config_readmode = 0x40000154);\n\
                 PROVIDE(esp_rom_spiflash_read_status = 0x40000158);\n\
                 PROVIDE(esp_rom_spiflash_write_status = 0x40000160);\n\
                 PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000138);\n\
                 PROVIDE(ets_update_cpu_frequency_rom = 0x40000588);\n\
                 PROVIDE(ets_efuse_get_spiconfig = 0x4000071c);\n\
                 PROVIDE(rtc_get_reset_reason = 0x40000018);\n"
            }
            Self::Esp32C6 => {
                "PROVIDE(Cache_Disable_ICache = 0x40000690);\n\
                 PROVIDE(Cache_Enable_ICache = 0x40000694);\n\
                 PROVIDE(Cache_Invalidate_ICache_All = 0x4000064c);\n\
                 PROVIDE(uart_tx_flush = 0x40000074);\n\
                 PROVIDE(ets_printf = 0x40000028);\n\
                 PROVIDE(ets_delay_us = 0x40000040);\n\
                 PROVIDE(esp_rom_spiflash_read = 0x40000150);\n\
                 PROVIDE(esp_rom_spiflash_write = 0x4000014c);\n\
                 PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000114);\n\
                 PROVIDE(esp_rom_spiflash_erase_sector = 0x40000144);\n\
                 PROVIDE(esp_rom_spiflash_wait_idle = 0x40000110);\n\
                 PROVIDE(esp_rom_spiflash_config_param = 0x40000160);\n\
                 PROVIDE(esp_rom_spiflash_config_clk = 0x40000178);\n\
                 PROVIDE(esp_rom_spiflash_config_readmode = 0x4000017c);\n\
                 PROVIDE(esp_rom_spiflash_read_status = 0x40000180);\n\
                 PROVIDE(esp_rom_spiflash_write_status = 0x40000188);\n\
                 PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000164);\n\
                 PROVIDE(ets_update_cpu_frequency_rom = 0x40000048);\n\
                 PROVIDE(rtc_get_reset_reason = 0x40000018);\n"
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TargetAction {
    SkipHost,
    EmitLinkerScript(SocTarget),
}

#[derive(Debug, PartialEq, Eq)]
enum BuildError {
    MissingTarget,
    UnsupportedXtensaTarget(String),
    MissingOutDir,
    InvalidOutDir,
    WritableIramSeg,
    UnboundedDramSeg,
    InvalidDramSectionOrder,
    MissingDramFloorAssert,
    MissingStackBoundAssert,
    MissingCommentSection,
    WriteLinkerScript { path: PathBuf, detail: String },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget => write!(f, "TARGET environment variable is not set"),
            Self::UnsupportedXtensaTarget(triple) => write!(
                f,
                "unsupported Xtensa target '{triple}'; ESP32 Mask ROM linker script only \
                 supports '{SUPPORTED_XTENSA_TARGET}'"
            ),
            Self::MissingOutDir => write!(f, "OUT_DIR environment variable is not set"),
            Self::InvalidOutDir => write!(
                f,
                "OUT_DIR is empty, non-UTF-8, or contains forbidden control characters"
            ),
            Self::WritableIramSeg => write!(f, "iram_seg must be read/execute-only (RX), not RWX"),
            Self::UnboundedDramSeg => write!(
                f,
                "dram_seg must start at 0x3FFF0030 with LENGTH = 0x5FC0 bounded below _stack_bottom"
            ),
            Self::InvalidDramSectionOrder => write!(
                f,
                ".dram.data must precede .bss (NOLOAD) without a top-level MAX location assignment"
            ),
            Self::MissingDramFloorAssert => write!(
                f,
                "linker script must assert _data_start >= 0x3FFF0030 and _data_end <= _bss_start"
            ),
            Self::MissingStackBoundAssert => {
                write!(f, "linker script is missing bootloader stack bound asserts")
            }
            Self::MissingCommentSection => write!(f, "linker script is missing .comment mapping"),
            Self::WriteLinkerScript { path, detail } => {
                write!(
                    f,
                    "failed to write linker script to '{}': {detail}",
                    path.display()
                )
            }
        }
    }
}

impl Error for BuildError {}

fn ensure(condition: bool, error: BuildError) -> Result<(), BuildError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

fn resolve_target_action(
    target_arch: &str,
    target_triple: Option<&str>,
) -> Result<TargetAction, BuildError> {
    if target_arch != "xtensa" && target_arch != "riscv32" {
        return Ok(TargetAction::SkipHost);
    }

    let Some(triple) = target_triple else {
        return Err(BuildError::MissingTarget);
    };

    match triple {
        SUPPORTED_XTENSA_TARGET => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32)),
        SUPPORTED_ESP32S2_TARGET => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32S2)),
        SUPPORTED_ESP32S3_TARGET => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32S3)),
        SUPPORTED_ESP32C3_TARGET => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C3)),
        SUPPORTED_ESP32C6_TARGET => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C6)),
        _ => Err(BuildError::UnsupportedXtensaTarget(triple.to_owned())),
    }
}

fn render_linker_script(soc: SocTarget) -> String {
    if soc == SocTarget::Esp32 {
        return LINKER_SCRIPT.to_owned();
    }
    let iram_orig = soc.iram_origin();
    let iram_len = soc.iram_len();
    let dram_orig = soc.dram_origin();
    let dram_len = soc.dram_len();
    let stack_top = soc.stack_top();
    let rom_provides = soc.rom_provides();
    let extra_arch = if soc.is_riscv() {
        "  .riscv.attributes 0 : { *(.riscv.attributes) }\n"
    } else {
        "  .xtensa.info 0 : { *(.xtensa.info) }\n\
           .xt.lit 0 : { *(.xt.lit .xt.lit.* .gnu.linkonce.p.*) }\n\
           .xt.prop 0 : { *(.xt.prop .xt.prop.* .gnu.linkonce.prop.*) }\n"
    };
    let rodata_extra = if soc.is_riscv() {
        "*(.rodata .rodata.* .srodata .srodata.* .data .data.* .sdata .sdata.*)"
    } else {
        "*(.rodata .rodata.* .data .data.*)"
    };
    let bss_extra = if soc.is_riscv() {
        "*(.bss .bss.* .sbss .sbss.* COMMON)"
    } else {
        "*(.bss .bss.* COMMON)"
    };
    format!(
        "MEMORY\n{{\n\
         \x20 iram_seg (RX)  : ORIGIN = 0x{iram_orig:08X}, LENGTH = 0x{iram_len:X}\n\
         \x20 dram_seg (RW)  : ORIGIN = 0x{dram_orig:08X}, LENGTH = 0x{dram_len:X}\n\
         }}\n\
         ENTRY(_start)\n\
         {rom_provides}\
         SECTIONS\n{{\n\
         \x20 .iram.text : ALIGN(4)\n  {{\n\
         \x20   _iram_start = ABSOLUTE(.);\n\
         \x20   *(.literal .text .literal.* .text.*)\n\
         \x20   . = ALIGN(4);\n\
         \x20   _iram_end = ABSOLUTE(.);\n\
         \x20 }} > iram_seg\n\
         \x20 .dram.data : ALIGN(16)\n  {{\n\
         \x20   _data_start = ABSOLUTE(.);\n\
         \x20   {rodata_extra}\n\
         \x20   . = ALIGN(4);\n\
         \x20   _data_end = ABSOLUTE(.);\n\
         \x20 }} > dram_seg\n\
         \x20 .bss (NOLOAD) : ALIGN(8)\n  {{\n\
         \x20   _bss_start = ABSOLUTE(.);\n\
         \x20   {bss_extra}\n\
         \x20   . = ALIGN(8);\n\
         \x20   _bss_end = ABSOLUTE(.);\n\
         \x20 }} > dram_seg\n\
         \x20 _stack_top = 0x{stack_top:08X};\n\
         \x20 _stack_size = 0x2000;\n\
         \x20 _stack_bottom = _stack_top - _stack_size;\n\
         \x20 ASSERT((_stack_top & 0xF) == 0, \"_stack_top must be 16-byte aligned\")\n\
         \x20 ASSERT(_data_start >= 0x{dram_orig:08X}, \".dram.data starts below reserved DRAM floor\")\n\
         \x20 ASSERT(_data_end <= _bss_start, \".dram.data overlaps .bss\")\n\
         \x20 ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom, \"dram_seg overlaps the bootloader stack\")\n\
         \x20 ASSERT(_bss_end <= _stack_bottom, \".bss collides with the bootloader stack\")\n\
         \x20 ASSERT(_data_end <= _stack_bottom, \".dram.data collides with the bootloader stack\")\n\
         \x20 .comment 0 : {{ KEEP(*(.comment)) }}\n\
         {extra_arch}\
         \x20 .debug_abbrev 0 : {{ *(.debug_abbrev) }}\n\
         \x20 .debug_frame 0 : {{ *(.debug_frame) }}\n\
         \x20 .debug_info 0 : {{ *(.debug_info .gnu.linkonce.wi.*) }}\n\
         \x20 .debug_line 0 : {{ *(.debug_line .debug_line.* .debug_line_end) }}\n\
         \x20 .debug_str 0 : {{ *(.debug_str) }}\n\
         \x20 /DISCARD/ :\n  {{\n    *(.eh_frame*)\n    *(.note*)\n  }}\n\
         }}\n"
    )
}

fn validate_out_dir(out_dir_raw: &str) -> Result<PathBuf, BuildError> {
    ensure(!out_dir_raw.is_empty(), BuildError::InvalidOutDir)?;
    ensure(
        !out_dir_raw.contains('\n') && !out_dir_raw.contains('\r') && !out_dir_raw.contains('\0'),
        BuildError::InvalidOutDir,
    )?;
    Ok(PathBuf::from(out_dir_raw))
}

fn format_link_search_directive(out_dir: &Path) -> Result<String, BuildError> {
    let out_dir_str = out_dir.to_str().ok_or(BuildError::InvalidOutDir)?;
    let _ = validate_out_dir(out_dir_str)?;
    Ok(format!(
        "cargo:rustc-link-search={LINK_SEARCH_KIND}={out_dir_str}"
    ))
}

fn bootloader_bin_link_arg_directives() -> [String; 2] {
    [
        format!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={NOSTARTFILES_LINK_ARG}"),
        format!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={LINKER_SCRIPT_LINK_ARG}"),
    ]
}

fn write_linker_script(out_dir: &Path, script: &str) -> Result<PathBuf, BuildError> {
    let linkall_path = out_dir.join("linkall.x");
    fs::write(&linkall_path, script).map_err(|err| BuildError::WriteLinkerScript {
        path: linkall_path.clone(),
        detail: err.to_string(),
    })?;
    Ok(linkall_path)
}

#[cfg(test)]
fn validate_linker_script(script: &str) -> Result<(), BuildError> {
    validate_soc_linker_script(SocTarget::Esp32, script)
}

fn validate_soc_linker_script(soc: SocTarget, script: &str) -> Result<(), BuildError> {
    let iram_hdr = format!(
        "iram_seg (RX)  : ORIGIN = 0x{:08X}, LENGTH = 0x{:X}",
        soc.iram_origin(),
        soc.iram_len()
    );
    let dram_hdr = format!(
        "dram_seg (RW)  : ORIGIN = 0x{:08X}, LENGTH = 0x{:X}",
        soc.dram_origin(),
        soc.dram_len()
    );
    let dram_floor = format!("ASSERT(_data_start >= 0x{:08X}", soc.dram_origin());
    let stack_top_line = format!("_stack_top = 0x{:08X};", soc.stack_top());
    ensure(
        script.contains(&iram_hdr) && !script.contains("iram_seg (RWX)"),
        BuildError::WritableIramSeg,
    )?;
    ensure(
        script.contains(&dram_hdr) && !script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0000"),
        BuildError::UnboundedDramSeg,
    )?;
    ensure(
        !script.contains("LENGTH = 0x8000\n}\nENTRY")
            && !script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x8000"),
        BuildError::UnboundedDramSeg,
    )?;
    let data_pos = script.find(".dram.data : ALIGN(16)");
    let bss_pos = script.find(".bss (NOLOAD) : ALIGN(8)");
    let ordered = match (data_pos, bss_pos) {
        (Some(d), Some(b)) => d < b,
        _ => false,
    };
    ensure(
        ordered && !script.contains(". = MAX(., 0x3FFF0030);"),
        BuildError::InvalidDramSectionOrder,
    )?;
    ensure(
        script.contains(&dram_floor) && script.contains("ASSERT(_data_end <= _bss_start"),
        BuildError::MissingDramFloorAssert,
    )?;
    ensure(
        script.contains(&stack_top_line)
            && script.contains("_stack_size = 0x2000;")
            && script.contains("_stack_bottom = _stack_top - _stack_size;"),
        BuildError::MissingStackBoundAssert,
    )?;
    ensure(
        script.contains("ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom"),
        BuildError::MissingStackBoundAssert,
    )?;
    ensure(
        script.contains("ASSERT(_bss_end <= _stack_bottom")
            && script.contains("ASSERT(_data_end <= _stack_bottom"),
        BuildError::MissingStackBoundAssert,
    )?;
    ensure(
        script.contains(".comment 0 : { KEEP(*(.comment)) }"),
        BuildError::MissingCommentSection,
    )?;
    Ok(())
}

fn run() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=TARGET");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_triple = env::var("TARGET").ok();
    match resolve_target_action(&target_arch, target_triple.as_deref())? {
        TargetAction::SkipHost => {}
        TargetAction::EmitLinkerScript(soc) => {
            let out_dir_raw = env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?;
            let out_dir = validate_out_dir(&out_dir_raw)?;
            let script = render_linker_script(soc);
            validate_soc_linker_script(soc, &script)?;

            let _linkall_path = write_linker_script(&out_dir, &script)?;
            let search_directive = format_link_search_directive(&out_dir)?;
            println!("{search_directive}");
            if soc.is_riscv() {
                println!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={LINKER_SCRIPT_LINK_ARG}");
                println!("cargo:rustc-link-arg={RISCV_ORPHAN_HANDLING_LINK_ARG}");
            } else {
                // `.cargo/config.toml` already supplies `-nostartfiles` and
                // `-Tlinkall.x` for `xtensa-esp32-none-elf`.
                if !matches!(soc, SocTarget::Esp32) {
                    for directive in bootloader_bin_link_arg_directives() {
                        println!("{directive}");
                    }
                }
                println!("cargo:rustc-link-arg={ORPHAN_HANDLING_LINK_ARG}");
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_script_bounds_dram_seg_to_stack_bottom() {
        assert_eq!(validate_linker_script(LINKER_SCRIPT), Ok(()));
        assert!(LINKER_SCRIPT.contains("iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000"));
        assert!(LINKER_SCRIPT.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0"));
        assert!(LINKER_SCRIPT.contains("_stack_top = 0x3FFF7FF0;"));
        assert!(LINKER_SCRIPT.contains("_stack_size = 0x2000;"));
        assert!(LINKER_SCRIPT.contains("_stack_bottom = _stack_top - _stack_size;"));
        assert!(LINKER_SCRIPT.contains("ASSERT(_data_start >= 0x3FFF0030"));
        assert!(LINKER_SCRIPT.contains("ASSERT(_data_end <= _bss_start"));
        assert!(!LINKER_SCRIPT.contains(". = MAX(., 0x3FFF0030);"));
        let data_pos = LINKER_SCRIPT.find(".dram.data : ALIGN(16)");
        let bss_pos = LINKER_SCRIPT.find(".bss (NOLOAD) : ALIGN(8)");
        assert!(data_pos.is_some());
        assert!(bss_pos.is_some());
        assert!(data_pos < bss_pos);
    }

    #[test]
    fn validate_linker_script_rejects_writable_iram_seg() {
        let rwx = LINKER_SCRIPT.replace("iram_seg (RX) ", "iram_seg (RWX)");
        assert_eq!(
            validate_linker_script(&rwx),
            Err(BuildError::WritableIramSeg)
        );
    }

    #[test]
    fn validate_linker_script_rejects_unbounded_dram_seg() {
        let unbounded = LINKER_SCRIPT.replace("LENGTH = 0x5FC0", "LENGTH = 0x8000");
        assert_eq!(
            validate_linker_script(&unbounded),
            Err(BuildError::UnboundedDramSeg)
        );
        let unreserved = LINKER_SCRIPT.replace(
            "ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0",
            "ORIGIN = 0x3FFF0000, LENGTH = 0x5FF0",
        );
        assert_eq!(
            validate_linker_script(&unreserved),
            Err(BuildError::UnboundedDramSeg)
        );
    }

    #[test]
    fn validate_linker_script_rejects_bss_before_data_or_top_level_max() {
        let with_top_level_max = LINKER_SCRIPT.replace(
            "  .dram.data : ALIGN(16)",
            "  . = MAX(., 0x3FFF0030);\n  .dram.data : ALIGN(16)",
        );
        assert_eq!(
            validate_linker_script(&with_top_level_max),
            Err(BuildError::InvalidDramSectionOrder)
        );

        let swapped = LINKER_SCRIPT
            .replace(".dram.data : ALIGN(16)", "__TMP_DATA__")
            .replace(".bss (NOLOAD) : ALIGN(8)", ".dram.data : ALIGN(16)")
            .replace("__TMP_DATA__", ".bss (NOLOAD) : ALIGN(8)");
        assert_eq!(
            validate_linker_script(&swapped),
            Err(BuildError::InvalidDramSectionOrder)
        );
    }

    #[test]
    fn validate_linker_script_rejects_missing_asserts() {
        let without_floor =
            LINKER_SCRIPT.replace("ASSERT(_data_start >= 0x3FFF0030", "/* removed */");
        assert_eq!(
            validate_linker_script(&without_floor),
            Err(BuildError::MissingDramFloorAssert)
        );

        let without_stack = LINKER_SCRIPT.replace(
            "ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom",
            "/* removed */",
        );
        assert_eq!(
            validate_linker_script(&without_stack),
            Err(BuildError::MissingStackBoundAssert)
        );

        let altered_stack = LINKER_SCRIPT.replace("_stack_size = 0x2000;", "_stack_size = 0x1000;");
        assert_eq!(
            validate_linker_script(&altered_stack),
            Err(BuildError::MissingStackBoundAssert)
        );
    }

    #[test]
    fn resolve_target_action_guards_xtensa_triples() {
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32-none-elf")),
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32))
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32s2-none-elf")),
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32S2))
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32s3-none-elf")),
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32S3))
        );
        assert_eq!(
            resolve_target_action("riscv32", Some("riscv32imc-unknown-none-elf")),
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C3))
        );
        assert_eq!(
            resolve_target_action("riscv32", Some("riscv32imac-unknown-none-elf")),
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C6))
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp8266-none-elf")),
            Err(BuildError::UnsupportedXtensaTarget(
                "xtensa-esp8266-none-elf".to_owned()
            ))
        );
        assert_eq!(
            resolve_target_action("xtensa", None),
            Err(BuildError::MissingTarget)
        );
        assert_eq!(
            resolve_target_action("x86_64", Some("x86_64-unknown-linux-gnu")),
            Ok(TargetAction::SkipHost)
        );
    }

    #[test]
    fn all_soc_linker_scripts_pass_validation() {
        for soc in [
            SocTarget::Esp32,
            SocTarget::Esp32S2,
            SocTarget::Esp32S3,
            SocTarget::Esp32C3,
            SocTarget::Esp32C6,
        ] {
            let script = render_linker_script(soc);
            assert_eq!(validate_soc_linker_script(soc, &script), Ok(()));
        }
    }

    #[test]
    fn out_dir_validation_and_native_link_search_directive() {
        assert_eq!(validate_out_dir(""), Err(BuildError::InvalidOutDir));
        assert_eq!(
            validate_out_dir("/tmp/out\ncargo:rustc-link-arg=-foo"),
            Err(BuildError::InvalidOutDir)
        );
        assert_eq!(
            validate_out_dir("/tmp/out\rcargo:rustc-link-arg=-foo"),
            Err(BuildError::InvalidOutDir)
        );
        assert_eq!(
            validate_out_dir("/tmp/out\0dir"),
            Err(BuildError::InvalidOutDir)
        );

        let valid = validate_out_dir("/tmp/esp32-out");
        assert_eq!(valid, Ok(PathBuf::from("/tmp/esp32-out")));
        let directive = format_link_search_directive(Path::new("/tmp/esp32-out"));
        assert_eq!(
            directive,
            Ok("cargo:rustc-link-search=native=/tmp/esp32-out".to_owned())
        );
    }

    #[test]
    fn write_linker_script_error_includes_path_context() {
        let missing_dir = Path::new("/nonexistent/esp32-cam-bootloader-test-dir");
        let err = write_linker_script(missing_dir, LINKER_SCRIPT);
        match err {
            Err(BuildError::WriteLinkerScript { path, detail }) => {
                assert_eq!(path, missing_dir.join("linkall.x"));
                assert!(!detail.is_empty());
                let rendered = BuildError::WriteLinkerScript { path, detail }.to_string();
                assert!(rendered.contains("linkall.x"));
                assert!(rendered.contains("esp32-cam-bootloader-test-dir"));
            }
            other => panic!("expected WriteLinkerScript error, got {other:?}"),
        }
    }

    #[test]
    fn orphan_handling_flag_errors_on_unplaced_sections() {
        assert_eq!(ORPHAN_HANDLING_LINK_ARG, "-Wl,--orphan-handling=error");
        assert!(LINKER_SCRIPT.contains(".comment 0 : { KEEP(*(.comment)) }"));
        assert!(LINKER_SCRIPT.contains(".debug_info 0 :"));
        assert!(LINKER_SCRIPT.contains("/DISCARD/ :"));
    }

    #[test]
    fn bin_link_arg_directives_pass_nostartfiles_and_linkall() {
        assert_eq!(
            bootloader_bin_link_arg_directives(),
            [
                "cargo:rustc-link-arg-bin=esp32-cam-bootloader=-nostartfiles".to_owned(),
                "cargo:rustc-link-arg-bin=esp32-cam-bootloader=-Tlinkall.x".to_owned(),
            ]
        );
    }
}
