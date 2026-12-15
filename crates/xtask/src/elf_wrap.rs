//! Pure-Rust ESP32 firmware image and ELF32 bootloader utilities.
//!
//! Converts a raw ESP32 `0xE9` image binary into an `EM_XTENSA` ELF32
//! executable with `PT_LOAD` program headers, Progbits section headers, and
//! entry symbol `_entry`. Also packs pure-Rust `EM_XTENSA` bootloader ELFs
//! into `0xE9` `.bin` flash images, validates their memory layout, and
//! statically verifies that machine code stores the GPIO 16 PSRAM CS pull-up
//! (`0x2B00` to `0x3FF4_904C`); see [`verify_gpio16_pullup_in_elf`] for exactly
//! what that check does and does not prove.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sha256::Sha256;

/// ESP32 application image header magic byte (`0xE9`).
pub const ESP_IMAGE_HEADER_MAGIC: u8 = 0xE9;
/// Length of standard ESP32 image header in bytes.
const ESP_IMAGE_HEADER_LEN: usize = 24;
/// Length of standard ESP32 segment header in bytes.
const ESP_SEGMENT_HEADER_LEN: usize = 8;

/// ELF machine code for Tensilica Xtensa (`EM_XTENSA`).
pub const EM_XTENSA: u16 = 94;
/// ELF machine code for RISC-V (`EM_RISCV`).
const EM_RISCV: u16 = 243;

/// Supported ESP-IDF v5.5 target `SoCs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipTarget {
    /// ESP32 (`xtensa-esp32-none-elf`).
    Esp32,
    /// ESP32-S2 (`xtensa-esp32s2-none-elf`).
    Esp32S2,
    /// ESP32-S3 (`xtensa-esp32s3-none-elf`).
    Esp32S3,
    /// ESP32-C2 (`riscv32imc-unknown-none-elf`).
    Esp32C2,
    /// ESP32-C3 (`riscv32imc-unknown-none-elf`).
    Esp32C3,
    /// ESP32-C5 (`riscv32imac-unknown-none-elf`).
    Esp32C5,
    /// ESP32-C6 (`riscv32imac-unknown-none-elf`).
    Esp32C6,
    /// ESP32-H2 (`riscv32imac-unknown-none-elf`).
    Esp32H2,
    /// ESP32-P4 (`riscv32imac-unknown-none-elf`).
    Esp32P4,
}

impl ChipTarget {
    /// Parses a lowercase `--chip` name.
    ///
    /// # Errors
    /// Returns an error if `name` is not one of the nine supported `SoCs`.
    pub fn from_name(name: &str) -> Result<Self, String> {
        const MAX_CHIP_NAME_LEN: usize = 16;
        ensure(!name.is_empty(), "Empty --chip name")?;
        ensure(
            name.len() <= MAX_CHIP_NAME_LEN,
            "Invalid --chip name length",
        )?;
        ensure(name.is_ascii(), "Non-ASCII --chip name")?;
        match name {
            "esp32" => Ok(Self::Esp32),
            "esp32s2" => Ok(Self::Esp32S2),
            "esp32s3" => Ok(Self::Esp32S3),
            "esp32c2" => Ok(Self::Esp32C2),
            "esp32c3" => Ok(Self::Esp32C3),
            "esp32c5" => Ok(Self::Esp32C5),
            "esp32c6" => Ok(Self::Esp32C6),
            "esp32h2" => Ok(Self::Esp32H2),
            "esp32p4" => Ok(Self::Esp32P4),
            _ => {
                const PREFIX: &str = "Unsupported --chip '";
                let mut msg = String::with_capacity(PREFIX.len() + MAX_CHIP_NAME_LEN + 1);
                msg.push_str(PREFIX);
                msg.push_str(name);
                msg.push('\'');
                Err(msg)
            }
        }
    }

    /// Returns the Cargo feature / lowercase chip name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Esp32 => "esp32",
            Self::Esp32S2 => "esp32s2",
            Self::Esp32S3 => "esp32s3",
            Self::Esp32C2 => "esp32c2",
            Self::Esp32C3 => "esp32c3",
            Self::Esp32C5 => "esp32c5",
            Self::Esp32C6 => "esp32c6",
            Self::Esp32H2 => "esp32h2",
            Self::Esp32P4 => "esp32p4",
        }
    }

    /// Returns the Rust target triple for this chip.
    #[must_use]
    pub const fn target_triple(self) -> &'static str {
        match self {
            Self::Esp32 => "xtensa-esp32-none-elf",
            Self::Esp32S2 => "xtensa-esp32s2-none-elf",
            Self::Esp32S3 => "xtensa-esp32s3-none-elf",
            Self::Esp32C2 | Self::Esp32C3 => "riscv32imc-unknown-none-elf",
            Self::Esp32C5 | Self::Esp32C6 | Self::Esp32H2 | Self::Esp32P4 => {
                "riscv32imac-unknown-none-elf"
            }
        }
    }

    /// Returns `true` for RISC-V targets.
    #[must_use]
    pub const fn is_riscv(self) -> bool {
        !matches!(self, Self::Esp32 | Self::Esp32S2 | Self::Esp32S3)
    }

    /// Returns the expected ELF `e_machine`.
    #[must_use]
    pub const fn elf_machine(self) -> u16 {
        if self.is_riscv() {
            EM_RISCV
        } else {
            EM_XTENSA
        }
    }

    /// Returns the ESP-IDF `chip_id` header value.
    #[must_use]
    pub const fn chip_id(self) -> u16 {
        match self {
            Self::Esp32 => 0x0000,
            Self::Esp32S2 => 0x0002,
            Self::Esp32S3 => 0x0009,
            Self::Esp32C2 => 0x000C,
            Self::Esp32C3 => 0x0005,
            Self::Esp32C5 => 0x0017,
            Self::Esp32C6 => 0x000D,
            Self::Esp32H2 => 0x0010,
            Self::Esp32P4 => 0x0012,
        }
    }

    /// Returns the bootloader SPI flash offset.
    #[cfg(test)]
    #[must_use]
    pub const fn bootloader_flash_offset(self) -> u32 {
        match self {
            Self::Esp32 | Self::Esp32S2 => 0x1000,
            Self::Esp32S3 | Self::Esp32C2 | Self::Esp32C3 | Self::Esp32C6 | Self::Esp32H2 => 0x0000,
            Self::Esp32C5 | Self::Esp32P4 => 0x2000,
        }
    }

    /// Returns the bootloader IRAM range.
    #[must_use]
    pub const fn iram_range(self) -> std::ops::Range<u32> {
        match self {
            Self::Esp32 => 0x4007_8000..0x4008_0000,
            Self::Esp32S2 => 0x4004_A000..0x4005_5000,
            Self::Esp32S3 => 0x403C_8700..0x403D_2700,
            Self::Esp32C2 => 0x403A_8370..0x403B_1B70,
            Self::Esp32C3 => 0x403C_BF10..0x403D_5710,
            Self::Esp32C5 => 0x4084_ABA0..0x4085_55A0,
            Self::Esp32C6 => 0x4086_B910..0x4087_5610,
            Self::Esp32H2 => 0x4083_D2D0..0x4084_6FD0,
            Self::Esp32P4 => 0x4FFA_B2C0..0x4FFB_5FC0,
        }
    }

    /// Returns the bootloader DRAM range.
    #[must_use]
    pub const fn dram_range(self) -> std::ops::Range<u32> {
        match self {
            Self::Esp32 => 0x3FFF_0030..0x3FFF_5FF0,
            Self::Esp32S2 => 0x3FFE_5000..0x3FFE_AB00,
            Self::Esp32S3 => 0x3FCE_2700..0x3FCE_7700,
            Self::Esp32C2 => 0x3FCD_5B70..0x3FCD_AB70,
            Self::Esp32C3 => 0x3FCD_5710..0x3FCD_A710,
            Self::Esp32C5 => 0x4085_55A0..0x4085_A5A0,
            Self::Esp32C6 => 0x4087_5610..0x4087_A610,
            Self::Esp32H2 => 0x4084_6FD0..0x4084_BFD0,
            Self::Esp32P4 => 0x4FFB_5FC0..0x4FFB_AFC0,
        }
    }

    /// Returns the 16-byte-aligned stack top address.
    #[must_use]
    pub const fn stack_top(self) -> u32 {
        match self {
            Self::Esp32 => 0x3FFF_7FF0,
            Self::Esp32S2 => 0x3FFE_CB00,
            Self::Esp32S3 => 0x3FCE_9700,
            Self::Esp32C2 => 0x3FCD_CB70,
            Self::Esp32C3 => 0x3FCD_C710,
            Self::Esp32C5 => 0x4085_C5A0,
            Self::Esp32C6 => 0x4087_C610,
            Self::Esp32H2 => 0x4084_DFD0,
            Self::Esp32P4 => 0x4FFB_CFC0,
        }
    }
}

/// Verified RISC-V `_start` reset-prologue evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiscvStartEvidence {
    /// `csrw mie, zero` was decoded in `_start`.
    pub masked_mie: bool,
    /// `csrci mstatus, 8` was decoded in `_start`.
    pub cleared_mstatus_mie: bool,
    /// Value written to `sp` (`x2`), if resolved.
    pub sp_value: Option<u32>,
}
/// ELF object file type for an executable (`ET_EXEC`).
pub const ET_EXEC: u16 = 2;
/// ELF class for 32-bit architecture (`ELFCLASS32`).
pub const ELFCLASS32: u8 = 1;
/// ELF data encoding for 2's complement little-endian (`ELFDATA2LSB`).
pub const ELFDATA2LSB: u8 = 1;
/// ELF version (`EV_CURRENT`).
pub const EV_CURRENT: u8 = 1;

/// ELF segment type for loadable program segment (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;
/// Segment flag: executable (`PF_X`).
pub const PF_X: u32 = 1;
/// Segment flag: writable (`PF_W`).
pub const PF_W: u32 = 2;
/// Segment flag: readable (`PF_R`).
pub const PF_R: u32 = 4;

/// Section header type for progbits (`SHT_PROGBITS`).
pub const SHT_PROGBITS: u32 = 1;
/// Section header type for symbol table (`SHT_SYMTAB`).
pub const SHT_SYMTAB: u32 = 2;
/// Section header type for string table (`SHT_STRTAB`).
pub const SHT_STRTAB: u32 = 3;
/// Section header type for nobits (`SHT_NOBITS`).
pub const SHT_NOBITS: u32 = 8;

/// Minimum allowed ESP32 2nd-stage bootloader `.bin` size in bytes.
pub const BOOTLOADER_MIN_BYTES: usize = 2_048;

const ELF_EHDR_SIZE: usize = 52;
const ELF_PHDR_SIZE: usize = 32;
const ELF_SHDR_SIZE: usize = 40;
const ESP_FLASH_MODE_DIO: u8 = 0x02;
const ESP_FLASH_SPI_40MHZ_4MB: u8 = 0x20;
const ESP_WP_PIN_DISABLED: u8 = 0xEE;
const ESP_MAX_CHIP_REV_V3_99: u16 = 399;
const ESP_CHECKSUM_SEED: u8 = 0xEF;

/// Section flag: writable (`SHF_WRITE`).
pub const SHF_WRITE: u32 = 1;
/// Section flag: occupies memory during execution (`SHF_ALLOC`).
pub const SHF_ALLOC: u32 = 2;
/// Section flag: executable machine instructions (`SHF_EXECINSTR`).
pub const SHF_EXECINSTR: u32 = 4;
/// Section flag: compressed section data (`SHF_COMPRESSED`).
pub const SHF_COMPRESSED: u32 = 0x800;

/// Special section index: absolute symbol (`SHN_ABS`).
pub const SHN_ABS: u16 = 0xFFF1;

/// Symbol binding: Global (`STB_GLOBAL`).
pub const STB_GLOBAL: u8 = 1;
/// Symbol type: Function (`STT_FUNC`).
pub const STT_FUNC: u8 = 2;

/// Segment metadata parsed from an ESP32 firmware image.
#[derive(Debug, Clone)]
struct EspSegment<'a> {
    load_addr: u32,
    data: &'a [u8],
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn ensure(condition: bool, err: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.into())
    }
}

fn ensure_with(condition: bool, make_err: impl FnOnce() -> String) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(make_err())
    }
}

/// `IO_MUX_GPIO16_REG` MMIO address (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO16_REG_ADDR: u32 = 0x3FF4_904C;
/// GPIO 16 `IO_MUX` pull-up configuration word (`FUN_PU | FUN_IE | DRV=2 |
/// MCU_SEL=2`).
pub const GPIO16_PULLUP_CFG_VALUE: u32 = 0x0000_2B00;
/// Substring of the (mangled) function symbol(s) expected to perform the
/// GPIO 16 initialization (`init_gpio16_xtensa` / `init_gpio16_psram_cs`).
pub const GPIO16_INIT_SYMBOL_FRAGMENT: &str = "init_gpio16";

/// Evidence that the GPIO 16 pull-up store exists as machine code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpio16StoreEvidence {
    /// Symbol name of the function containing the store.
    pub function: String,
    /// Start address of that function.
    pub function_addr: u32,
    /// Address of the `S32I`/`S32I.N`/`S32RI` instruction performing the store.
    pub store_pc: u32,
    /// `true` if the function's name contains [`GPIO16_INIT_SYMBOL_FRAGMENT`];
    /// `false` if the store was found in another function (the init function
    /// was inlined by LTO and no symbol for it survived).
    pub named_symbol: bool,
}

fn is_wanted_gpio16_store(store: &ConstStore) -> bool {
    store.addr == IO_MUX_GPIO16_REG_ADDR && store.value == GPIO16_PULLUP_CFG_VALUE
}

fn symbol_name_string(bytes: &[u8]) -> String {
    const MAX_SYMBOL_NAME_BYTES: usize = 256;
    let bounded = bytes
        .get(..bytes.len().min(MAX_SYMBOL_NAME_BYTES))
        .unwrap_or(bytes);
    match std::str::from_utf8(bounded) {
        Ok(valid) => String::from(valid),
        Err(_) => match String::from_utf8_lossy(bounded) {
            std::borrow::Cow::Borrowed(valid) => String::from(valid),
            std::borrow::Cow::Owned(owned) => owned,
        },
    }
}

fn make_gpio16_evidence(
    func: &FuncSymbol<'_>,
    store: &ConstStore,
    named_symbol: bool,
) -> Gpio16StoreEvidence {
    Gpio16StoreEvidence {
        function: symbol_name_string(func.name),
        function_addr: func.value,
        store_pc: store.pc,
        named_symbol,
    }
}

fn format_named_gpio16_error(funcs: &[FuncSymbol<'_>], segments: &[PtLoad<'_>]) -> String {
    const MAX_ERR_NAMES: usize = 4;
    let mut names = String::with_capacity(256);
    let mut listed = 0usize;
    let mut total = 0usize;
    for func in funcs {
        if !contains_subslice(func.name, GPIO16_INIT_SYMBOL_FRAGMENT.as_bytes())
            || executable_bytes(segments, func.value, func.size).is_none()
        {
            continue;
        }
        total += 1;
        if listed < MAX_ERR_NAMES {
            if listed > 0 {
                names.push_str(", ");
            }
            names.push('\'');
            names.push_str(&symbol_name_string(func.name));
            names.push('\'');
            listed += 1;
        }
    }
    let extra = total.saturating_sub(listed);
    if extra > 0 {
        format!(
            "GPIO 16 init function(s) [{names}, ... (+{extra} more)] contain no provable 32-bit \
             store of {GPIO16_PULLUP_CFG_VALUE:#x} to IO_MUX_GPIO16_REG {IO_MUX_GPIO16_REG_ADDR:#x}"
        )
    } else {
        format!(
            "GPIO 16 init function(s) [{names}] contain no provable 32-bit store of \
             {GPIO16_PULLUP_CFG_VALUE:#x} to IO_MUX_GPIO16_REG {IO_MUX_GPIO16_REG_ADDR:#x}"
        )
    }
}

fn find_named_gpio16_store(
    funcs: &[FuncSymbol<'_>],
    segments: &[PtLoad<'_>],
) -> Result<Gpio16StoreEvidence, String> {
    ensure(!funcs.is_empty(), "Function symbol list is empty")?;
    ensure(!segments.is_empty(), "No PT_LOAD segments available")?;
    let mut named_count = 0usize;
    for func in funcs {
        if !contains_subslice(func.name, GPIO16_INIT_SYMBOL_FRAGMENT.as_bytes()) {
            continue;
        }
        let Some(code) = executable_bytes(segments, func.value, func.size) else {
            continue;
        };
        named_count += 1;
        ensure(!code.is_empty(), "Named GPIO 16 function code is empty")?;
        let stores = find_constant_stores(code, func.value, segments).map_err(|e| {
            let sym = symbol_name_string(func.name);
            format!("Cannot decode GPIO 16 init function '{sym}': {e}")
        })?;
        if let Some(store) = stores.iter().find(|s| is_wanted_gpio16_store(s)) {
            return Ok(make_gpio16_evidence(func, store, true));
        }
    }
    ensure(named_count > 0, "Named GPIO 16 function list is empty")?;
    Err(format_named_gpio16_error(funcs, segments))
}

fn find_inlined_gpio16_store(
    funcs: &[FuncSymbol<'_>],
    segments: &[PtLoad<'_>],
) -> Result<Gpio16StoreEvidence, String> {
    ensure(!funcs.is_empty(), "Function symbol list is empty")?;
    ensure(!segments.is_empty(), "No PT_LOAD segments available")?;
    let mut exec_count = 0usize;
    let mut undecodable = 0usize;
    for func in funcs {
        let Some(code) = executable_bytes(segments, func.value, func.size) else {
            continue;
        };
        exec_count += 1;
        match find_constant_stores(code, func.value, segments) {
            Ok(stores) => {
                if let Some(store) = stores.iter().find(|s| is_wanted_gpio16_store(s)) {
                    return Ok(make_gpio16_evidence(func, store, false));
                }
            }
            Err(_) => undecodable += 1,
        }
    }
    ensure(
        undecodable <= exec_count,
        "Undecodable function count exceeds executable function count",
    )?;
    Err(format!(
        "No function symbol containing '{GPIO16_INIT_SYMBOL_FRAGMENT}' in an executable segment, \
         and none of {exec_count} executable function(s) ({undecodable} undecodable) contains a \
         provable 32-bit store of {GPIO16_PULLUP_CFG_VALUE:#x} to IO_MUX_GPIO16_REG \
         {IO_MUX_GPIO16_REG_ADDR:#x}"
    ))
}

/// Verifies, from the final ELF, that machine code stores the GPIO 16 pull-up
/// configuration `0x2B00` to `IO_MUX_GPIO16_REG` (`0x3FF4_904C`).
///
/// # What this proves
/// Within the byte range `[st_value, st_value + st_size)` of an `STT_FUNC`
/// symbol that lies entirely inside an executable (`PF_X`) `PT_LOAD` segment,
/// a linear-sweep decode of Xtensa LX6 (density option, no `LITBASE`) code
/// contains a 32-bit store (`S32I`, `S32I.N` or `S32RI`) whose effective
/// address and stored value are both compile-time constants equal to
/// `0x3FF4_904C` and `0x2B00`. Constants are tracked through `L32R` literal
/// loads (read from the loaded segment bytes), `MOVI`/`MOVI.N`, `ADDI`/
/// `ADDMI`/`ADDI.N`, `ADD`/`ADD.N`, `OR`/`MOV.N` and `SLLI`. Register knowledge
/// is discarded at every in-function branch/loop target, after unconditional
/// jumps/returns, for `a(N)..a15` after `CALLN`/`CALLXN` (all registers after
/// `CALL0`/`CALLX0`), and conservatively for every instruction not modelled
/// precisely. A static data table in `.rodata` holding these words
/// cannot satisfy the check because it is not code; `L32R` cannot reach DRAM
/// from bootloader IRAM (its range is 256 KiB backwards).
///
/// If any function symbol containing `init_gpio16` exists in an executable
/// segment, the store must be in one of those functions. Otherwise (the init
/// function was fully inlined under LTO) any function may hold it, and the
/// returned evidence reports `named_symbol == false`.
///
/// # What this does NOT prove
/// That the function is reachable or called on the boot path, that it runs
/// before PSRAM/flash access, that no later store overwrites the register,
/// that the hardware accepts the value, or that a hand-crafted function with
/// embedded data decodes the same as the CPU would execute it.
///
/// # Errors
/// Returns an error if the ELF is malformed, has no section headers or no
/// `.symtab`, a named init function cannot be decoded, or no such store is
/// found.
pub fn verify_gpio16_pullup_in_elf(elf_bytes: &[u8]) -> Result<Gpio16StoreEvidence, String> {
    ensure(!elf_bytes.is_empty(), "ELF input is empty")?;
    let hdr = parse_elf32_header(elf_bytes)?;
    ensure(hdr.phnum > 0, "ELF has no program headers")?;
    ensure_with(hdr.machine == EM_XTENSA, || {
        format!(
            "Unsupported ELF machine {} (expected EM_XTENSA={EM_XTENSA})",
            hdr.machine
        )
    })?;
    validate_phdr_table(&hdr, elf_bytes.len())?;
    let shdrs = read_section_headers(elf_bytes, &hdr)?;
    ensure(!shdrs.is_empty(), "ELF has no section headers")?;
    let segments = collect_pt_load_segments(elf_bytes, &hdr)?;
    ensure(!segments.is_empty(), "ELF has no PT_LOAD segments")?;
    validate_non_overlapping_pt_load(&segments)?;
    let funcs = collect_function_symbols(elf_bytes, &shdrs)?;
    ensure(!funcs.is_empty(), "ELF has no STT_FUNC symbols")?;

    let has_named = funcs.iter().any(|f| {
        contains_subslice(f.name, GPIO16_INIT_SYMBOL_FRAGMENT.as_bytes())
            && executable_bytes(&segments, f.value, f.size).is_some()
    });
    if has_named {
        return find_named_gpio16_store(&funcs, &segments);
    }
    find_inlined_gpio16_store(&funcs, &segments)
}

/// A function symbol (`STT_FUNC`, non-zero size) from `.symtab`.
#[derive(Debug, Clone, Copy)]
struct FuncSymbol<'a> {
    name: &'a [u8],
    value: u32,
    size: u32,
}

fn parse_func_symbol_entry<'a>(
    syms: &[u8],
    strs: &'a [u8],
    base: usize,
) -> Result<Option<FuncSymbol<'a>>, String> {
    ensure(base + 16 <= syms.len(), "Truncated symbol entry")?;
    ensure(!strs.is_empty(), ".strtab is empty")?;
    ensure(syms.len() >= 16, ".symtab too small")?;
    let st_name = read_u32_le(syms, base)? as usize;
    let st_value = read_u32_le(syms, base + 4)?;
    let st_size = read_u32_le(syms, base + 8)?;
    let st_info = syms
        .get(base + 12)
        .copied()
        .ok_or_else(|| String::from("Truncated symbol entry"))?;
    let st_shndx = read_u16_le(syms, base + 14)?;
    if st_info & 0xF != STT_FUNC || st_size == 0 || st_shndx == 0 {
        return Ok(None);
    }
    let name = cstr_at(strs, st_name)?;
    Ok(Some(FuncSymbol {
        name,
        value: st_value,
        size: st_size,
    }))
}

fn collect_function_symbols<'a>(
    elf_bytes: &'a [u8],
    shdrs: &[SectionHeader],
) -> Result<Vec<FuncSymbol<'a>>, String> {
    const MAX_FUNC_SYMBOLS: usize = 65_536;
    ensure(!elf_bytes.is_empty(), "ELF input is empty")?;
    ensure(!shdrs.is_empty(), "ELF has no section headers")?;
    let symtab = shdrs
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .ok_or_else(|| {
            String::from(
                "ELF has no .symtab (stripped); GPIO 16 code verification needs function symbols",
            )
        })?;
    let strtab_hdr = shdrs
        .get(symtab.link)
        .ok_or_else(|| format!(".symtab sh_link {} is out of range", symtab.link))?;
    ensure_with(strtab_hdr.sh_type == SHT_STRTAB, || {
        format!(
            ".symtab sh_link {} has section type {} (expected SHT_STRTAB={SHT_STRTAB})",
            symtab.link, strtab_hdr.sh_type
        )
    })?;
    let syms = section_data(elf_bytes, symtab, ".symtab")?;
    let strs = section_data(elf_bytes, strtab_hdr, ".strtab")?;
    let entsize = if symtab.entsize == 0 {
        16
    } else {
        symtab.entsize
    };
    ensure_with(entsize >= 16, || {
        format!(".symtab sh_entsize {entsize} is smaller than 16")
    })?;
    ensure_with(syms.len().is_multiple_of(entsize), || {
        format!(
            ".symtab size {} is not a multiple of sh_entsize {entsize}",
            syms.len()
        )
    })?;

    let sym_count = syms.len() / entsize;
    ensure_with(sym_count <= MAX_FUNC_SYMBOLS, || {
        format!(".symtab entry count {sym_count} exceeds maximum {MAX_FUNC_SYMBOLS}")
    })?;
    let mut out = Vec::with_capacity(sym_count.min(256));
    let mut processed = 0usize;
    for idx in 0..MAX_FUNC_SYMBOLS {
        if idx >= sym_count {
            break;
        }
        if let Some(sym) = parse_func_symbol_entry(syms, strs, idx * entsize)? {
            out.push(sym);
        }
        processed += 1;
    }
    ensure(processed == sym_count, "Symbol table loop terminated early")?;
    Ok(out)
}

/// Returns the bytes of `[addr, addr + size)` if they lie entirely inside the
/// file-backed part of one executable (`PF_X`) `PT_LOAD` segment.
fn executable_bytes<'a>(segments: &[PtLoad<'a>], addr: u32, size: u32) -> Option<&'a [u8]> {
    segments
        .iter()
        .filter(|s| s.flags & PF_X != 0)
        .find_map(|s| segment_slice(s, addr, size))
}

fn segment_slice<'a>(seg: &PtLoad<'a>, addr: u32, size: u32) -> Option<&'a [u8]> {
    let addr_end = u64::from(addr).checked_add(u64::from(size))?;
    if addr_end > u64::from(u32::MAX) + 1 {
        return None;
    }
    let start = u64::from(addr).checked_sub(u64::from(seg.vaddr))?;
    let end = start.checked_add(u64::from(size))?;
    if end > seg.data.len() as u64 {
        return None;
    }
    seg.data
        .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
}

fn read_loaded_u32(segments: &[PtLoad<'_>], addr: u32) -> Option<u32> {
    if !addr.is_multiple_of(4) {
        return None;
    }
    segments
        .iter()
        .filter(|s| s.flags & PF_R != 0)
        .find_map(|s| {
            let b = segment_slice(s, addr, 4)?;
            let arr: [u8; 4] = b.try_into().ok()?;
            Some(u32::from_le_bytes(arr))
        })
}

/// A 32-bit store whose address and value are both known constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConstStore {
    pc: u32,
    addr: u32,
    value: u32,
}

/// Decoded Xtensa instruction, reduced to its effect on constant tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XtInsn {
    L32r {
        t: usize,
        literal_addr: u32,
    },
    Movi {
        t: usize,
        imm: u32,
    },
    AddImm {
        dst: usize,
        src: usize,
        imm: u32,
    },
    Add {
        dst: usize,
        a: usize,
        b: usize,
    },
    Or {
        dst: usize,
        a: usize,
        b: usize,
    },
    Slli {
        dst: usize,
        src: usize,
        shift: u32,
    },
    Mov {
        dst: usize,
        src: usize,
    },
    Store32 {
        base: usize,
        value: usize,
        offset: u32,
    },
    /// Writes register `.0` with an untracked value.
    Write(usize),
    /// Does not write any address register.
    NoWrite,
    /// Windowed call: registers `a0..preserved` survive (`preserved == 0`
    /// for `CALL0`/`CALLX0`, which clobbers everything).
    Call {
        preserved: usize,
        target: Option<u32>,
    },
    Branch {
        target: u32,
    },
    Jump {
        target: u32,
    },
    Loop {
        lbeg: u32,
        lend: u32,
    },
    /// Return / indirect jump / illegal: control does not fall through.
    EndOfFlow,
    /// Not modelled precisely: forget every register.
    ClobberAll,
}

const fn sign_extend<const BITS: u32>(value: u32) -> u32 {
    let shift = 32u32.saturating_sub(BITS);
    ((value << shift).cast_signed() >> shift).cast_unsigned()
}

fn decode_xtensa_word(code: &[u8], off: usize, pc: u32) -> Result<(usize, u32, u32), String> {
    let b0 = *code
        .get(off)
        .ok_or_else(|| format!("decode past end at {pc:#010x}"))?;
    let op0 = u32::from(b0 & 0xF);
    ensure(
        op0 < 0xE,
        format!("unsupported/reserved opcode op0={op0:#x} at {pc:#010x}"),
    )?;
    let len = if op0 >= 8 { 2 } else { 3 };
    let raw = code
        .get(off..off + len)
        .ok_or_else(|| format!("truncated instruction at {pc:#010x}"))?;
    let word = match raw {
        [lo, hi] => u32::from(*lo) | (u32::from(*hi) << 8),
        [lo, mid, hi] => u32::from(*lo) | (u32::from(*mid) << 8) | (u32::from(*hi) << 16),
        _ => return Err(format!("truncated instruction at {pc:#010x}")),
    };
    ensure(len == 2 || len == 3, "Invalid Xtensa instruction length")?;
    Ok((len, op0, word))
}

fn decode_op0_2(word: u32, reg_t: usize, reg_s: usize, reg_r: usize, imm8: u32) -> XtInsn {
    match reg_r {
        0 | 1 | 2 | 9 | 0xB | 0xE => XtInsn::Write(reg_t),
        4 | 5 => XtInsn::NoWrite,
        6 | 0xF => XtInsn::Store32 {
            base: reg_s,
            value: reg_t,
            offset: imm8 << 2,
        },
        0xA => {
            let s_nibble = (word >> 8) & 0xF;
            XtInsn::Movi {
                t: reg_t,
                imm: sign_extend::<12>((s_nibble << 8) | imm8),
            }
        }
        0xC => XtInsn::AddImm {
            dst: reg_t,
            src: reg_s,
            imm: sign_extend::<8>(imm8),
        },
        0xD => XtInsn::AddImm {
            dst: reg_t,
            src: reg_s,
            imm: sign_extend::<8>(imm8) << 8,
        },
        _ => XtInsn::ClobberAll,
    }
}

fn decode_op0_c_d(
    word: u32,
    pc: u32,
    op0: u32,
    reg_t: usize,
    reg_s: usize,
    reg_r: usize,
) -> XtInsn {
    if op0 == 0xC {
        if word & 0x80 == 0 {
            let raw = ((((word >> 4) & 7) << 4) | ((word >> 12) & 0xF)).cast_signed();
            let imm = if raw >= 96 { raw - 128 } else { raw };
            return XtInsn::Movi {
                t: reg_s,
                imm: imm.cast_unsigned(),
            };
        }
        let imm6 = (((word >> 4) & 3) << 4) | ((word >> 12) & 0xF);
        return XtInsn::Branch {
            target: pc.wrapping_add(4).wrapping_add(imm6),
        };
    }
    match (reg_r, reg_t) {
        (0, _) => XtInsn::Mov {
            dst: reg_t,
            src: reg_s,
        },
        (0xF, 0 | 1 | 6) => XtInsn::EndOfFlow,
        (0xF, 3) if reg_s == 0 => XtInsn::NoWrite,
        _ => XtInsn::ClobberAll,
    }
}

/// Decodes one Xtensa LX6 instruction at `code[off..]` located at `pc`.
fn decode_xtensa(code: &[u8], off: usize, pc: u32) -> Result<(usize, XtInsn), String> {
    ensure(off < code.len(), format!("decode past end at {pc:#010x}"))?;
    let (len, op0, word) = decode_xtensa_word(code, off, pc)?;
    let reg_t = ((word >> 4) & 0xF) as usize;
    let reg_s = ((word >> 8) & 0xF) as usize;
    let reg_r = ((word >> 12) & 0xF) as usize;
    let op1 = (word >> 16) & 0xF;
    let op2 = (word >> 20) & 0xF;
    let imm8 = word >> 16;
    let rel8 = pc.wrapping_add(4).wrapping_add(sign_extend::<8>(imm8));

    let insn = match op0 {
        0 => decode_qrst(word, reg_t, reg_s, reg_r, op1, op2),
        1 => XtInsn::L32r {
            t: reg_t,
            literal_addr: (pc.wrapping_add(3) & !3).wrapping_add(0xFFFC_0000 | ((word >> 8) << 2)),
        },
        2 => decode_op0_2(word, reg_t, reg_s, reg_r, imm8),
        5 => {
            let win = ((word >> 4) & 3) as usize;
            let target = (pc & !3)
                .wrapping_add(4)
                .wrapping_add(sign_extend::<18>(word >> 6) << 2);
            XtInsn::Call {
                preserved: win * 4,
                target: Some(target),
            }
        }
        6 => decode_si(word, pc, reg_r, rel8),
        7 => XtInsn::Branch { target: rel8 },
        8 => XtInsn::Write(reg_t),
        9 => XtInsn::Store32 {
            base: reg_s,
            value: reg_t,
            offset: ((word >> 12) & 0xF) << 2,
        },
        0xA => XtInsn::Add {
            dst: reg_r,
            a: reg_s,
            b: reg_t,
        },
        0xB => XtInsn::AddImm {
            dst: reg_r,
            src: reg_s,
            imm: if reg_t == 0 {
                u32::MAX
            } else {
                (word >> 4) & 0xF
            },
        },
        0xC | 0xD => decode_op0_c_d(word, pc, op0, reg_t, reg_s, reg_r),
        // op0 3 (LSCI) and 4 (MAC16) may update address registers
        // (post-increment forms); not modelled.
        _ => XtInsn::ClobberAll,
    };
    ensure(off + len <= code.len(), "Instruction overran code buffer")?;
    Ok((len, insn))
}

fn decode_qrst(word: u32, reg_t: usize, reg_s: usize, reg_r: usize, op1: u32, op2: u32) -> XtInsn {
    match op1 {
        0 => match op2 {
            0 => match reg_r {
                0 => {
                    let sub_m = (word >> 6) & 3;
                    let sub_n = ((word >> 4) & 3) as usize;
                    match sub_m {
                        2 => XtInsn::EndOfFlow,
                        3 => XtInsn::Call {
                            preserved: sub_n * 4,
                            target: None,
                        },
                        _ => XtInsn::ClobberAll,
                    }
                }
                2 if reg_s == 0 && matches!(reg_t, 0 | 1 | 2 | 3 | 8 | 12 | 13 | 15) => {
                    XtInsn::NoWrite
                }
                _ => XtInsn::ClobberAll,
            },
            2 => XtInsn::Or {
                dst: reg_r,
                a: reg_s,
                b: reg_t,
            },
            8 => XtInsn::Add {
                dst: reg_r,
                a: reg_s,
                b: reg_t,
            },
            1 | 3 | 6 | 9..=15 => XtInsn::Write(reg_r),
            _ => XtInsn::ClobberAll,
        },
        1 => match op2 {
            0 if reg_t == 0 => XtInsn::ClobberAll,
            0 | 1 => XtInsn::Slli {
                dst: reg_r,
                src: reg_s,
                shift: 32 - (((op2 & 1) << 4) | ((word >> 4) & 0xF)),
            },
            2 | 3 | 4 | 8..=13 => XtInsn::Write(reg_r),
            _ => XtInsn::ClobberAll,
        },
        2 | 4 | 5 => XtInsn::Write(reg_r),
        _ => XtInsn::ClobberAll,
    }
}

fn decode_si(word: u32, pc: u32, r: usize, rel8: u32) -> XtInsn {
    let n = (word >> 4) & 3;
    let m = (word >> 6) & 3;
    match n {
        0 => XtInsn::Jump {
            target: pc
                .wrapping_add(4)
                .wrapping_add(sign_extend::<18>(word >> 6)),
        },
        1 => XtInsn::Branch {
            target: pc
                .wrapping_add(4)
                .wrapping_add(sign_extend::<12>(word >> 12)),
        },
        2 => XtInsn::Branch { target: rel8 },
        _ => match m {
            1 => match r {
                0 | 1 => XtInsn::Branch { target: rel8 },
                8..=10 => XtInsn::Loop {
                    lbeg: pc.wrapping_add(3),
                    lend: pc.wrapping_add(4).wrapping_add(word >> 16),
                },
                _ => XtInsn::ClobberAll,
            },
            2 | 3 => XtInsn::Branch { target: rel8 },
            // ENTRY rotates the register window and adjusts the stack.
            _ => XtInsn::ClobberAll,
        },
    }
}

fn decode_func_insns(code: &[u8], base_pc: u32) -> Result<(u64, Vec<(u32, XtInsn)>), String> {
    let code_len = u32::try_from(code.len()).map_err(|_| {
        format!(
            "function length {} exceeds 32-bit address space",
            code.len()
        )
    })?;
    let end_pc = u64::from(base_pc)
        .checked_add(u64::from(code_len))
        .filter(|&end| end <= (1u64 << 32))
        .ok_or_else(|| {
            format!("function [{base_pc:#010x}..+{code_len:#x}) wraps past 32-bit address space")
        })?;
    let mut insns = Vec::new();
    let mut off = 0usize;
    while off < code.len() {
        let off_u32 =
            u32::try_from(off).map_err(|_| format!("instruction offset {off} exceeds u32"))?;
        let pc = base_pc
            .checked_add(off_u32)
            .ok_or_else(|| format!("instruction PC overflow at {base_pc:#010x}+{off_u32:#x}"))?;
        let (len, insn) = decode_xtensa(code, off, pc)?;
        insns.push((pc, insn));
        off += len;
    }
    ensure(
        off == code.len(),
        "Decoded instruction stream did not end at function boundary",
    )?;
    Ok((end_pc, insns))
}

fn collect_branch_targets(
    insns: &[(u32, XtInsn)],
    base_pc: u32,
    end_pc: u64,
) -> Result<BTreeSet<u32>, String> {
    ensure(u64::from(base_pc) <= end_pc, "Invalid function PC bounds")?;
    ensure(
        !insns.is_empty() || insns.is_empty(),
        "Invalid instruction slice",
    )?;
    let boundaries: BTreeSet<u32> = insns.iter().map(|&(pc, _)| pc).collect();
    let mut targets = BTreeSet::new();
    let in_func = |a: u32| u64::from(a) >= u64::from(base_pc) && u64::from(a) < end_pc;
    for &(pc, insn) in insns {
        let tgts: Vec<u32> = match insn {
            XtInsn::Branch { target }
            | XtInsn::Jump { target }
            | XtInsn::Call {
                target: Some(target),
                ..
            } => vec![target],
            XtInsn::Loop { lbeg, lend } => vec![lbeg, lend],
            _ => Vec::new(),
        };
        for tgt in tgts {
            if in_func(tgt) {
                ensure(
                    boundaries.contains(&tgt),
                    format!(
                        "branch at {pc:#010x} targets {tgt:#010x}, which is not an \
                         instruction boundary of the linear decode"
                    ),
                )?;
                // BTreeSet::insert returns whether newly inserted; duplicates are expected.
                let _ = targets.insert(tgt);
            }
        }
    }
    Ok(targets)
}

fn step_alu_insn(insn: XtInsn, regs: &mut [Option<u32>; 16], segments: &[PtLoad<'_>]) {
    let reg_val = |regs: &[Option<u32>; 16], idx: usize| regs.get(idx).copied().flatten();
    match insn {
        XtInsn::L32r { t, literal_addr } => {
            if let Some(slot) = regs.get_mut(t) {
                *slot = read_loaded_u32(segments, literal_addr);
            }
        }
        XtInsn::Movi { t, imm } => {
            if let Some(slot) = regs.get_mut(t) {
                *slot = Some(imm);
            }
        }
        XtInsn::AddImm { dst, src, imm } => {
            let val = reg_val(regs, src).map(|v| v.wrapping_add(imm));
            if let Some(slot) = regs.get_mut(dst) {
                *slot = val;
            }
        }
        XtInsn::Add { dst, a, b } => {
            let val = reg_val(regs, a)
                .zip(reg_val(regs, b))
                .map(|(x, y)| x.wrapping_add(y));
            if let Some(slot) = regs.get_mut(dst) {
                *slot = val;
            }
        }
        XtInsn::Or { dst, a, b } => {
            let val = reg_val(regs, a).zip(reg_val(regs, b)).map(|(x, y)| x | y);
            if let Some(slot) = regs.get_mut(dst) {
                *slot = val;
            }
        }
        XtInsn::Slli { dst, src, shift } => {
            let val = reg_val(regs, src).map(|v| v.checked_shl(shift).unwrap_or(0));
            if let Some(slot) = regs.get_mut(dst) {
                *slot = val;
            }
        }
        XtInsn::Mov { dst, src } => {
            let val = reg_val(regs, src);
            if let Some(slot) = regs.get_mut(dst) {
                *slot = val;
            }
        }
        _ => {}
    }
}

fn step_const_insn(
    pc: u32,
    insn: XtInsn,
    regs: &mut [Option<u32>; 16],
    segments: &[PtLoad<'_>],
    stores: &mut Vec<ConstStore>,
) {
    match insn {
        XtInsn::L32r { .. }
        | XtInsn::Movi { .. }
        | XtInsn::AddImm { .. }
        | XtInsn::Add { .. }
        | XtInsn::Or { .. }
        | XtInsn::Slli { .. }
        | XtInsn::Mov { .. } => step_alu_insn(insn, regs, segments),
        XtInsn::Store32 {
            base,
            value,
            offset,
        } => {
            if let (Some(b), Some(v)) = (
                regs.get(base).copied().flatten(),
                regs.get(value).copied().flatten(),
            ) {
                stores.push(ConstStore {
                    pc,
                    addr: b.wrapping_add(offset),
                    value: v,
                });
            }
        }
        XtInsn::Write(reg) => {
            if let Some(slot) = regs.get_mut(reg) {
                *slot = None;
            }
        }
        XtInsn::NoWrite | XtInsn::Branch { .. } | XtInsn::Loop { .. } => {}
        XtInsn::Call { preserved, .. } => {
            for reg in regs.iter_mut().skip(preserved) {
                *reg = None;
            }
        }
        XtInsn::Jump { .. } | XtInsn::EndOfFlow | XtInsn::ClobberAll => *regs = [None; 16],
    }
}

/// Linear-sweep decodes `code` (located at `base_pc`) and returns every
/// 32-bit store whose address and value are provably constant.
fn find_constant_stores(
    code: &[u8],
    base_pc: u32,
    segments: &[PtLoad<'_>],
) -> Result<Vec<ConstStore>, String> {
    ensure(
        u32::try_from(code.len()).is_ok(),
        format!(
            "function length {} exceeds 32-bit address space",
            code.len()
        ),
    )?;
    let (end_pc, insns) = decode_func_insns(code, base_pc)?;
    let targets = collect_branch_targets(&insns, base_pc, end_pc)?;

    let mut regs: [Option<u32>; 16] = [None; 16];
    let mut stores = Vec::new();
    for &(pc, insn) in &insns {
        if targets.contains(&pc) {
            regs = [None; 16];
        }
        step_const_insn(pc, insn, &mut regs, segments, &mut stores);
    }
    ensure(
        stores.len() <= insns.len(),
        "Constant store count exceeded decoded instruction count",
    )?;
    Ok(stores)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EspMemoryRegion {
    Dram,
    Iram,
    RtcFastIram,
    FlashIrom,
    Other,
}

impl EspMemoryRegion {
    const fn phdr_flags(self) -> u32 {
        match self {
            Self::Iram | Self::RtcFastIram | Self::FlashIrom => PF_R | PF_X,
            Self::Dram => PF_R | PF_W,
            Self::Other => PF_R,
        }
    }

    const fn shdr_flags(self) -> u32 {
        match self {
            Self::Iram | Self::RtcFastIram | Self::FlashIrom => SHF_ALLOC | SHF_EXECINSTR,
            Self::Dram => SHF_ALLOC | SHF_WRITE,
            Self::Other => SHF_ALLOC,
        }
    }
}

fn classify_esp_segment(
    seg_idx: usize,
    load_addr: u32,
    len: usize,
) -> Result<EspMemoryRegion, String> {
    const ESP32_REGIONS: [(u64, u64, EspMemoryRegion, &str); 4] = [
        (0x3FF8_0000, 0x4000_0000, EspMemoryRegion::Dram, "DRAM"),
        (0x4000_0000, 0x400C_0000, EspMemoryRegion::Iram, "IRAM/ROM"),
        (
            0x400C_0000,
            0x400C_2000,
            EspMemoryRegion::RtcFastIram,
            "RTC FAST IRAM",
        ),
        (
            0x400D_0000,
            0x4040_0000,
            EspMemoryRegion::FlashIrom,
            "Flash IROM",
        ),
    ];
    ensure(seg_idx < 16, "ESP segment index out of range")?;
    ensure(load_addr.is_multiple_of(4), "Segment load_addr unaligned")?;

    let start = u64::from(load_addr);
    let end = start
        .checked_add(len as u64)
        .filter(|&e| e <= (1u64 << 32))
        .ok_or_else(|| {
            format!(
                "Segment {seg_idx} [{load_addr:#010x}..+{len:#x}) wraps past 32-bit address space"
            )
        })?;

    for &(r_start, r_end, region, r_name) in &ESP32_REGIONS {
        let contained = if len == 0 {
            start >= r_start && start < r_end
        } else {
            start >= r_start && end <= r_end
        };
        if contained {
            return Ok(region);
        }
        let overlaps = len > 0 && start < r_end && end > r_start;
        if overlaps {
            return Err(format!(
                "Segment {seg_idx} [{start:#010x}..{end:#010x}) crosses {r_name} boundary \
                 [{r_start:#010x}..{r_end:#010x})"
            ));
        }
    }
    Ok(EspMemoryRegion::Other)
}

fn checked_elf32_u32(val: usize, what: &str) -> Result<u32, String> {
    ensure(!what.is_empty(), "Missing ELF32 field description")?;
    let res = u32::try_from(val)
        .map_err(|_| format!("ELF32 {what} ({val}) exceeds 4 GiB u32::MAX limit"))?;
    ensure(res as usize == val, "ELF32 u32 conversion mismatch")?;
    Ok(res)
}

/// Wraps a raw ESP32 `0xE9` image into a valid little-endian `EM_XTENSA` ELF32.
///
/// # Errors
/// Returns an error message if:
/// - The image length is less than 24 bytes.
/// - The magic byte is not `0xE9`.
/// - The segment count is not within `1..=16`.
/// - The `hash_appended` header byte is neither `0x00` nor `0x01`.
/// - Segment headers or data exceed image boundaries, are unaligned, wrap past
///   the 32-bit address space, or cross an ESP32 memory region boundary.
/// - The segment XOR checksum does not match.
/// - The appended SHA-256 hash does not match (if enabled).
/// - The generated ELF32 layout exceeds the 32-bit file size limit.
const ELF_EHDR_SIZE_U32: u32 = 52;
const ELF_EHDR_SIZE_U16: u16 = 52;
const ELF_PHDR_SIZE_U16: u16 = 32;
const ELF_SHDR_SIZE_U16: u16 = 40;
const ELF_SYM_SIZE_U32: u32 = 16;

fn parse_esp_image_header(
    image: &[u8],
    entry_override: Option<u32>,
) -> Result<(u8, u32, bool), String> {
    ensure(
        image.len() >= ESP_IMAGE_HEADER_LEN,
        format!(
            "Image length {} is too short (minimum {} bytes)",
            image.len(),
            ESP_IMAGE_HEADER_LEN
        ),
    )?;
    let magic = image
        .first()
        .copied()
        .ok_or_else(|| "Truncated image header".to_string())?;
    ensure(
        magic == ESP_IMAGE_HEADER_MAGIC,
        format!("Invalid image magic {magic:#04x} (expected {ESP_IMAGE_HEADER_MAGIC:#04x})"),
    )?;
    let segment_count = image
        .get(1)
        .copied()
        .ok_or_else(|| "Truncated image header".to_string())?;
    ensure(
        (1..=16).contains(&segment_count),
        format!("Invalid segment count {segment_count} (must be 1..=16)"),
    )?;
    let header_entry = read_u32_le(image, 4)?;
    let entry_addr = entry_override.unwrap_or(header_entry);
    ensure(
        entry_addr == entry_override.unwrap_or(header_entry),
        "Entry address mismatch",
    )?;
    let hash_byte = image
        .get(23)
        .copied()
        .ok_or_else(|| "Truncated image header".to_string())?;
    let hash_appended = match hash_byte {
        0 => false,
        1 => true,
        other => {
            return Err(format!(
                "Invalid hash_appended byte {other:#04x} (expected 0x00 or 0x01)"
            ));
        }
    };
    Ok((segment_count, entry_addr, hash_appended))
}

fn parse_esp_segments(
    image: &[u8],
    segment_count: u8,
) -> Result<(Vec<EspSegment<'_>>, Vec<EspMemoryRegion>, usize, u8), String> {
    ensure(
        (1..=16).contains(&segment_count),
        "Segment count out of range",
    )?;
    let mut segments = Vec::with_capacity(segment_count as usize);
    let mut regions = Vec::with_capacity(segment_count as usize);
    let mut offset = ESP_IMAGE_HEADER_LEN;
    let mut xor_chk = ESP_CHECKSUM_SEED;

    for seg_idx in 0..segment_count {
        ensure(
            offset
                .checked_add(ESP_SEGMENT_HEADER_LEN)
                .is_some_and(|end| end <= image.len()),
            format!("Truncated segment {seg_idx} header at offset {offset}"),
        )?;
        let load_addr = read_u32_le(image, offset)?;
        let data_len = read_u32_le(image, offset + 4)? as usize;
        ensure(
            load_addr.is_multiple_of(4),
            format!("Segment {seg_idx} load address {load_addr:#010x} is not 4-byte aligned"),
        )?;
        offset = offset
            .checked_add(ESP_SEGMENT_HEADER_LEN)
            .ok_or_else(|| format!("Segment {seg_idx} header offset overflow"))?;
        let seg_data = offset
            .checked_add(data_len)
            .and_then(|end| image.get(offset..end))
            .ok_or_else(|| {
                format!("Truncated segment {seg_idx} payload (len {data_len}) at offset {offset}")
            })?;
        let region = classify_esp_segment(seg_idx as usize, load_addr, seg_data.len())?;
        for &b in seg_data {
            xor_chk ^= b;
        }
        segments.push(EspSegment {
            load_addr,
            data: seg_data,
        });
        regions.push(region);
        offset = offset
            .checked_add(data_len)
            .ok_or_else(|| format!("Segment {seg_idx} payload offset overflow"))?;
    }
    ensure(
        segments.len() == usize::from(segment_count),
        "Parsed segment count mismatch",
    )?;
    ensure(
        regions.len() == segments.len(),
        "Parsed region count mismatch",
    )?;
    ensure(offset <= image.len(), "Segment parser overran image")?;
    Ok((segments, regions, offset, xor_chk))
}

fn verify_esp_checksum_and_hash(
    image: &[u8],
    offset: usize,
    xor_chk: u8,
    hash_appended: bool,
) -> Result<(), String> {
    ensure(offset >= ESP_IMAGE_HEADER_LEN, "Offset before image header")?;
    ensure(offset < image.len(), "Offset past image end")?;
    let pad_len = 16 - (offset % 16);
    ensure((1..=16).contains(&pad_len), "Invalid checksum pad length")?;
    let chk_offset = offset
        .checked_add(pad_len - 1)
        .ok_or_else(|| "Image checksum offset overflow".to_string())?;
    ensure(
        chk_offset < image.len(),
        format!("Image truncated before checksum byte at offset {chk_offset}"),
    )?;
    let actual_chk = image
        .get(chk_offset)
        .copied()
        .ok_or_else(|| format!("Image truncated before checksum byte at offset {chk_offset}"))?;
    ensure(
        actual_chk == xor_chk,
        format!("Checksum mismatch: computed {xor_chk:#04x}, image has {actual_chk:#04x}"),
    )?;
    if hash_appended {
        let hash_start = chk_offset
            .checked_add(1)
            .ok_or_else(|| "Image SHA-256 offset overflow".to_string())?;
        let hash_end = hash_start
            .checked_add(32)
            .ok_or_else(|| "Image SHA-256 end offset overflow".to_string())?;
        let expected_hash = image.get(hash_start..hash_end).ok_or_else(|| {
            format!("Image truncated before 32-byte SHA-256 digest at offset {hash_start}")
        })?;
        let hashed_slice = image.get(..=chk_offset).ok_or_else(|| {
            format!("Image truncated before checksum byte at offset {chk_offset}")
        })?;
        let computed_hash = Sha256::try_digest(hashed_slice).map_err(|e| e.to_string())?;
        ensure(
            computed_hash == expected_hash,
            "Appended SHA-256 digest mismatch",
        )?;
    }
    Ok(())
}

fn build_elf_symtab(
    entry_addr: u32,
    segments: &[EspSegment<'_>],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    ensure(!segments.is_empty(), "Cannot build symtab without segments")?;
    let mut strtab = vec![0u8];
    let entry_name_off = checked_elf32_u32(strtab.len(), "strtab entry name offset")?;
    strtab.extend_from_slice(b"_entry\0");
    ensure(entry_name_off == 1, "Unexpected _entry strtab offset")?;
    ensure(strtab.len() == 8, "Unexpected strtab length")?;

    let mut entry_shndx = SHN_ABS;
    for (i, seg) in segments.iter().enumerate() {
        let start = u64::from(seg.load_addr);
        let end = start + seg.data.len() as u64;
        if (start..end).contains(&u64::from(entry_addr)) {
            entry_shndx = u16::try_from(i + 1)
                .map_err(|_| "Segment section index exceeds u16".to_string())?;
            break;
        }
    }

    let mut mmio_symbols = Vec::new();
    for &(name, addr) in crate::verify_invariants::AUTHORITATIVE_MMIO_REGISTERS {
        if (0x3FF0_0000..0x4000_0000).contains(&addr) {
            let name_off = checked_elf32_u32(strtab.len(), "strtab mmio symbol offset")?;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0u8);
            mmio_symbols.push((name_off, addr));
        }
    }

    let mut symtab_bytes = Vec::with_capacity(32 + mmio_symbols.len() * 16);
    symtab_bytes.extend_from_slice(&[0u8; 16]);
    symtab_bytes.extend_from_slice(&entry_name_off.to_le_bytes());
    symtab_bytes.extend_from_slice(&entry_addr.to_le_bytes());
    symtab_bytes.extend_from_slice(&0u32.to_le_bytes());
    symtab_bytes.push((STB_GLOBAL << 4) | (STT_FUNC & 0xF));
    symtab_bytes.push(0);
    symtab_bytes.extend_from_slice(&entry_shndx.to_le_bytes());
    for (name_off, addr) in &mmio_symbols {
        symtab_bytes.extend_from_slice(&name_off.to_le_bytes());
        symtab_bytes.extend_from_slice(&addr.to_le_bytes());
        symtab_bytes.extend_from_slice(&4u32.to_le_bytes());
        symtab_bytes.push((STB_GLOBAL << 4) | 1);
        symtab_bytes.push(0);
        symtab_bytes.extend_from_slice(&SHN_ABS.to_le_bytes());
    }
    ensure(
        symtab_bytes.len() == 32 + mmio_symbols.len() * 16,
        "Unexpected ELF symtab size",
    )?;
    Ok((strtab, symtab_bytes))
}

struct ShstrtabInfo {
    shstrtab: Vec<u8>,
    seg_sh_names: Vec<u32>,
    symtab_name_off: u32,
    strtab_name_off: u32,
    shstrtab_name_off: u32,
}

#[derive(Default)]
struct RegionNameCounts {
    dram: usize,
    iram: usize,
    rtc_iram: usize,
    flash_irom: usize,
}

fn format_region_section_name(
    region: EspMemoryRegion,
    counts: &mut RegionNameCounts,
    idx: usize,
) -> String {
    match region {
        EspMemoryRegion::Dram => {
            let n = format!(".dram{}", counts.dram);
            counts.dram += 1;
            n
        }
        EspMemoryRegion::Iram => {
            let n = format!(".iram{}", counts.iram);
            counts.iram += 1;
            n
        }
        EspMemoryRegion::RtcFastIram => {
            let n = format!(".rtc_iram{}", counts.rtc_iram);
            counts.rtc_iram += 1;
            n
        }
        EspMemoryRegion::FlashIrom => {
            let n = format!(".irom{}", counts.flash_irom);
            counts.flash_irom += 1;
            n
        }
        EspMemoryRegion::Other => format!(".seg{idx}"),
    }
}

fn build_elf_shstrtab(regions: &[EspMemoryRegion]) -> Result<ShstrtabInfo, String> {
    ensure(!regions.is_empty(), "Cannot build shstrtab without regions")?;
    let mut shstrtab = vec![0u8];
    let mut seg_sh_names = Vec::with_capacity(regions.len());
    let mut counts = RegionNameCounts::default();

    for (i, &region) in regions.iter().enumerate() {
        let name_off = checked_elf32_u32(shstrtab.len(), "shstrtab section name offset")?;
        let sec_name = format_region_section_name(region, &mut counts, i);
        shstrtab.extend_from_slice(sec_name.as_bytes());
        shstrtab.push(0u8);
        seg_sh_names.push(name_off);
    }

    let symtab_name_off = checked_elf32_u32(shstrtab.len(), "shstrtab .symtab offset")?;
    shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name_off = checked_elf32_u32(shstrtab.len(), "shstrtab .strtab offset")?;
    shstrtab.extend_from_slice(b".strtab\0");
    let shstrtab_name_off = checked_elf32_u32(shstrtab.len(), "shstrtab .shstrtab offset")?;
    shstrtab.extend_from_slice(b".shstrtab\0");
    ensure(
        seg_sh_names.len() == regions.len(),
        "Section name offset count mismatch",
    )?;
    ensure(shstrtab.len() > 1, "shstrtab is empty")?;
    ensure(
        shstrtab_name_off > strtab_name_off,
        "Invalid shstrtab offsets",
    )?;
    Ok(ShstrtabInfo {
        shstrtab,
        seg_sh_names,
        symtab_name_off,
        strtab_name_off,
        shstrtab_name_off,
    })
}

struct ElfLayout {
    seg_offs: SegmentOffsets,
    strtab: Vec<u8>,
    symtab_bytes: Vec<u8>,
    shstr: ShstrtabInfo,
    strtab_sec_idx: u32,
    shstrtab_sec_idx: u16,
    total_sections_u16: u16,
    phnum_u16: u16,
    tbl: TableOffsets,
}

struct SegmentOffsets {
    seg_offsets: Vec<usize>,
    seg_offsets_u32: Vec<u32>,
    seg_lens_u32: Vec<u32>,
    after_segs: usize,
}

fn compute_segment_offsets(
    segments: &[EspSegment<'_>],
    start_offset: usize,
) -> Result<SegmentOffsets, String> {
    ensure(!segments.is_empty(), "No segments to lay out")?;
    ensure(
        start_offset >= ELF_EHDR_SIZE,
        "Start offset inside ELF header",
    )?;
    let phnum = segments.len();
    let mut current_offset = start_offset;
    let mut seg_offsets = Vec::with_capacity(phnum);
    let mut seg_offsets_u32 = Vec::with_capacity(phnum);
    let mut seg_lens_u32 = Vec::with_capacity(phnum);
    for seg in segments {
        current_offset = padded_len(current_offset)?;
        let off_u32 = checked_elf32_u32(current_offset, "segment offset")?;
        let len_u32 = checked_elf32_u32(seg.data.len(), "segment size")?;
        seg_offsets.push(current_offset);
        seg_offsets_u32.push(off_u32);
        seg_lens_u32.push(len_u32);
        current_offset = current_offset
            .checked_add(seg.data.len())
            .ok_or_else(|| "ELF32 segment offset overflow".to_string())?;
    }
    ensure(seg_offsets.len() == phnum, "Segment offset count mismatch")?;
    ensure(current_offset >= start_offset, "Segment offset regressed")?;
    Ok(SegmentOffsets {
        seg_offsets,
        seg_offsets_u32,
        seg_lens_u32,
        after_segs: current_offset,
    })
}

fn align_table_offset(
    current_offset: usize,
    table_len: usize,
    what_off: &str,
    what_len: &str,
    what_end: &str,
) -> Result<(usize, u32, u32, usize), String> {
    ensure(
        !what_off.is_empty() && !what_len.is_empty(),
        "Missing table label",
    )?;
    let offset = padded_len(current_offset)?;
    ensure(offset >= current_offset, "Aligned table offset regressed")?;
    let offset_u32 = checked_elf32_u32(offset, what_off)?;
    let len_u32 = checked_elf32_u32(table_len, what_len)?;
    let next_offset = offset
        .checked_add(table_len)
        .ok_or_else(|| what_end.to_string())?;
    ensure(next_offset >= offset, "Table offset regressed")?;
    Ok((offset, offset_u32, len_u32, next_offset))
}

struct TableOffsets {
    symtab_offset: usize,
    symtab_offset_u32: u32,
    symtab_len_u32: u32,
    strtab_offset: usize,
    strtab_offset_u32: u32,
    strtab_len_u32: u32,
    shstrtab_offset: usize,
    shstrtab_offset_u32: u32,
    shstrtab_len_u32: u32,
    shoff: usize,
    shoff_u32: u32,
    total_elf_len: usize,
}

fn compute_total_elf_len(shoff: usize, total_sections: usize) -> Result<usize, String> {
    ensure(total_sections >= 4, "Total sections below minimum")?;
    ensure(shoff >= ELF_EHDR_SIZE, "shoff inside ELF header")?;
    let sh_table_bytes = total_sections
        .checked_mul(ELF_SHDR_SIZE)
        .ok_or_else(|| "ELF32 section header table size overflow".to_string())?;
    let total_elf_len = shoff
        .checked_add(sh_table_bytes)
        .ok_or_else(|| "ELF32 total output size overflow".to_string())?;
    let _ = checked_elf32_u32(total_elf_len, "total file size")?;
    ensure(
        isize::try_from(total_elf_len).is_ok(),
        format!("ELF32 total file size ({total_elf_len}) exceeds allocation limit"),
    )?;
    Ok(total_elf_len)
}

fn compute_table_offsets(
    after_segs: usize,
    symtab_len: usize,
    strtab_len: usize,
    shstrtab_len: usize,
    total_sections: usize,
) -> Result<TableOffsets, String> {
    ensure(
        after_segs >= ELF_EHDR_SIZE,
        "Table offset inside ELF header",
    )?;
    ensure(
        symtab_len > 0 && strtab_len > 0 && shstrtab_len > 0,
        "Empty ELF table",
    )?;
    let (symtab_offset, symtab_offset_u32, symtab_len_u32, after_symtab) = align_table_offset(
        after_segs,
        symtab_len,
        ".symtab offset",
        ".symtab size",
        "ELF32 .symtab end offset overflow",
    )?;
    let (strtab_offset, strtab_offset_u32, strtab_len_u32, after_strtab) = align_table_offset(
        after_symtab,
        strtab_len,
        ".strtab offset",
        ".strtab size",
        "ELF32 .strtab end offset overflow",
    )?;
    let (shstrtab_offset, shstrtab_offset_u32, shstrtab_len_u32, after_shstrtab) =
        align_table_offset(
            after_strtab,
            shstrtab_len,
            ".shstrtab offset",
            ".shstrtab size",
            "ELF32 .shstrtab end offset overflow",
        )?;
    let shoff = padded_len(after_shstrtab)?;
    let shoff_u32 = checked_elf32_u32(shoff, "e_shoff")?;
    let total_elf_len = compute_total_elf_len(shoff, total_sections)?;
    Ok(TableOffsets {
        symtab_offset,
        symtab_offset_u32,
        symtab_len_u32,
        strtab_offset,
        strtab_offset_u32,
        strtab_len_u32,
        shstrtab_offset,
        shstrtab_offset_u32,
        shstrtab_len_u32,
        shoff,
        shoff_u32,
        total_elf_len,
    })
}

fn compute_elf_layout(
    entry_addr: u32,
    segments: &[EspSegment<'_>],
    regions: &[EspMemoryRegion],
) -> Result<ElfLayout, String> {
    ensure(!segments.is_empty(), "No segments for ELF layout")?;
    ensure(
        segments.len() == regions.len(),
        "Segments and regions length mismatch",
    )?;
    let phnum = segments.len();
    let ph_table_bytes = phnum
        .checked_mul(ELF_PHDR_SIZE)
        .ok_or_else(|| "ELF32 program header table size overflow".to_string())?;
    let header_end = ELF_EHDR_SIZE
        .checked_add(ph_table_bytes)
        .ok_or_else(|| "ELF32 program header table offset overflow".to_string())?;
    let seg_offs = compute_segment_offsets(segments, header_end)?;
    let (strtab, symtab_bytes) = build_elf_symtab(entry_addr, segments)?;
    let shstr = build_elf_shstrtab(regions)?;
    let strtab_sec_idx = checked_elf32_u32(phnum + 2, "strtab section index")?;
    let shstrtab_sec_idx = u16::try_from(phnum + 3)
        .map_err(|_| "ELF32 shstrtab section index exceeds u16".to_string())?;
    let total_sections = phnum
        .checked_add(4)
        .ok_or_else(|| "ELF32 section count overflow".to_string())?;
    let total_sections_u16 =
        u16::try_from(total_sections).map_err(|_| "ELF32 section count exceeds u16".to_string())?;
    let phnum_u16 =
        u16::try_from(phnum).map_err(|_| "ELF32 program header count exceeds u16".to_string())?;
    let tbl = compute_table_offsets(
        seg_offs.after_segs,
        symtab_bytes.len(),
        strtab.len(),
        shstr.shstrtab.len(),
        total_sections,
    )?;
    ensure(
        tbl.total_elf_len > tbl.shoff,
        "Total ELF length must exceed section header offset",
    )?;
    Ok(ElfLayout {
        seg_offs,
        strtab,
        symtab_bytes,
        shstr,
        strtab_sec_idx,
        shstrtab_sec_idx,
        total_sections_u16,
        phnum_u16,
        tbl,
    })
}

fn emit_elf_header_and_phdrs(
    elf: &mut Vec<u8>,
    entry_addr: u32,
    segments: &[EspSegment<'_>],
    regions: &[EspMemoryRegion],
    layout: &ElfLayout,
) {
    elf.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf.push(ELFCLASS32);
    elf.push(ELFDATA2LSB);
    elf.push(EV_CURRENT);
    elf.push(0);
    elf.extend_from_slice(&[0u8; 8]);
    elf.extend_from_slice(&ET_EXEC.to_le_bytes());
    elf.extend_from_slice(&EM_XTENSA.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&entry_addr.to_le_bytes());
    elf.extend_from_slice(&ELF_EHDR_SIZE_U32.to_le_bytes());
    elf.extend_from_slice(&layout.tbl.shoff_u32.to_le_bytes());
    elf.extend_from_slice(&0x300u32.to_le_bytes());
    elf.extend_from_slice(&ELF_EHDR_SIZE_U16.to_le_bytes());
    elf.extend_from_slice(&ELF_PHDR_SIZE_U16.to_le_bytes());
    elf.extend_from_slice(&layout.phnum_u16.to_le_bytes());
    elf.extend_from_slice(&ELF_SHDR_SIZE_U16.to_le_bytes());
    elf.extend_from_slice(&layout.total_sections_u16.to_le_bytes());
    elf.extend_from_slice(&layout.shstrtab_sec_idx.to_le_bytes());

    for ((seg, region), (&off_u32, &len_u32)) in segments.iter().zip(regions.iter()).zip(
        layout
            .seg_offs
            .seg_offsets_u32
            .iter()
            .zip(layout.seg_offs.seg_lens_u32.iter()),
    ) {
        elf.extend_from_slice(&PT_LOAD.to_le_bytes());
        elf.extend_from_slice(&off_u32.to_le_bytes());
        elf.extend_from_slice(&seg.load_addr.to_le_bytes());
        elf.extend_from_slice(&seg.load_addr.to_le_bytes());
        elf.extend_from_slice(&len_u32.to_le_bytes());
        elf.extend_from_slice(&len_u32.to_le_bytes());
        elf.extend_from_slice(&region.phdr_flags().to_le_bytes());
        elf.extend_from_slice(&4u32.to_le_bytes());
    }
}

struct ShdrParams {
    name: u32,
    sh_type: u32,
    flags: u32,
    addr: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    addralign: u32,
    entsize: u32,
}

fn push_shdr(elf: &mut Vec<u8>, sh: &ShdrParams) {
    elf.extend_from_slice(&sh.name.to_le_bytes());
    elf.extend_from_slice(&sh.sh_type.to_le_bytes());
    elf.extend_from_slice(&sh.flags.to_le_bytes());
    elf.extend_from_slice(&sh.addr.to_le_bytes());
    elf.extend_from_slice(&sh.offset.to_le_bytes());
    elf.extend_from_slice(&sh.size.to_le_bytes());
    elf.extend_from_slice(&sh.link.to_le_bytes());
    elf.extend_from_slice(&sh.info.to_le_bytes());
    elf.extend_from_slice(&sh.addralign.to_le_bytes());
    elf.extend_from_slice(&sh.entsize.to_le_bytes());
}

fn emit_elf_sections_data(elf: &mut Vec<u8>, segments: &[EspSegment<'_>], layout: &ElfLayout) {
    for (seg, &target_off) in segments.iter().zip(layout.seg_offs.seg_offsets.iter()) {
        elf.resize(target_off, 0);
        elf.extend_from_slice(seg.data);
    }
    elf.resize(layout.tbl.symtab_offset, 0);
    elf.extend_from_slice(&layout.symtab_bytes);
    elf.resize(layout.tbl.strtab_offset, 0);
    elf.extend_from_slice(&layout.strtab);
    elf.resize(layout.tbl.shstrtab_offset, 0);
    elf.extend_from_slice(&layout.shstr.shstrtab);
    elf.resize(layout.tbl.shoff, 0);
    elf.extend_from_slice(&[0u8; 40]);
}

fn emit_elf_sections_and_shdrs(
    elf: &mut Vec<u8>,
    segments: &[EspSegment<'_>],
    regions: &[EspMemoryRegion],
    layout: &ElfLayout,
) {
    emit_elf_sections_data(elf, segments, layout);
    for (((seg, region), &sh_name), (&off_u32, &len_u32)) in segments
        .iter()
        .zip(regions.iter())
        .zip(layout.shstr.seg_sh_names.iter())
        .zip(
            layout
                .seg_offs
                .seg_offsets_u32
                .iter()
                .zip(layout.seg_offs.seg_lens_u32.iter()),
        )
    {
        push_shdr(
            elf,
            &ShdrParams {
                name: sh_name,
                sh_type: SHT_PROGBITS,
                flags: region.shdr_flags(),
                addr: seg.load_addr,
                offset: off_u32,
                size: len_u32,
                link: 0,
                info: 0,
                addralign: 4,
                entsize: 0,
            },
        );
    }
    emit_elf_meta_shdrs(elf, layout);
}

fn emit_elf_meta_shdrs(elf: &mut Vec<u8>, layout: &ElfLayout) {
    push_shdr(
        elf,
        &ShdrParams {
            name: layout.shstr.symtab_name_off,
            sh_type: SHT_SYMTAB,
            flags: 0,
            addr: 0,
            offset: layout.tbl.symtab_offset_u32,
            size: layout.tbl.symtab_len_u32,
            link: layout.strtab_sec_idx,
            info: 1,
            addralign: 4,
            entsize: ELF_SYM_SIZE_U32,
        },
    );
    push_shdr(
        elf,
        &ShdrParams {
            name: layout.shstr.strtab_name_off,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: layout.tbl.strtab_offset_u32,
            size: layout.tbl.strtab_len_u32,
            link: 0,
            info: 0,
            addralign: 1,
            entsize: 0,
        },
    );
    push_shdr(
        elf,
        &ShdrParams {
            name: layout.shstr.shstrtab_name_off,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: layout.tbl.shstrtab_offset_u32,
            size: layout.tbl.shstrtab_len_u32,
            link: 0,
            info: 0,
            addralign: 1,
            entsize: 0,
        },
    );
}

/// Wraps a raw ESP32 `0xE9` image into a valid little-endian `EM_XTENSA` ELF32.
///
/// # Errors
/// Returns an error message if:
/// - The image length is less than 24 bytes.
/// - The magic byte is not `0xE9`.
/// - The segment count is not within `1..=16`.
/// - The `hash_appended` header byte is neither `0x00` nor `0x01`.
/// - Segment headers or data exceed image boundaries, are unaligned, wrap past
///   the 32-bit address space, or cross an ESP32 memory region boundary.
/// - The segment XOR checksum does not match.
/// - The appended SHA-256 hash does not match (if enabled).
/// - The generated ELF32 layout exceeds the 32-bit file size limit.
pub fn wrap_esp_image_to_elf(image: &[u8], entry_override: Option<u32>) -> Result<Vec<u8>, String> {
    ensure(!image.is_empty(), "ESP image is empty")?;
    let (segment_count, entry_addr, hash_appended) = parse_esp_image_header(image, entry_override)?;
    ensure(
        (1..=16).contains(&segment_count),
        "ESP segment count out of range",
    )?;
    let (segments, regions, offset, xor_chk) = parse_esp_segments(image, segment_count)?;
    ensure(!segments.is_empty(), "ESP image has no segments")?;
    ensure(
        regions.len() == segments.len(),
        "ESP segment/region count mismatch",
    )?;
    verify_esp_checksum_and_hash(image, offset, xor_chk, hash_appended)?;

    let layout = compute_elf_layout(entry_addr, &segments, &regions)?;
    ensure(
        layout.tbl.total_elf_len >= ELF_EHDR_SIZE,
        "ELF layout smaller than header",
    )?;
    let mut elf = Vec::with_capacity(layout.tbl.total_elf_len);
    emit_elf_header_and_phdrs(&mut elf, entry_addr, &segments, &regions, &layout);
    emit_elf_sections_and_shdrs(&mut elf, &segments, &regions, &layout);
    ensure(
        elf.len() == layout.tbl.total_elf_len,
        "Generated ELF size mismatch",
    )?;
    ensure(
        elf.len() >= ELF_EHDR_SIZE,
        "Generated ELF smaller than ELF32 header",
    )?;
    Ok(elf)
}

fn parse_wrap_entry_hex(raw: &OsString) -> Result<u32, String> {
    ensure(!raw.is_empty(), "Empty --entry argument")?;
    let hex_raw = raw.to_str().ok_or_else(|| {
        format!(
            "Invalid non-UTF-8 hex entry address '{}'",
            raw.to_string_lossy()
        )
    })?;
    ensure(hex_raw.len() <= 32, "Hex entry address argument too long")?;
    let hex_str = hex_raw.trim();
    ensure(!hex_str.is_empty(), "Empty hex entry address")?;
    let clean = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    ensure(!clean.is_empty(), "Empty hex entry digits")?;
    ensure(clean.len() <= 8, "Hex entry address exceeds 32 bits")?;
    let val = u32::from_str_radix(clean, 16)
        .map_err(|e| format!("Invalid hex entry address '{hex_str}': {e}"))?;
    Ok(val)
}

fn apply_wrap_flag(
    flag: &str,
    val: &OsString,
    input_path: &mut Option<PathBuf>,
    output_path: &mut Option<PathBuf>,
    entry_override: &mut Option<u32>,
) -> Result<(), String> {
    ensure(!flag.is_empty(), "Empty option for wrap-esp-image-elf")?;
    ensure(!val.is_empty(), format!("Empty value for {flag}"))?;
    match flag {
        "--input" | "-i" => *input_path = Some(PathBuf::from(val)),
        "--output" | "-o" => *output_path = Some(PathBuf::from(val)),
        "--entry" | "-e" => *entry_override = Some(parse_wrap_entry_hex(val)?),
        other => return Err(format!("Unknown option '{other}' for wrap-esp-image-elf")),
    }
    Ok(())
}

pub(crate) fn print_wrap_help() {
    println!(
        "Usage: cargo xtask wrap-esp-image-elf \
         --input <BIN> --output <ELF> [--entry <HEX>]"
    );
}

fn parse_wrap_args(args: &[OsString]) -> Result<Option<(PathBuf, PathBuf, Option<u32>)>, String> {
    const MAX_WRAP_ARGS: usize = 8;
    ensure(
        args.len() <= MAX_WRAP_ARGS,
        "Too many arguments for wrap-esp-image-elf",
    )?;
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut entry_override: Option<u32> = None;
    let mut i = 0;
    for _ in 0..MAX_WRAP_ARGS {
        let Some(arg) = args.get(i) else {
            break;
        };
        let flag = arg.to_str().ok_or_else(|| {
            format!(
                "Invalid non-UTF-8 option '{}' for wrap-esp-image-elf",
                arg.to_string_lossy()
            )
        })?;
        if matches!(flag, "--help" | "-h") {
            print_wrap_help();
            return Ok(None);
        }
        if !matches!(
            flag,
            "--input" | "-i" | "--output" | "-o" | "--entry" | "-e"
        ) {
            return Err(format!("Unknown option '{flag}' for wrap-esp-image-elf"));
        }
        i += 1;
        let val = args
            .get(i)
            .ok_or_else(|| format!("Missing argument for {flag}"))?;
        apply_wrap_flag(
            flag,
            val,
            &mut input_path,
            &mut output_path,
            &mut entry_override,
        )?;
        i += 1;
    }
    ensure(i == args.len(), "Unparsed arguments for wrap-esp-image-elf")?;
    let input = input_path.ok_or_else(|| "Missing required --input <BIN> argument".to_string())?;
    let output =
        output_path.ok_or_else(|| "Missing required --output <ELF> argument".to_string())?;
    ensure(
        !input.as_os_str().is_empty() && !output.as_os_str().is_empty(),
        "Input and output paths must be non-empty",
    )?;
    Ok(Some((input, output, entry_override)))
}

/// Runs the `wrap-esp-image-elf` CLI subcommand.
///
/// # Errors
/// Returns an error message if parsing fails, input file cannot be read,
/// ELF conversion fails, or output file cannot be written.
pub fn run(args: &[OsString]) -> Result<(), String> {
    ensure(!args.is_empty(), "Missing arguments for wrap-esp-image-elf")?;
    ensure(args.len() <= 8, "Too many arguments for wrap-esp-image-elf")?;
    let Some((input, output, entry_override)) = parse_wrap_args(args)? else {
        return Ok(());
    };

    let image_bytes = fs::read(&input)
        .map_err(|e| format!("Failed to read input image '{}': {e}", input.display()))?;
    ensure(!image_bytes.is_empty(), "Input image file is empty")?;

    let elf_bytes = wrap_esp_image_to_elf(&image_bytes, entry_override)?;
    ensure(
        elf_bytes.len() >= ELF_EHDR_SIZE,
        "Generated ELF is smaller than ELF32 header",
    )?;

    fs::write(&output, &elf_bytes)
        .map_err(|e| format!("Failed to write output ELF '{}': {e}", output.display()))?;

    println!(
        "Successfully wrapped '{}' into '{}' ({} bytes, entry {:#010x})",
        input.display(),
        output.display(),
        elf_bytes.len(),
        entry_override.unwrap_or_else(|| read_u32_le(&image_bytes, 4).unwrap_or(0))
    );

    Ok(())
}

/// Parsed fields from an ELF32 little-endian file header.
struct Elf32Header {
    machine: u16,
    entry: u32,
    phoff: usize,
    shoff: usize,
    phentsize: usize,
    phnum: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    ensure(off <= bytes.len(), format!("Offset {off} out of bounds"))?;
    let end = off
        .checked_add(2)
        .ok_or_else(|| format!("Offset overflow reading u16 at offset {off}"))?;
    ensure(
        end <= bytes.len(),
        format!("Unexpected EOF reading u16 at offset {off}"),
    )?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at offset {off}"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| format!("Failed to decode u16 at offset {off}"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    ensure(off <= bytes.len(), format!("Offset {off} out of bounds"))?;
    let end = off
        .checked_add(4)
        .ok_or_else(|| format!("Offset overflow reading u32 at offset {off}"))?;
    ensure(
        end <= bytes.len(),
        format!("Unexpected EOF reading u32 at offset {off}"),
    )?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at offset {off}"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| format!("Failed to decode u32 at offset {off}"))?;
    Ok(u32::from_le_bytes(arr))
}

fn validate_elf32_ident(elf_bytes: &[u8]) -> Result<(), String> {
    ensure(
        elf_bytes.len() >= ELF_EHDR_SIZE,
        format!(
            "ELF length {} is shorter than 52-byte ELF32 header",
            elf_bytes.len()
        ),
    )?;
    ensure(
        elf_bytes.get(0..4) == Some(b"\x7fELF"),
        "Invalid ELF magic (expected \\x7fELF)",
    )?;
    let ei_class = elf_bytes.get(4).copied().unwrap_or(0);
    ensure(
        ei_class == ELFCLASS32,
        format!("Unsupported ELF class {ei_class} (expected ELFCLASS32={ELFCLASS32})"),
    )?;
    let ei_data = elf_bytes.get(5).copied().unwrap_or(0);
    ensure(
        ei_data == ELFDATA2LSB,
        format!("Unsupported ELF endianness {ei_data} (expected ELFDATA2LSB={ELFDATA2LSB})"),
    )?;
    let ident_version = elf_bytes.get(6).copied().unwrap_or(0);
    ensure(
        ident_version == EV_CURRENT,
        format!("Unsupported ELF ident version {ident_version} (expected EV_CURRENT={EV_CURRENT})"),
    )?;
    ensure(elf_bytes.len() >= 16, "ELF ident truncated")?;
    Ok(())
}

fn parse_elf32_header(elf_bytes: &[u8]) -> Result<Elf32Header, String> {
    validate_elf32_ident(elf_bytes)?;
    let e_type = read_u16_le(elf_bytes, 16)?;
    ensure(
        e_type == ET_EXEC,
        format!("Unsupported ELF type {e_type} (expected ET_EXEC={ET_EXEC})"),
    )?;
    let elf_version = read_u32_le(elf_bytes, 20)?;
    ensure(
        elf_version == u32::from(EV_CURRENT),
        format!("Unsupported ELF version {elf_version} (expected EV_CURRENT={EV_CURRENT})"),
    )?;
    let raw_phnum = read_u16_le(elf_bytes, 44)?;
    ensure(
        raw_phnum != 0xFFFF,
        "Extended program header numbering (PN_XNUM=0xFFFF) is not supported",
    )?;
    let machine = read_u16_le(elf_bytes, 18)?;
    let entry = read_u32_le(elf_bytes, 24)?;
    let phoff = read_u32_le(elf_bytes, 28)? as usize;
    let shoff = read_u32_le(elf_bytes, 32)? as usize;
    let phentsize = read_u16_le(elf_bytes, 42)? as usize;
    let shentsize = read_u16_le(elf_bytes, 46)? as usize;
    let shnum = read_u16_le(elf_bytes, 48)? as usize;
    let shstrndx = read_u16_le(elf_bytes, 50)? as usize;
    ensure(phoff >= ELF_EHDR_SIZE || phoff == 0, "Invalid ELF phoff")?;

    Ok(Elf32Header {
        machine,
        entry,
        phoff,
        shoff,
        phentsize,
        phnum: raw_phnum as usize,
        shentsize,
        shnum,
        shstrndx,
    })
}

fn validate_phdr_table(hdr: &Elf32Header, file_len: usize) -> Result<(), String> {
    ensure(file_len >= ELF_EHDR_SIZE, "ELF shorter than header")?;
    ensure(
        hdr.phnum != 0,
        "ELF contains no program headers (e_phnum == 0)",
    )?;
    ensure(
        hdr.phoff >= ELF_EHDR_SIZE,
        format!(
            "Invalid e_phoff {} (must be >= ELF32 header size {ELF_EHDR_SIZE})",
            hdr.phoff
        ),
    )?;
    ensure(
        hdr.phentsize >= ELF_PHDR_SIZE,
        format!(
            "Invalid e_phentsize {} (expected >= {ELF_PHDR_SIZE})",
            hdr.phentsize
        ),
    )?;
    let table_bytes = hdr
        .phnum
        .checked_mul(hdr.phentsize)
        .ok_or_else(|| "Program header table size overflow".to_string())?;
    ensure(
        table_bytes >= ELF_PHDR_SIZE,
        "Program header table too small",
    )?;
    let table_end = hdr
        .phoff
        .checked_add(table_bytes)
        .ok_or_else(|| "Program header table offset overflow".to_string())?;
    ensure(
        table_end <= file_len,
        format!(
            "Program header table [{}..{table_end}] exceeds ELF length {file_len}",
            hdr.phoff
        ),
    )?;
    Ok(())
}

fn validate_shdr_table(hdr: &Elf32Header, file_len: usize) -> Result<(), String> {
    ensure(file_len >= ELF_EHDR_SIZE, "ELF shorter than header")?;
    if hdr.shnum == 0 {
        ensure(
            hdr.shoff <= file_len,
            format!("e_shoff {} exceeds ELF length {file_len}", hdr.shoff),
        )?;
        return Ok(());
    }
    ensure(
        hdr.shoff >= ELF_EHDR_SIZE,
        format!(
            "Invalid e_shoff {} (must be >= ELF32 header size {ELF_EHDR_SIZE})",
            hdr.shoff
        ),
    )?;
    ensure(
        hdr.shentsize >= ELF_SHDR_SIZE,
        format!(
            "Invalid e_shentsize {} (expected >= {ELF_SHDR_SIZE})",
            hdr.shentsize
        ),
    )?;
    let table_bytes = hdr
        .shnum
        .checked_mul(hdr.shentsize)
        .ok_or_else(|| "Section header table size overflow".to_string())?;
    ensure(
        table_bytes >= ELF_SHDR_SIZE,
        "Section header table too small",
    )?;
    let table_end = hdr
        .shoff
        .checked_add(table_bytes)
        .ok_or_else(|| "Section header table offset overflow".to_string())?;
    ensure(
        table_end <= file_len,
        format!(
            "Section header table [{}..{table_end}] exceeds ELF length {file_len}",
            hdr.shoff
        ),
    )?;
    Ok(())
}

/// A loadable `PT_LOAD` segment of an ELF32 executable, including `NOLOAD`
/// segments (`p_filesz == 0 && p_memsz > 0`, which carry an empty `data`
/// slice).
#[derive(Debug, Clone, Copy)]
struct PtLoad<'a> {
    index: usize,
    vaddr: u32,
    memsz: u32,
    flags: u32,
    data: &'a [u8],
}

fn slice_pt_load_data(
    elf_bytes: &[u8],
    idx: usize,
    p_offset: usize,
    p_filesz: usize,
) -> Result<&[u8], String> {
    if p_filesz == 0 {
        return Ok(&[]);
    }
    let seg_end = p_offset
        .checked_add(p_filesz)
        .ok_or_else(|| format!("PT_LOAD[{idx}] offset+filesz overflow"))?;
    ensure(
        seg_end <= elf_bytes.len(),
        format!(
            "PT_LOAD[{idx}] slice [{p_offset}..{seg_end}] exceeds ELF len {}",
            elf_bytes.len()
        ),
    )?;
    let slice = elf_bytes.get(p_offset..seg_end).ok_or_else(|| {
        format!(
            "PT_LOAD[{idx}] slice [{p_offset}..{seg_end}] exceeds ELF len {}",
            elf_bytes.len()
        )
    })?;
    ensure(slice.len() == p_filesz, "PT_LOAD slice length mismatch")?;
    ensure(!slice.is_empty(), "PT_LOAD slice unexpectedly empty")?;
    Ok(slice)
}

fn parse_single_pt_load<'a>(
    elf_bytes: &'a [u8],
    hdr: &Elf32Header,
    idx: usize,
) -> Result<Option<PtLoad<'a>>, String> {
    ensure(idx < hdr.phnum, "PT_LOAD index out of range")?;
    ensure(
        hdr.phentsize >= ELF_PHDR_SIZE,
        "Program header size too small",
    )?;
    let step = idx
        .checked_mul(hdr.phentsize)
        .ok_or_else(|| format!("PT_LOAD[{idx}] header offset overflow"))?;
    let ph = hdr
        .phoff
        .checked_add(step)
        .ok_or_else(|| format!("PT_LOAD[{idx}] header offset overflow"))?;
    let ph_off = |delta: usize| -> Result<usize, String> {
        ph.checked_add(delta)
            .ok_or_else(|| format!("PT_LOAD[{idx}] field offset overflow"))
    };
    let p_type = read_u32_le(elf_bytes, ph)?;
    let p_offset = read_u32_le(elf_bytes, ph_off(4)?)? as usize;
    let p_vaddr = read_u32_le(elf_bytes, ph_off(8)?)?;
    let p_filesz = read_u32_le(elf_bytes, ph_off(16)?)? as usize;
    let p_memsz = read_u32_le(elf_bytes, ph_off(20)?)?;
    let p_flags = read_u32_le(elf_bytes, ph_off(24)?)?;

    if p_type != PT_LOAD {
        return Ok(None);
    }
    ensure(
        p_filesz <= p_memsz as usize,
        format!("PT_LOAD[{idx}] corrupt: p_filesz ({p_filesz}) > p_memsz ({p_memsz})"),
    )?;
    ensure(
        u64::from(p_vaddr)
            .checked_add(u64::from(p_memsz))
            .is_some_and(|end| end <= (1u64 << 32)),
        format!("PT_LOAD[{idx}] [{p_vaddr:#010x}..+{p_memsz:#x}) wraps past 32-bit address space"),
    )?;
    if p_filesz == 0 && p_memsz == 0 {
        return Ok(None);
    }
    let data = slice_pt_load_data(elf_bytes, idx, p_offset, p_filesz)?;
    Ok(Some(PtLoad {
        index: idx,
        vaddr: p_vaddr,
        memsz: p_memsz,
        flags: p_flags,
        data,
    }))
}

fn collect_pt_load_segments<'a>(
    elf_bytes: &'a [u8],
    hdr: &Elf32Header,
) -> Result<Vec<PtLoad<'a>>, String> {
    validate_phdr_table(hdr, elf_bytes.len())?;
    ensure(hdr.phnum > 0, "ELF must have at least one program header")?;
    let mut segments = Vec::new();
    for idx in 0..hdr.phnum {
        if let Some(seg) = parse_single_pt_load(elf_bytes, hdr, idx)? {
            segments.push(seg);
        }
    }
    ensure(
        segments.len() <= hdr.phnum,
        "Collected more PT_LOAD segments than program headers",
    )?;
    Ok(segments)
}

fn validate_non_overlapping_pt_load(segments: &[PtLoad<'_>]) -> Result<(), String> {
    ensure(!segments.is_empty(), "No PT_LOAD segments to validate")?;
    let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(segments.len());
    for seg in segments {
        let start = u64::from(seg.vaddr);
        let len = u64::from(seg.memsz).max(seg.data.len() as u64);
        let end = start
            .checked_add(len)
            .filter(|&e| e <= (1u64 << 32))
            .ok_or_else(|| {
                format!(
                    "PT_LOAD[{}] [{start:#010x}..+{len:#x}) exceeds 32-bit address space",
                    seg.index
                )
            })?;
        spans.push((start, end, seg.index));
    }
    ensure(spans.len() == segments.len(), "PT_LOAD span count mismatch")?;
    spans.sort_unstable();
    for pair in spans.windows(2) {
        let [(a_start, a_end, a_idx), (b_start, b_end, b_idx)] = pair else {
            continue;
        };
        ensure(
            a_end <= b_start,
            format!(
                "PT_LOAD[{a_idx}] [{a_start:#010x}..{a_end:#010x}) and PT_LOAD[{b_idx}] \
                 [{b_start:#010x}..{b_end:#010x}) overlap"
            ),
        )?;
    }
    Ok(())
}

/// ESP32 2nd-stage bootloader IRAM window (`iram_seg` in the crate's
/// `build.rs`).
#[cfg(test)]
pub const BOOTLOADER_IRAM: std::ops::Range<u32> = 0x4007_8000..0x4008_0000;
/// Lowest DRAM address reserved for the bootloader stack (`_stack_bottom` in
/// `build.rs`).
#[cfg(test)]
pub const BOOTLOADER_STACK_BOTTOM: u32 = 0x3FFF_5FF0;
/// ESP32 2nd-stage bootloader DRAM window (`dram_seg` in the crate's
/// `build.rs`:
/// reserves `0x3FFF_0000..0x3FFF_0030` below and the stack
/// `0x3FFF_5FF0..0x3FFF_8000` above).
#[cfg(test)]
pub const BOOTLOADER_DRAM: std::ops::Range<u32> = 0x3FFF_0030..BOOTLOADER_STACK_BOTTOM;

fn padded_len(len: usize) -> Result<usize, String> {
    let aligned = len
        .checked_next_multiple_of(4)
        .ok_or_else(|| format!("4-byte alignment overflow for length {len}"))?;
    ensure(aligned >= len, "Aligned length regressed")?;
    ensure(
        aligned.is_multiple_of(4),
        "Aligned length not 4-byte aligned",
    )?;
    Ok(aligned)
}

fn validate_segment_window_for_chip(
    seg: &PtLoad<'_>,
    chip: ChipTarget,
) -> Result<(u64, u64, usize), String> {
    let idx = seg.index;
    ensure(
        seg.vaddr.is_multiple_of(4),
        format!(
            "PT_LOAD[{idx}] load address {:#010x} is not 4-byte aligned",
            seg.vaddr
        ),
    )?;
    let padded = padded_len(seg.data.len())?;
    let span = (padded as u64).max(u64::from(seg.memsz));
    let start = u64::from(seg.vaddr);
    let end = start
        .checked_add(span)
        .ok_or_else(|| format!("PT_LOAD[{idx}] virtual address span overflow"))?;
    let iram = chip.iram_range();
    let dram = chip.dram_range();
    let inside = |r: &std::ops::Range<u32>| start >= u64::from(r.start) && end <= u64::from(r.end);
    if seg.flags & PF_X != 0 {
        ensure(
            inside(&iram),
            format!(
                "Executable (PF_X) PT_LOAD[{idx}] [{start:#010x}..{end:#010x}) lies outside \
                 bootloader IRAM [{:#010x}..{:#010x})",
                iram.start, iram.end,
            ),
        )?;
    } else {
        ensure(
            inside(&dram),
            format!(
                "Non-executable (!PF_X) PT_LOAD[{idx}] [{start:#010x}..{end:#010x}) lies outside \
                 bootloader DRAM [{:#010x}..{:#010x})",
                dram.start, dram.end,
            ),
        )?;
    }
    Ok((start, end, idx))
}

fn validate_non_overlapping_spans(spans: &mut [(u64, u64, usize)]) -> Result<(), String> {
    ensure(!spans.is_empty(), "No spans to validate")?;
    spans.sort_unstable();
    for pair in spans.windows(2) {
        let [(a_start, a_end, a_idx), (b_start, b_end, b_idx)] = pair else {
            continue;
        };
        ensure(
            a_end <= b_start,
            format!(
                "PT_LOAD[{a_idx}] [{a_start:#010x}..{a_end:#010x}) and PT_LOAD[{b_idx}] \
                 [{b_start:#010x}..{b_end:#010x}) overlap (including 4-byte padding)"
            ),
        )?;
    }
    ensure(
        spans
            .windows(2)
            .all(|w| w.first().zip(w.get(1)).is_some_and(|(a, b)| a.1 <= b.0)),
        "Span overlap invariant violated",
    )?;
    ensure(!spans.is_empty(), "Validated spans empty")?;
    Ok(())
}

/// Validates that every packed segment can be written by the ROM loader into
/// the bootloader's own IRAM/DRAM windows without clobbering anything else.
///
/// Each segment's span is `max(filesz rounded up to 4, memsz)`: the ROM writes
/// the padded payload, and the program owns `memsz` bytes at run time.
fn validate_bootloader_layout_for_chip(
    e_entry: u32,
    segments: &[PtLoad<'_>],
    chip: ChipTarget,
) -> Result<(), String> {
    ensure(!segments.is_empty(), "No PT_LOAD segments to validate")?;
    let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(segments.len());
    for seg in segments {
        spans.push(validate_segment_window_for_chip(seg, chip)?);
    }
    ensure(spans.len() == segments.len(), "Segment span count mismatch")?;
    validate_non_overlapping_spans(&mut spans)?;

    let iram = chip.iram_range();
    let entry_ok = segments.iter().any(|s| {
        s.flags & PF_X != 0
            && iram.contains(&e_entry)
            && u64::from(e_entry) >= u64::from(s.vaddr)
            && u64::from(e_entry) < u64::from(s.vaddr) + s.data.len() as u64
    });
    ensure(
        entry_ok,
        format!(
            "ELF entry point {e_entry:#010x} is not inside an executable (PF_X) segment in \
             bootloader IRAM"
        ),
    )?;
    Ok(())
}

fn append_esp_segments(out: &mut Vec<u8>, emitted: &[&PtLoad<'_>]) -> Result<u8, String> {
    ensure(!emitted.is_empty(), "No segments to append")?;
    ensure(emitted.len() <= 16, "Too many segments to append")?;
    let mut xor_chk = ESP_CHECKSUM_SEED;
    for seg in emitted {
        let aligned = padded_len(seg.data.len())?;
        let pad = aligned - seg.data.len();
        let padded =
            u32::try_from(aligned).map_err(|_| "Segment payload exceeds u32 length".to_string())?;
        out.extend_from_slice(&seg.vaddr.to_le_bytes());
        out.extend_from_slice(&padded.to_le_bytes());
        for &b in seg.data {
            xor_chk ^= b;
        }
        out.extend_from_slice(seg.data);
        let next_len = out
            .len()
            .checked_add(pad)
            .ok_or_else(|| "Bootloader image length overflow".to_string())?;
        out.resize(next_len, 0u8);
    }
    ensure(
        out.len() > ESP_IMAGE_HEADER_LEN,
        "No segment bytes written to image",
    )?;
    ensure(
        out.len().is_multiple_of(4),
        "Image length not 4-byte aligned",
    )?;
    Ok(xor_chk)
}

fn emit_esp_bootloader_image_for_chip(
    e_entry: u32,
    segments: &[PtLoad<'_>],
    chip: ChipTarget,
    flash_mode: u8,
    flash_freq_size: u8,
) -> Result<Vec<u8>, String> {
    ensure(
        chip.iram_range().contains(&e_entry),
        "Bootloader entry outside IRAM",
    )?;
    let emitted: Vec<&PtLoad<'_>> = segments.iter().filter(|s| !s.data.is_empty()).collect();
    ensure(
        !emitted.is_empty() && emitted.len() <= 16,
        format!(
            "Invalid PT_LOAD segment count {} (must be 1..=16)",
            emitted.len()
        ),
    )?;
    let seg_count_u8 =
        u8::try_from(emitted.len()).map_err(|_| "Segment count overflow".to_string())?;

    let mut out = vec![
        ESP_IMAGE_HEADER_MAGIC,
        seg_count_u8,
        flash_mode,
        flash_freq_size,
    ];
    out.extend_from_slice(&e_entry.to_le_bytes());
    out.push(ESP_WP_PIN_DISABLED);
    out.extend_from_slice(&[0u8; 3]); // spi_pin_drv
    out.extend_from_slice(&chip.chip_id().to_le_bytes());
    out.push(0); // min_chip_rev = 0
    out.extend_from_slice(&0u16.to_le_bytes()); // min_chip_rev_full = 0
    out.extend_from_slice(&ESP_MAX_CHIP_REV_V3_99.to_le_bytes()); // max_chip_rev_full
    out.extend_from_slice(&[0u8; 4]); // reserved
    out.push(1); // hash_appended = 1

    let xor_chk = append_esp_segments(&mut out, &emitted)?;
    let offset = out.len();
    let pad_len = 16 - (offset % 16);
    let padded_end = offset
        .checked_add(pad_len - 1)
        .ok_or_else(|| "Bootloader image checksum offset overflow".to_string())?;
    out.resize(padded_end, 0u8);
    out.push(xor_chk);

    let digest = Sha256::try_digest(&out).map_err(|e| e.to_string())?;
    ensure(digest.len() == 32, "SHA-256 digest length mismatch")?;
    out.extend_from_slice(&digest);
    ensure(
        out.len() > ESP_IMAGE_HEADER_LEN + 32,
        "Emitted bootloader image too short",
    )?;
    Ok(out)
}

/// Packs an `EM_XTENSA` or `EM_RISCV` ELF32 executable into a `0xE9` image
/// for the specified [`ChipTarget`].
///
/// # Errors
/// Returns an error if the ELF header, machine type, segments, or entry point
/// fail validation for `chip`.
pub fn pack_esp_bootloader_bin_for_chip(
    elf_bytes: &[u8],
    chip: ChipTarget,
    flash_mode: u8,
    flash_freq_size: u8,
) -> Result<Vec<u8>, String> {
    ensure(!elf_bytes.is_empty(), "Bootloader ELF input is empty")?;
    let hdr = parse_elf32_header(elf_bytes)?;
    let expected_machine = chip.elf_machine();
    ensure(
        hdr.machine == expected_machine,
        format!(
            "Unsupported ELF machine {} for {} (expected {expected_machine})",
            hdr.machine,
            chip.name()
        ),
    )?;
    validate_phdr_table(&hdr, elf_bytes.len())?;
    validate_shdr_table(&hdr, elf_bytes.len())?;

    let segments = collect_pt_load_segments(elf_bytes, &hdr)?;
    ensure(
        !segments.is_empty(),
        "No PT_LOAD segments in bootloader ELF",
    )?;
    let emitted_count = segments.iter().filter(|s| !s.data.is_empty()).count();
    ensure(
        emitted_count != 0 && emitted_count <= 16,
        format!("Invalid PT_LOAD segment count {emitted_count} (must be 1..=16)"),
    )?;
    validate_bootloader_layout_for_chip(hdr.entry, &segments, chip)?;
    emit_esp_bootloader_image_for_chip(hdr.entry, &segments, chip, flash_mode, flash_freq_size)
}

/// Packs an `EM_XTENSA` ELF32 executable into an ESP32 `0xE9` image.
///
/// # Errors
/// Returns an error if the ELF header, program headers, or section headers
/// are malformed, `e_machine != EM_XTENSA`, any `PT_LOAD` segment has corrupt
/// or out-of-bounds slices, the segment count is not in `1..=16`, a segment is
/// unaligned, outside the bootloader IRAM/DRAM windows, or overlaps another
/// (after 4-byte padding), or the entry point is not in an executable IRAM
/// segment.
pub fn pack_esp_bootloader_bin(elf_bytes: &[u8]) -> Result<Vec<u8>, String> {
    pack_esp_bootloader_bin_for_chip(
        elf_bytes,
        ChipTarget::Esp32,
        ESP_FLASH_MODE_DIO,
        ESP_FLASH_SPI_40MHZ_4MB,
    )
}

fn cstr_at(table: &[u8], off: usize) -> Result<&[u8], String> {
    ensure(!table.is_empty(), "String table is empty")?;
    let tail = table
        .get(off..)
        .ok_or_else(|| format!("String table offset {off} out of bounds ({})", table.len()))?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    ensure(end <= tail.len(), "String table slice out of bounds")?;
    Ok(tail.get(..end).unwrap_or(tail))
}

/// Parsed ELF32 section header (fields used by xtask).
#[derive(Debug, Clone)]
struct SectionHeader {
    name: usize,
    sh_type: u32,
    flags: u32,
    offset: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

/// Reads all section headers. Fails closed when there are none: the
/// bootloader ELF always has them, and `e_shnum == 0` is either a stripped
/// file or extended section numbering, neither of which is accepted.
fn read_section_headers(elf_bytes: &[u8], hdr: &Elf32Header) -> Result<Vec<SectionHeader>, String> {
    validate_shdr_table(hdr, elf_bytes.len())?;
    ensure(
        hdr.shnum != 0,
        "ELF has no section headers (e_shnum == 0); stripped or extended-numbering ELFs \
         cannot be verified",
    )?;
    ensure(
        hdr.shentsize >= ELF_SHDR_SIZE,
        "Section header entry size too small",
    )?;
    let mut out = Vec::with_capacity(hdr.shnum);
    for idx in 0..hdr.shnum {
        let step = idx
            .checked_mul(hdr.shentsize)
            .ok_or_else(|| format!("Section header[{idx}] offset overflow"))?;
        let sh = hdr
            .shoff
            .checked_add(step)
            .ok_or_else(|| format!("Section header[{idx}] offset overflow"))?;
        let sh_off = |delta: usize| -> Result<usize, String> {
            sh.checked_add(delta)
                .ok_or_else(|| format!("Section header[{idx}] field offset overflow"))
        };
        out.push(SectionHeader {
            name: read_u32_le(elf_bytes, sh)? as usize,
            sh_type: read_u32_le(elf_bytes, sh_off(4)?)?,
            flags: read_u32_le(elf_bytes, sh_off(8)?)?,
            offset: read_u32_le(elf_bytes, sh_off(16)?)? as usize,
            size: read_u32_le(elf_bytes, sh_off(20)?)? as usize,
            link: read_u32_le(elf_bytes, sh_off(24)?)? as usize,
            entsize: read_u32_le(elf_bytes, sh_off(36)?)? as usize,
        });
    }
    ensure(out.len() == hdr.shnum, "Section header count mismatch")?;
    Ok(out)
}

fn section_data<'a>(
    elf_bytes: &'a [u8],
    sh: &SectionHeader,
    what: &str,
) -> Result<&'a [u8], String> {
    ensure(!what.is_empty(), "Missing section description")?;
    if sh.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let end = sh
        .offset
        .checked_add(sh.size)
        .ok_or_else(|| format!("{what} offset+size overflow"))?;
    ensure(
        end <= elf_bytes.len(),
        format!(
            "{what} [{}..{end}] exceeds ELF length {}",
            sh.offset,
            elf_bytes.len()
        ),
    )?;
    elf_bytes.get(sh.offset..end).ok_or_else(|| {
        format!(
            "{what} [{}..{end}] exceeds ELF length {}",
            sh.offset,
            elf_bytes.len()
        )
    })
}

/// Verifies that no `GCC:` toolchain tag appears anywhere in the ELF.
///
/// Every non-`SHF_ALLOC` section (`.comment`, `.debug_*`, notes, symbol and
/// string tables, whatever their name) is scanned and named in the error;
/// then the whole file is scanned, which also covers allocated sections,
/// headers, and bytes not described by any section.
///
/// # Errors
/// Returns an error if the ELF header or section headers are malformed, the
/// ELF has no section headers (fail closed), or `b"GCC:"` occurs anywhere.
pub fn verify_elf_no_gcc_comment(elf_bytes: &[u8]) -> Result<(), String> {
    ensure(!elf_bytes.is_empty(), "ELF input is empty")?;
    let hdr = parse_elf32_header(elf_bytes)?;
    let shdrs = read_section_headers(elf_bytes, &hdr)?;
    ensure(!shdrs.is_empty(), "ELF has no section headers")?;
    let shstr_hdr = shdrs.get(hdr.shstrndx).ok_or_else(|| {
        format!(
            "Invalid e_shstrndx {} for {} sections",
            hdr.shstrndx,
            shdrs.len()
        )
    })?;
    ensure(
        hdr.shstrndx != 0,
        format!(
            "Invalid e_shstrndx {} for {} sections",
            hdr.shstrndx,
            shdrs.len()
        ),
    )?;
    ensure(
        shstr_hdr.sh_type == SHT_STRTAB,
        format!(
            "e_shstrndx {} has section type {} (expected SHT_STRTAB={SHT_STRTAB})",
            hdr.shstrndx, shstr_hdr.sh_type
        ),
    )?;
    let shstrtab = section_data(elf_bytes, shstr_hdr, ".shstrtab")?;

    for sh in &shdrs {
        if sh.flags & SHF_COMPRESSED != 0 {
            let name = String::from_utf8_lossy(cstr_at(shstrtab, sh.name)?).into_owned();
            return Err(format!(
                "ELF section '{name}' is compressed (SHF_COMPRESSED); \
                 cannot verify absence of 'GCC:'"
            ));
        }
        if sh.flags & SHF_ALLOC != 0 {
            continue;
        }
        let data = section_data(elf_bytes, sh, "section")?;
        if contains_subslice(data, b"GCC:") {
            let name = String::from_utf8_lossy(cstr_at(shstrtab, sh.name)?).into_owned();
            return Err(format!(
                "ELF section '{name}' contains forbidden 'GCC:' toolchain entry"
            ));
        }
    }
    ensure(
        !contains_subslice(elf_bytes, b"GCC:"),
        "ELF file contains forbidden 'GCC:' toolchain entry outside non-alloc sections",
    )?;
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn has_xtensa_gcc(dir: &Path) -> bool {
    if cfg!(windows) {
        is_executable_file(&dir.join("xtensa-esp32-elf-gcc.exe"))
            || is_executable_file(&dir.join("xtensa-esp32-elf-gcc"))
    } else {
        is_executable_file(&dir.join("xtensa-esp32-elf-gcc"))
    }
}

fn resolve_home_dir(home: Option<OsString>, userprofile: Option<OsString>) -> Option<OsString> {
    home.filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
}

/// Resolves the rustup home: `RUSTUP_HOME` if set and non-empty, else
/// `<home>/.rustup` (`HOME` on Unix, `USERPROFILE` on Windows).
fn rustup_home_dir(rustup_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if let Some(dir) = rustup_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    home.filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".rustup"))
}

/// Numeric sort key for toolchain directory names such as
/// `esp-14.2.0_20240906`: every run of ASCII digits, in order, as integers.
fn toolchain_version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().unwrap_or(u64::MAX))
        .collect()
}

/// Lists `<rustup_home>/toolchains/esp/xtensa-esp-elf/<ver>/xtensa-esp-elf/bin`
/// directories holding `xtensa-esp32-elf-gcc`, newest version first.
fn find_xtensa_gcc_bin_dirs_under(rustup_home: &Path) -> Vec<PathBuf> {
    let root = rustup_home
        .join("toolchains")
        .join("esp")
        .join("xtensa-esp-elf");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut found: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join("xtensa-esp-elf").join("bin");
        if has_xtensa_gcc(&candidate) {
            let name = entry.file_name().to_string_lossy().into_owned();
            found.push((toolchain_version_key(&name), name, candidate));
        }
    }
    found.sort_by(|a, b| (&b.0, &b.1).cmp(&(&a.0, &a.1)));
    found.into_iter().map(|(_, _, dir)| dir).collect()
}

fn find_xtensa_gcc_bin_dirs() -> Vec<PathBuf> {
    let home = resolve_home_dir(std::env::var_os("HOME"), std::env::var_os("USERPROFILE"));
    rustup_home_dir(std::env::var_os("RUSTUP_HOME"), home)
        .map_or_else(Vec::new, |dir| find_xtensa_gcc_bin_dirs_under(&dir))
}

fn build_xtensa_child_path_with<F>(current_path: Option<&OsString>, discover: F) -> Option<OsString>
where
    F: FnOnce() -> Vec<PathBuf>,
{
    let existing: Vec<PathBuf> = match current_path {
        Some(v) if !v.is_empty() => std::env::split_paths(v)
            .filter(|dir| !dir.as_os_str().is_empty())
            .collect(),
        _ => Vec::new(),
    };
    if existing.iter().any(|dir| has_xtensa_gcc(dir)) {
        return None;
    }

    let discovered = discover();
    if discovered.is_empty() {
        return None;
    }
    let mut combined = discovered;
    combined.extend(existing);
    std::env::join_paths(combined).ok()
}

fn build_xtensa_child_path() -> Option<OsString> {
    build_xtensa_child_path_with(std::env::var_os("PATH").as_ref(), find_xtensa_gcc_bin_dirs)
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    ensure(
        !manifest_dir.as_os_str().is_empty(),
        "CARGO_MANIFEST_DIR is empty",
    )?;
    ensure(
        manifest_dir.is_absolute(),
        "CARGO_MANIFEST_DIR must be absolute",
    )?;
    if let Some(root) = manifest_dir.parent().and_then(Path::parent) {
        ensure(!root.as_os_str().is_empty(), "Workspace root is empty")?;
        return Ok(root.to_path_buf());
    }
    std::env::current_dir().map_err(|e| format!("Failed to resolve workspace root: {e}"))
}

const MAX_BUILD_BOOTLOADER_ARGS: usize = 24;
const MAX_EXTRA_FEATURES: usize = 16;
const MAX_FEATURE_NAME_LEN: usize = 64;
const LOG_LEVEL_FEATURES: [&str; 6] = [
    "log-none",
    "log-error",
    "log-warn",
    "log-info",
    "log-debug",
    "log-verbose",
];

struct BuildBootloaderArgs {
    chip: ChipTarget,
    flash_mode: u8,
    flash_freq_nibble: u8,
    flash_size_nibble: u8,
    elf_override: Option<PathBuf>,
    out_override: Option<PathBuf>,
    partition_offset: u32,
    extra_features: Vec<String>,
}

fn parse_flash_mode_arg(raw: &OsString) -> Result<u8, String> {
    ensure(!raw.is_empty(), "Empty --flash-mode argument")?;
    let text = raw
        .to_str()
        .ok_or_else(|| "Invalid non-UTF-8 --flash-mode value".to_string())?;
    ensure(!text.is_empty(), "Empty --flash-mode")?;
    ensure(text.len() <= 8, "Invalid --flash-mode length")?;
    match text {
        "qio" => Ok(0),
        "qout" => Ok(1),
        "dio" => Ok(2),
        "dout" => Ok(3),
        _ => Err(format!("Unsupported --flash-mode '{text}'")),
    }
}

fn parse_flash_freq_arg(raw: &OsString) -> Result<u8, String> {
    ensure(!raw.is_empty(), "Empty --flash-freq argument")?;
    let text = raw
        .to_str()
        .ok_or_else(|| "Invalid non-UTF-8 --flash-freq value".to_string())?;
    ensure(!text.is_empty(), "Empty --flash-freq")?;
    ensure(text.len() <= 8, "Invalid --flash-freq length")?;
    match text {
        "80m" => Ok(0x0F),
        "40m" => Ok(0x00),
        "26m" => Ok(0x01),
        "20m" => Ok(0x02),
        _ => Err(format!("Unsupported --flash-freq '{text}'")),
    }
}

fn parse_flash_size_arg(raw: &OsString) -> Result<u8, String> {
    ensure(!raw.is_empty(), "Empty --flash-size argument")?;
    let text = raw
        .to_str()
        .ok_or_else(|| "Invalid non-UTF-8 --flash-size value".to_string())?;
    ensure(!text.is_empty(), "Empty --flash-size")?;
    ensure(text.len() <= 8, "Invalid --flash-size length")?;
    match text {
        "1m" => Ok(0x00),
        "2m" => Ok(0x10),
        "4m" => Ok(0x20),
        "8m" => Ok(0x30),
        "16m" => Ok(0x40),
        "32m" => Ok(0x50),
        "64m" => Ok(0x60),
        "128m" => Ok(0x70),
        _ => Err(format!("Unsupported --flash-size '{text}'")),
    }
}

fn parse_chip_arg(raw: &OsString) -> Result<ChipTarget, String> {
    ensure(!raw.is_empty(), "Empty --chip argument")?;
    let text = raw
        .to_str()
        .ok_or_else(|| "Invalid non-UTF-8 --chip value".to_string())?;
    ensure(!text.is_empty(), "Empty --chip value")?;
    ChipTarget::from_name(text)
}

fn parse_partition_offset_str(raw: &str, source: &str) -> Result<u32, String> {
    ensure(raw.len() <= 32, format!("Invalid {source} length"))?;
    let trimmed = raw.trim();
    ensure(!trimmed.is_empty(), format!("Empty {source} value"))?;
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        ensure(!hex.is_empty(), format!("Invalid {source} hex '{raw}'"))?;
        u32::from_str_radix(hex, 16).map_err(|_| format!("Invalid {source} hex '{raw}'"))?
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("Invalid {source} value '{raw}'"))?
    };
    ensure(
        val.is_multiple_of(0x1000) && (0x3000..=0x2_0000).contains(&val),
        format!("{source} 0x{val:X} must be 4 KiB aligned in 0x3000..=0x20000"),
    )?;
    Ok(val)
}

fn parse_partition_offset_arg(raw: &OsString, flag: &str) -> Result<u32, String> {
    ensure(!flag.is_empty(), "Empty partition offset flag name")?;
    ensure(!raw.is_empty(), format!("Empty {flag} value"))?;
    let text = raw
        .to_str()
        .ok_or_else(|| format!("Invalid non-UTF-8 {flag} value"))?;
    ensure(!text.is_empty(), format!("Empty {flag} value"))?;
    parse_partition_offset_str(text, flag)
}

fn parse_features_csv_arg(raw: &OsString, dst: &mut Vec<String>) -> Result<(), String> {
    ensure(!raw.is_empty(), "Empty --features argument")?;
    let text = raw
        .to_str()
        .ok_or_else(|| "Invalid non-UTF-8 --features value".to_string())?;
    ensure(!text.is_empty(), "Empty --features value")?;
    ensure(
        dst.len() <= MAX_EXTRA_FEATURES,
        "Too many --features entries",
    )?;
    for part in text.split(',').take(MAX_EXTRA_FEATURES + 1) {
        ensure(
            !part.is_empty(),
            format!("Empty feature name in --features '{text}'"),
        )?;
        ensure(
            part.len() <= MAX_FEATURE_NAME_LEN
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            format!("Invalid feature name '{part}' in --features"),
        )?;
        ensure(
            dst.len() < MAX_EXTRA_FEATURES,
            format!("Too many features in --features (max {MAX_EXTRA_FEATURES})"),
        )?;
        dst.push(part.to_owned());
    }
    Ok(())
}

fn format_bootloader_features(
    chip: ChipTarget,
    extra_features: &[String],
) -> Result<String, String> {
    ensure(
        !chip.name().is_empty(),
        "Chip feature name must not be empty",
    )?;
    ensure(
        !chip.target_triple().is_empty(),
        "Chip target triple must not be empty",
    )?;
    ensure(
        extra_features.len() <= MAX_EXTRA_FEATURES,
        format!("Too many extra features (max {MAX_EXTRA_FEATURES})"),
    )?;
    let has_log_feature = extra_features
        .iter()
        .take(MAX_EXTRA_FEATURES)
        .any(|feat| LOG_LEVEL_FEATURES.contains(&feat.as_str()));
    if extra_features.is_empty() {
        Ok(format!("log-none,{}", chip.name()))
    } else if has_log_feature {
        Ok(format!("{},{}", chip.name(), extra_features.join(",")))
    } else {
        Ok(format!(
            "log-none,{},{}",
            chip.name(),
            extra_features.join(",")
        ))
    }
}

pub(crate) fn print_build_bootloader_help() {
    println!(
        "Usage: cargo xtask build-bootloader [--chip <SOC>] [--flash-mode <MODE>] \
         [--flash-freq <FREQ>] [--flash-size <SIZE>] [--part-offset <HEX|DEC>] \
         [--partition-offset <HEX|DEC>] [--features <CSV>] [--elf <PATH>] [--out <PATH>]"
    );
}

fn apply_build_bootloader_flag(
    parsed: &mut BuildBootloaderArgs,
    flag: &str,
    val: &OsString,
) -> Result<(), String> {
    ensure(!flag.is_empty(), "Empty option for build-bootloader")?;
    ensure(
        flag.starts_with('-'),
        format!("Expected option flag, got '{flag}'"),
    )?;
    ensure(
        !val.is_empty() || flag == "--features",
        format!("Empty value for {flag}"),
    )?;
    match flag {
        "--chip" => parsed.chip = parse_chip_arg(val)?,
        "--flash-mode" => parsed.flash_mode = parse_flash_mode_arg(val)?,
        "--flash-freq" => parsed.flash_freq_nibble = parse_flash_freq_arg(val)?,
        "--flash-size" => parsed.flash_size_nibble = parse_flash_size_arg(val)?,
        "--elf" => parsed.elf_override = Some(PathBuf::from(val)),
        "--out" | "-o" => parsed.out_override = Some(PathBuf::from(val)),
        "--partition-offset" | "--part-offset" => {
            parsed.partition_offset = parse_partition_offset_arg(val, flag)?;
        }
        "--features" => parse_features_csv_arg(val, &mut parsed.extra_features)?,
        other => return Err(format!("Unknown option '{other}' for build-bootloader")),
    }
    Ok(())
}

fn parse_build_bootloader_args_with_env(
    args: &[OsString],
    env_part_offset: Option<&OsString>,
) -> Result<Option<BuildBootloaderArgs>, String> {
    ensure(
        args.len() <= MAX_BUILD_BOOTLOADER_ARGS,
        "Too many arguments for build-bootloader",
    )?;
    let mut parsed = BuildBootloaderArgs {
        chip: ChipTarget::Esp32,
        flash_mode: ESP_FLASH_MODE_DIO,
        flash_freq_nibble: 0x00,
        flash_size_nibble: 0x20,
        elf_override: None,
        out_override: None,
        partition_offset: 0,
        extra_features: Vec::new(),
    };
    let mut idx = 0usize;
    for _ in 0..MAX_BUILD_BOOTLOADER_ARGS {
        let Some(arg) = args.get(idx) else {
            break;
        };
        let flag = arg
            .to_str()
            .ok_or_else(|| "Invalid non-UTF-8 option for build-bootloader".to_string())?;
        if matches!(flag, "--help" | "-h") {
            print_build_bootloader_help();
            return Ok(None);
        }
        idx += 1;
        let val = args
            .get(idx)
            .ok_or_else(|| format!("Missing argument for {flag}"))?;
        apply_build_bootloader_flag(&mut parsed, flag, val)?;
        idx += 1;
    }
    if parsed.partition_offset == 0 {
        parsed.partition_offset = match env_part_offset {
            Some(raw) => parse_partition_offset_arg(raw, "ESP_BOOT_PART_OFFSET")?,
            None => 0x8000,
        };
    }
    ensure(idx == args.len(), "Unparsed arguments in build-bootloader")?;
    ensure(
        parsed.partition_offset != 0,
        "Partition offset must be non-zero",
    )?;
    ensure(
        parsed.extra_features.len() <= MAX_EXTRA_FEATURES,
        "Too many extra features in build-bootloader",
    )?;
    Ok(Some(parsed))
}

fn parse_build_bootloader_args(args: &[OsString]) -> Result<Option<BuildBootloaderArgs>, String> {
    ensure(
        args.len() <= MAX_BUILD_BOOTLOADER_ARGS,
        "Too many arguments for build-bootloader",
    )?;
    let env_part_offset = std::env::var_os("ESP_BOOT_PART_OFFSET");
    parse_build_bootloader_args_with_env(args, env_part_offset.as_ref())
}

/// Package / binary target name of the bootloader crate.
const BOOTLOADER_PACKAGE: &str = "esp32-cam-bootloader";

/// Environment variables removed from the child `cargo +esp build`.
///
/// `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, and
/// `CARGO_TARGET_XTENSA_ESP32_NONE_ELF_RUSTFLAGS` are cleared deliberately
/// rather than inherited so host or shell settings never override
/// `[target.xtensa-esp32-none-elf].rustflags` from `.cargo/config.toml`
/// (which carries `-Tlinkall.x` and `-nostartfiles`).
/// `RUSTUP_TOOLCHAIN`, `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
/// `CARGO_BUILD_RUSTC*`, and `CARGO_TARGET_XTENSA_ESP32_NONE_ELF_LINKER` are
/// also cleared so `+esp` and `.cargo/config.toml` enforce a deterministic
/// toolchain and linker boundary.
const CLEARED_BUILD_ENV: [&str; 12] = [
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_TARGET_XTENSA_ESP32_NONE_ELF_LINKER",
    "CARGO_TARGET_XTENSA_ESP32_NONE_ELF_RUSTFLAGS",
];

fn bootloader_build_command_for_chip(
    root: &Path,
    chip: ChipTarget,
    extra_features: &[String],
) -> Result<Command, String> {
    ensure(!root.as_os_str().is_empty(), "Workspace root is empty")?;
    ensure(!chip.name().is_empty(), "Chip name is empty")?;
    ensure(
        !chip.target_triple().is_empty(),
        "Chip target triple is empty",
    )?;
    let features = format_bootloader_features(chip, extra_features)?;
    ensure(
        !features.is_empty(),
        "Resolved Cargo features string is empty",
    )?;
    let mut cmd = Command::new("cargo");
    let _ = cmd.current_dir(root);
    if !chip.is_riscv() {
        let _ = cmd.arg("+esp");
    }
    let _ = cmd.args([
        "build",
        "--target",
        chip.target_triple(),
        "-p",
        BOOTLOADER_PACKAGE,
        "--no-default-features",
        "--features",
    ]);
    let _ = cmd.arg(features);
    if !chip.is_riscv() {
        let _ = cmd.arg("-Zbuild-std=core,alloc");
    }
    let _ = cmd.args(["--release", "--message-format=json-render-diagnostics"]);
    for key in CLEARED_BUILD_ENV {
        let _ = cmd.env_remove(key);
    }
    let _ = cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());
    Ok(cmd)
}

#[cfg(test)]
fn bootloader_build_command(root: &Path) -> Command {
    bootloader_build_command_for_chip(root, ChipTarget::Esp32, &[])
        .expect("default esp32 build command")
}

/// The bootloader executable reported by Cargo for one build invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuiltArtifact {
    path: PathBuf,
    /// Cargo's `fresh` flag: `true` if the artifact was up to date and reused.
    fresh: bool,
}

fn parse_artifact_from_line(line: &str) -> Option<BuiltArtifact> {
    let trimmed = line.trim();
    if !trimmed.starts_with('\x7b') {
        return None;
    }
    let msg = parse_json(trimmed).ok()?;
    if msg.get("reason").and_then(JsonValue::as_str) != Some("compiler-artifact") {
        return None;
    }
    let target = msg.get("target")?;
    if target.get("name").and_then(JsonValue::as_str) != Some(BOOTLOADER_PACKAGE) {
        return None;
    }
    let is_bin = matches!(target.get("kind"), Some(JsonValue::Array(kinds))
        if kinds.iter().any(|k| k.as_str() == Some("bin")));
    if !is_bin {
        return None;
    }
    let exe = msg.get("executable").and_then(JsonValue::as_str)?;
    let fresh = matches!(msg.get("fresh"), Some(JsonValue::Bool(true)));
    Some(BuiltArtifact {
        path: PathBuf::from(exe),
        fresh,
    })
}

/// Extracts the single `esp32-cam-bootloader` bin executable from Cargo's
/// `--message-format=json` stdout. The path therefore reflects
/// `CARGO_TARGET_DIR`, `build.target-dir`, and any other target-dir setting.
fn find_bootloader_executable(stdout: &str) -> Result<BuiltArtifact, String> {
    ensure(!stdout.is_empty(), "cargo build produced empty stdout")?;
    let mut found: Vec<BuiltArtifact> = Vec::new();
    for line in stdout.lines() {
        let Some(artifact) = parse_artifact_from_line(line) else {
            continue;
        };
        if !found.iter().any(|a| a.path == artifact.path) {
            found.push(artifact);
        }
    }
    ensure(
        !found.is_empty() || found.is_empty(),
        "Artifact list invalid",
    )?;
    if let (Some(first), Some(second)) = (found.first(), found.get(1)) {
        ensure(first.path != second.path, "Duplicate artifact path")?;
    }
    ensure(!stdout.is_empty(), "Empty stdout")?;
    ensure(
        found.len() == 1,
        if found.is_empty() {
            format!("cargo build reported no '{BOOTLOADER_PACKAGE}' bin executable artifact")
        } else {
            format!(
                "cargo build reported {} distinct '{BOOTLOADER_PACKAGE}' executables: {:?}",
                found.len(),
                found
                    .iter()
                    .map(|a| a.path.display().to_string())
                    .collect::<Vec<_>>()
            )
        },
    )?;
    found
        .into_iter()
        .next()
        .ok_or_else(|| "Missing bootloader artifact".to_string())
}

/// A rebuilt (`fresh == false`) artifact must have been written during this
/// build (2 s slack for coarse filesystem timestamps). A `fresh` artifact was
/// judged up to date by Cargo in this same invocation, so its age is fine.
fn check_artifact_freshness(
    fresh: bool,
    modified: SystemTime,
    build_start: SystemTime,
) -> Result<(), String> {
    if fresh {
        return Ok(());
    }
    let threshold = build_start
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(build_start);
    ensure(threshold <= build_start, "Freshness threshold overflow")?;
    ensure(
        modified >= threshold,
        "cargo reported the bootloader as rebuilt, but the ELF's mtime predates this build",
    )?;
    Ok(())
}

fn prepare_bootloader_build_cmd(
    chip: ChipTarget,
    part_offset: u32,
    extra_features: &[String],
) -> Result<Command, String> {
    ensure(
        part_offset.is_multiple_of(0x1000) && (0x3000..=0x2_0000).contains(&part_offset),
        format!("Invalid partition offset 0x{part_offset:X}"),
    )?;
    let root = workspace_root()?;
    let mut cmd = bootloader_build_command_for_chip(&root, chip, extra_features)?;
    let _ = cmd.env("ESP_BOOT_PART_OFFSET", format!("0x{part_offset:X}"));
    if !chip.is_riscv() {
        if let Some(child_path) = build_xtensa_child_path() {
            let _ = cmd.env("PATH", child_path);
        }
    }
    for key in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        if std::env::var_os(key).is_some() {
            println!(
                "Note: {key} is set in the environment and is NOT passed to the Xtensa build \
                 (it would override .cargo/config.toml target rustflags)"
            );
        }
    }
    ensure(
        !chip.target_triple().is_empty(),
        "Missing target triple for chip",
    )?;
    Ok(cmd)
}

fn build_bootloader_elf_for_chip(
    chip: ChipTarget,
    part_offset: u32,
    extra_features: &[String],
) -> Result<(PathBuf, bool), String> {
    let mut cmd = prepare_bootloader_build_cmd(chip, part_offset, extra_features)?;

    let build_start = SystemTime::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to invoke cargo +esp build: {e}"))?;
    let mut stdout_buf = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        if let Err(e) = pipe.read_to_end(&mut stdout_buf) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Failed to read cargo build output: {e}"));
        }
    }
    let status = child
        .wait()
        .map_err(|e| format!("Failed to wait for cargo +esp build: {e}"))?;
    ensure(
        status.success(),
        format!("cargo +esp build for {BOOTLOADER_PACKAGE} failed with {status}"),
    )?;

    let stdout = String::from_utf8_lossy(&stdout_buf);
    ensure(!stdout.is_empty(), "cargo +esp build produced no stdout")?;
    let artifact = find_bootloader_executable(&stdout)?;
    ensure(
        !artifact.path.as_os_str().is_empty(),
        "Cargo-reported bootloader path is empty",
    )?;
    let modified = fs::metadata(&artifact.path)
        .and_then(|m| m.modified())
        .map_err(|e| {
            format!(
                "Cargo-reported bootloader ELF '{}' is unreadable: {e}",
                artifact.path.display()
            )
        })?;
    check_artifact_freshness(artifact.fresh, modified, build_start)?;
    ensure(artifact.path.exists(), "Bootloader ELF missing on disk")?;
    Ok((artifact.path, artifact.fresh))
}

static ATOMIC_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_unique_temp_file(out_path: &Path) -> Result<(fs::File, PathBuf), String> {
    ensure(!out_path.as_os_str().is_empty(), "Output path is empty")?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    ensure(!file_name.is_empty(), "Output file name is empty")?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for _ in 0..64u32 {
        let seq = ATOMIC_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "Failed to create temporary output file '{}': {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "Failed to allocate unique temporary output file next to '{}'",
        out_path.display()
    ))
}

/// Atomically writes `bytes` to `out_path` by creating a unique temporary file
/// in the same directory, syncing it to disk, and renaming it into place.
fn write_file_atomic(out_path: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure(!out_path.as_os_str().is_empty(), "Output path is empty")?;
    ensure(
        !bytes.is_empty(),
        "Refusing to write empty bootloader image",
    )?;
    let (mut tmp_file, tmp_path) = create_unique_temp_file(out_path)?;
    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to write bootloader image '{}': {e}",
            out_path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to move temporary bootloader image to '{}': {e}",
            out_path.display()
        ));
    }
    ensure(out_path.exists(), "Output file missing after atomic rename")?;
    Ok(())
}

fn resolve_elf_and_out(
    parsed: BuildBootloaderArgs,
) -> Result<(PathBuf, &'static str, PathBuf), String> {
    ensure(
        parsed
            .elf_override
            .as_ref()
            .is_none_or(|p| !p.as_os_str().is_empty()),
        "--elf path must be non-empty",
    )?;
    let (elf_path, source) = if let Some(elf) = parsed.elf_override {
        println!(
            "--elf given: skipping cargo build; packing prebuilt ELF '{}'",
            elf.display()
        );
        (elf, "prebuilt ELF (cargo build skipped)")
    } else {
        let (path, fresh) = build_bootloader_elf_for_chip(
            parsed.chip,
            parsed.partition_offset,
            &parsed.extra_features,
        )?;
        let source = if fresh {
            "cargo build (artifact up to date)"
        } else {
            "cargo build (artifact rebuilt)"
        };
        (path, source)
    };
    ensure(
        !elf_path.as_os_str().is_empty(),
        "Resolved ELF path is empty",
    )?;
    let out_path = parsed
        .out_override
        .unwrap_or_else(|| elf_path.with_file_name("esp32-cam-bootloader.bin"));
    ensure(
        !out_path.as_os_str().is_empty(),
        "Resolved output path is empty",
    )?;
    Ok((elf_path, source, out_path))
}

fn validate_boot_cfg_note_for_chip(
    elf_bytes: &[u8],
    expected_part_offset: u32,
    expected_chip_id: Option<u16>,
) -> Result<usize, String> {
    let hdr = parse_elf32_header(elf_bytes)?;
    let shdrs = read_section_headers(elf_bytes, &hdr)?;
    let shstr_hdr = shdrs
        .get(hdr.shstrndx)
        .ok_or_else(|| "Invalid e_shstrndx".to_string())?;
    let shstrtab = section_data(elf_bytes, shstr_hdr, ".shstrtab")?;
    for sh in &shdrs {
        let name = cstr_at(shstrtab, sh.name)?;
        if name == b".note.esp_boot_cfg" {
            let note = section_data(elf_bytes, sh, ".note.esp_boot_cfg")?;
            ensure(note.len() == 16, "Invalid .note.esp_boot_cfg length")?;
            let magic = read_u32_le(note, 0)?;
            ensure(magic == 0x4553_5042, "Invalid .note.esp_boot_cfg magic")?;
            if let Some(exp_id) = expected_chip_id {
                let chip_id = read_u16_le(note, 4)?;
                ensure(
                    chip_id == exp_id,
                    format!(
                        "ELF .note.esp_boot_cfg chip_id 0x{chip_id:04X} != expected 0x{exp_id:04X}"
                    ),
                )?;
            }
            let boot_offset = read_u32_le(note, 6)?;
            let part_offset = read_u32_le(note, 10)?;
            let journal_sectors = u32::from(note.get(14).copied().unwrap_or(0));
            ensure(
                part_offset == expected_part_offset,
                format!(
                    "ELF .note.esp_boot_cfg part_offset 0x{part_offset:X} != \
                     expected 0x{expected_part_offset:X}"
                ),
            )?;
            let reserved = boot_offset.saturating_add(journal_sectors.saturating_mul(0x1000));
            let max_bytes = part_offset
                .checked_sub(reserved)
                .ok_or_else(|| "Partition offset below boot + journal floor".to_string())?;
            return Ok(max_bytes as usize);
        }
    }
    Err("ELF is missing required .note.esp_boot_cfg section".to_string())
}

#[cfg(test)]
fn validate_boot_cfg_note(elf_bytes: &[u8], expected_part_offset: u32) -> Result<usize, String> {
    validate_boot_cfg_note_for_chip(elf_bytes, expected_part_offset, None)
}

fn step_riscv_compressed(lo: u16, regs: &mut [Option<u32>; 32]) -> Result<usize, String> {
    ensure(
        (lo & 0x3) != 0x3,
        "Expected 16-bit compressed RISC-V instruction",
    )?;
    ensure(regs[0] == Some(0), "RISC-V x0 register invariant violated")?;
    if (lo & 0xF003) == 0x8002 {
        let rd = usize::from((lo >> 7) & 0x1F);
        let rs2 = usize::from((lo >> 2) & 0x1F);
        if rd != 0 && rs2 != 0 {
            let val = regs.get(rs2).copied().flatten();
            if let Some(slot) = regs.get_mut(rd) {
                *slot = val;
            }
        }
    } else if (lo & 0xE003) == 0x6001 {
        let rd = usize::from((lo >> 7) & 0x1F);
        if rd == 2 {
            let raw = (u32::from((lo >> 12) & 1) << 9)
                | (u32::from((lo >> 3) & 3) << 7)
                | (u32::from((lo >> 5) & 1) << 6)
                | (u32::from((lo >> 2) & 1) << 5)
                | (u32::from((lo >> 6) & 1) << 4);
            if raw != 0 {
                let imm = sign_extend::<10>(raw);
                regs[2] = regs[2].map(|v| v.wrapping_add(imm));
            }
        } else if rd != 0 {
            let imm6 = u32::from(((lo >> 7) & 0x20) | ((lo >> 2) & 0x1F));
            if imm6 != 0 {
                let val = sign_extend::<6>(imm6).wrapping_shl(12);
                if let Some(slot) = regs.get_mut(rd) {
                    *slot = Some(val);
                }
            }
        }
    } else if (lo & 0xE003) == 0x0001 {
        let rd = usize::from((lo >> 7) & 0x1F);
        if rd != 0 {
            let imm6 = u32::from(((lo >> 7) & 0x20) | ((lo >> 2) & 0x1F));
            let imm = sign_extend::<6>(imm6);
            let val = regs.get(rd).copied().flatten().map(|v| v.wrapping_add(imm));
            if let Some(slot) = regs.get_mut(rd) {
                *slot = val;
            }
        }
    }
    Ok(2)
}

fn step_riscv_insn(
    bytes: &[u8],
    pc_off: usize,
    pc: u32,
    segments: &[PtLoad<'_>],
    regs: &mut [Option<u32>; 32],
    ev: &mut RiscvStartEvidence,
) -> Result<usize, String> {
    ensure(
        pc_off < bytes.len(),
        "RISC-V instruction offset out of bounds",
    )?;
    ensure(regs[0] == Some(0), "RISC-V x0 register invariant violated")?;
    let lo = read_u16_le(bytes, pc_off)?;
    if (lo & 0x3) != 0x3 {
        return step_riscv_compressed(lo, regs);
    }
    let insn = read_u32_le(bytes, pc_off)?;
    if insn == 0x3040_1073 {
        ev.masked_mie = true;
    } else if insn == 0x3004_7073 {
        ev.cleared_mstatus_mie = true;
    } else {
        let opcode = insn & 0x7F;
        let funct3 = (insn >> 12) & 0x7;
        let rd = usize::try_from((insn >> 7) & 0x1F).unwrap_or(0);
        let rs1 = usize::try_from((insn >> 15) & 0x1F).unwrap_or(0);
        if opcode == 0x37 && rd != 0 {
            if let Some(slot) = regs.get_mut(rd) {
                *slot = Some(insn & 0xFFFF_F000);
            }
        } else if opcode == 0x17 && rd != 0 {
            if let Some(slot) = regs.get_mut(rd) {
                *slot = Some(pc.wrapping_add(insn & 0xFFFF_F000));
            }
        } else if opcode == 0x13 && funct3 == 0 && rd != 0 {
            let imm = sign_extend::<12>(insn >> 20);
            let val = regs
                .get(rs1)
                .copied()
                .flatten()
                .map(|v| v.wrapping_add(imm));
            if let Some(slot) = regs.get_mut(rd) {
                *slot = val;
            }
        } else if opcode == 0x03 && funct3 == 2 && rd != 0 {
            let imm = sign_extend::<12>(insn >> 20);
            let val = regs
                .get(rs1)
                .copied()
                .flatten()
                .and_then(|base| read_loaded_u32(segments, base.wrapping_add(imm)));
            if let Some(slot) = regs.get_mut(rd) {
                *slot = val;
            }
        }
    }
    Ok(4)
}

/// Decodes the RISC-V `_start` machine code in an `EM_RISCV` ELF32 image and
/// verifies `csrw mie, zero`, `csrci mstatus, 8`, and `sp` initialization.
///
/// # Errors
/// Returns an error if the ELF is not `EM_RISCV`, `_start` cannot be located,
/// or any required prologue invariant is missing.
pub fn verify_riscv_start_invariants_in_elf(
    elf_bytes: &[u8],
    expected_stack_top: u32,
) -> Result<RiscvStartEvidence, String> {
    let hdr = parse_elf32_header(elf_bytes)?;
    ensure(
        hdr.machine == EM_RISCV,
        format!("Expected EM_RISCV={EM_RISCV}, found {}", hdr.machine),
    )?;
    let segments = collect_pt_load_segments(elf_bytes, &hdr)?;
    let entry_seg = segments
        .iter()
        .find(|s| {
            (s.flags & PF_X) != 0
                && hdr.entry >= s.vaddr
                && u64::from(hdr.entry) < u64::from(s.vaddr) + s.data.len() as u64
        })
        .ok_or_else(|| "RISC-V entry point not in executable PT_LOAD".to_string())?;
    let start_off = usize::try_from(hdr.entry - entry_seg.vaddr)
        .map_err(|_| "RISC-V entry offset overflow".to_string())?;
    let mut regs: [Option<u32>; 32] = [None; 32];
    regs[0] = Some(0);
    let mut ev = RiscvStartEvidence {
        masked_mie: false,
        cleared_mstatus_mie: false,
        sp_value: None,
    };
    let mut cursor = start_off;
    for _ in 0..32 {
        if cursor + 2 > entry_seg.data.len() {
            break;
        }
        let pc_delta = u32::try_from(cursor).map_err(|_| "RISC-V cursor overflow".to_string())?;
        let pc = entry_seg
            .vaddr
            .checked_add(pc_delta)
            .ok_or_else(|| "RISC-V pc address overflow".to_string())?;
        let step = step_riscv_insn(entry_seg.data, cursor, pc, &segments, &mut regs, &mut ev)?;
        cursor += step;
        if let Some(sp) = regs[2] {
            ev.sp_value = Some(sp);
            if ev.masked_mie && ev.cleared_mstatus_mie && sp == expected_stack_top {
                break;
            }
        }
    }
    ensure(ev.masked_mie, "RISC-V _start missing `csrw mie, zero`")?;
    ensure(
        ev.cleared_mstatus_mie,
        "RISC-V _start missing `csrci mstatus, 8`",
    )?;
    ensure(
        ev.sp_value == Some(expected_stack_top),
        format!(
            "RISC-V _start sp={:?}, expected 0x{expected_stack_top:08X}",
            ev.sp_value
        ),
    )?;
    Ok(ev)
}

fn write_verified_bootloader(
    out_path: &Path,
    bin_bytes: &[u8],
    max_bytes: usize,
) -> Result<(), String> {
    ensure(
        bin_bytes.len() >= BOOTLOADER_MIN_BYTES,
        format!(
            "Packed bootloader size {} bytes is below minimum {BOOTLOADER_MIN_BYTES} bytes",
            bin_bytes.len()
        ),
    )?;
    ensure(
        bin_bytes.len() <= max_bytes,
        format!(
            "Packed bootloader size {} bytes exceeds {max_bytes} byte limit",
            bin_bytes.len()
        ),
    )?;
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create output directory '{}': {e}",
                parent.display()
            )
        })?;
    }
    ensure(!out_path.as_os_str().is_empty(), "Output path is empty")?;
    write_file_atomic(out_path, bin_bytes)?;
    ensure(out_path.exists(), "Bootloader file missing after write")?;
    Ok(())
}

/// Builds `esp32-cam-bootloader` (unless `--elf` names a prebuilt ELF), packs
/// it into an ESP32 `0xE9` `.bin`, and verifies zero `GCC:` tags, the memory
/// layout, size bounds, and the GPIO 16 PSRAM CS pull-up store in code.
///
/// # Errors
/// Returns an error if CLI arguments are invalid, `cargo +esp build` fails or
/// reports no unique artifact, the ELF contains `GCC:`, the GPIO 16 store is
/// not provable, packing/layout validation fails, or the size is out of bounds.
pub fn run_build_bootloader(args: &[OsString]) -> Result<(), String> {
    let Some(parsed) = parse_build_bootloader_args(args)? else {
        return Ok(());
    };
    let chip = parsed.chip;
    let flash_mode = parsed.flash_mode;
    let flash_freq_size = parsed.flash_freq_nibble | parsed.flash_size_nibble;
    let expected_part_offset = parsed.partition_offset;
    let (elf_path, source, out_path) = resolve_elf_and_out(parsed)?;
    ensure(!source.is_empty(), "Missing ELF source description")?;

    let elf_bytes = fs::read(&elf_path)
        .map_err(|e| format!("Failed to read {source} '{}': {e}", elf_path.display()))?;
    ensure(!elf_bytes.is_empty(), "Bootloader ELF file is empty")?;
    verify_elf_no_gcc_comment(&elf_bytes)?;
    let max_bytes =
        validate_boot_cfg_note_for_chip(&elf_bytes, expected_part_offset, Some(chip.chip_id()))?;
    if chip.is_riscv() {
        let _ = verify_riscv_start_invariants_in_elf(&elf_bytes, chip.stack_top())?;
    } else if chip == ChipTarget::Esp32 {
        let _ = verify_gpio16_pullup_in_elf(&elf_bytes)?;
    }
    let bin_bytes =
        pack_esp_bootloader_bin_for_chip(&elf_bytes, chip, flash_mode, flash_freq_size)?;
    write_verified_bootloader(&out_path, &bin_bytes, max_bytes)?;

    println!(
        "Packed pure-Rust {} bootloader: {} <- {} [{source}] \
         ({} B ELF -> {} B / {max_bytes} B max)",
        chip.name(),
        out_path.display(),
        elf_path.display(),
        elf_bytes.len(),
        bin_bytes.len(),
    );
    Ok(())
}

/// Minimal JSON value (enough for Cargo's `--message-format=json`).
#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(fields) => fields.get(key),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
}

const JSON_MAX_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn err(&self, what: &str) -> String {
        format!("JSON parse error at byte {}: {what}", self.pos)
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Result<(), String> {
        ensure(
            self.pos < self.bytes.len(),
            self.err(&format!("expected '{}'", b as char)),
        )?;
        ensure(
            self.bytes.get(self.pos) == Some(&b),
            self.err(&format!("expected '{}'", b as char)),
        )?;
        self.pos += 1;
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, String> {
        ensure(depth <= JSON_MAX_DEPTH, self.err("nesting too deep"))?;
        self.skip_ws();
        ensure(self.pos < self.bytes.len(), self.err("unexpected EOF"))?;
        match self.bytes.get(self.pos) {
            Some(0x7B) => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(JsonValue::Str),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.err("unexpected token")),
        }
    }

    fn number(&mut self) -> Result<JsonValue, String> {
        ensure(self.pos < self.bytes.len(), self.err("invalid number"))?;
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number fraction"));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number exponent"));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid number span"))?;
        let text = std::str::from_utf8(slice).map_err(|_| self.err("invalid UTF-8 in number"))?;
        ensure(!text.is_empty(), self.err("empty JSON number"))?;
        Ok(JsonValue::Number(text.to_owned()))
    }

    fn literal(&mut self, word: &str, val: JsonValue) -> Result<JsonValue, String> {
        ensure(!word.is_empty(), "Empty JSON literal")?;
        ensure(
            self.bytes
                .get(self.pos..)
                .is_some_and(|s| s.starts_with(word.as_bytes())),
            self.err("invalid literal"),
        )?;
        self.pos += word.len();
        Ok(val)
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, String> {
        ensure(depth <= JSON_MAX_DEPTH, self.err("nesting too deep"))?;
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    ensure(self.pos <= self.bytes.len(), "JSON array overran input")?;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, String> {
        ensure(depth <= JSON_MAX_DEPTH, self.err("nesting too deep"))?;
        self.eat(0x7B)?;
        let mut fields = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&0x7D) {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.eat(b':')?;
            let val = self.value(depth + 1)?;
            // BTreeMap::insert returns previous value if key was duplicated.
            let _ = fields.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(0x7D) => {
                    self.pos += 1;
                    ensure(self.pos <= self.bytes.len(), "JSON object overran input")?;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.err("truncated \\u escape"))?;
        let digits = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.err("truncated \\u escape"))?;
        ensure(
            digits.iter().all(u8::is_ascii_hexdigit),
            self.err("bad \\u escape"),
        )?;
        let text = std::str::from_utf8(digits).map_err(|_| self.err("bad \\u escape"))?;
        let val = u32::from_str_radix(text, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.pos = end;
        ensure(val <= 0xFFFF, "hex4 out of range")?;
        Ok(val)
    }

    fn string(&mut self) -> Result<String, String> {
        ensure(self.pos < self.bytes.len(), self.err("unterminated string"))?;
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.err("unterminated string"))?;
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("invalid surrogate pair"));
                                }
                                0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(code).ok_or_else(|| self.err("invalid code point"))?
                        }
                        _ => return Err(self.err("invalid escape")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => out.push(b),
            }
        }
        ensure(self.pos <= self.bytes.len(), "JSON string overran input")?;
        String::from_utf8(out).map_err(|_| self.err("invalid UTF-8 in string"))
    }
}

fn parse_json(text: &str) -> Result<JsonValue, String> {
    ensure(!text.is_empty(), "Empty JSON input")?;
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let val = parser.value(0)?;
    parser.skip_ws();
    ensure(
        parser.pos == parser.bytes.len(),
        parser.err("trailing characters"),
    )?;
    ensure(parser.pos > 0, "JSON parser consumed zero bytes")?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_extend_bounds_and_values() {
        assert_eq!(sign_extend::<1>(0), 0);
        assert_eq!(sign_extend::<1>(1), u32::MAX);
        assert_eq!(sign_extend::<8>(0x7F), 0x7F);
        assert_eq!(sign_extend::<8>(0x80), 0xFFFF_FF80);
        assert_eq!(sign_extend::<12>(0x800), 0xFFFF_F800);
        assert_eq!(sign_extend::<18>(0x2_0000), 0xFFFE_0000);
        assert_eq!(sign_extend::<32>(0x8000_0000), 0x8000_0000);
    }

    fn build_synthetic_elf_with_comment(comment: Option<&[u8]>) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let shstr_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let comment_name = shstrtab.len() as u32;
        if comment.is_some() {
            shstrtab.extend_from_slice(b".comment\0");
        }

        let payload = [0x00u8, 0x00, 0x00, 0x00];
        let mut comment_off = 0usize;
        let mut comment_len = 0usize;
        let mut elf = vec![0u8; ELF_EHDR_SIZE + ELF_PHDR_SIZE];
        let seg_off = elf.len();
        elf.extend_from_slice(&payload);
        if let Some(c) = comment {
            comment_off = elf.len();
            comment_len = c.len();
            elf.extend_from_slice(c);
        }
        let shstr_off = elf.len();
        elf.extend_from_slice(&shstrtab);
        while !elf.len().is_multiple_of(4) {
            elf.push(0);
        }
        let shoff = elf.len();
        let shnum = if comment.is_some() { 3u16 } else { 2u16 };
        let shstrndx = 1u16;

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&shnum.to_le_bytes());
        elf[50..52].copy_from_slice(&shstrndx.to_le_bytes());

        let ph = ELF_EHDR_SIZE;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(seg_off as u32).to_le_bytes());
        elf[ph + 8..ph + 12].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[ph + 12..ph + 16].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());

        elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
        elf.extend_from_slice(&shstr_name.to_le_bytes());
        elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(shstr_off as u32).to_le_bytes());
        elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        if comment.is_some() {
            elf.extend_from_slice(&comment_name.to_le_bytes());
            elf.extend_from_slice(&SHT_PROGBITS.to_le_bytes());
            elf.extend_from_slice(&[0u8; 8]);
            elf.extend_from_slice(&(comment_off as u32).to_le_bytes());
            elf.extend_from_slice(&(comment_len as u32).to_le_bytes());
            elf.extend_from_slice(&[0u8; 16]);
        }
        elf
    }

    fn build_boot_cfg_note(chip: ChipTarget, part_offset: u32, journal_sectors: u8) -> [u8; 16] {
        let mut note = [0u8; 16];
        note[0..4].copy_from_slice(&0x4553_5042u32.to_le_bytes());
        note[4..6].copy_from_slice(&chip.chip_id().to_le_bytes());
        note[6..10].copy_from_slice(&chip.bootloader_flash_offset().to_le_bytes());
        note[10..14].copy_from_slice(&part_offset.to_le_bytes());
        note[14] = journal_sectors;
        note
    }

    fn build_synthetic_multi_segment_elf() -> Vec<u8> {
        let segments: &[(u32, &[u8], u32)] = &[
            (
                0x3FFF_0030,
                &[0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD],
                PF_R | PF_W,
            ),
            (
                0x4007_8000,
                &[
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
                ],
                PF_R | PF_X,
            ),
            (
                0x4007_8400,
                &[0x36, 0x41, 0x00, 0xF0, 0x00, 0x00, 0x00, 0x00],
                PF_R | PF_X,
            ),
        ];
        let note = build_boot_cfg_note(ChipTarget::Esp32, 0x8000, 0);
        let shstrtab = b"\0.shstrtab\0.note.esp_boot_cfg\0";
        let note_name_off = 11u32;
        let header_end = ELF_EHDR_SIZE + segments.len() * ELF_PHDR_SIZE;
        let mut elf = vec![0u8; header_end];

        let mut seg_offsets = Vec::with_capacity(segments.len());
        for &(_, payload, _) in segments {
            let off = elf.len();
            seg_offsets.push(off);
            elf.extend_from_slice(payload);
            while !elf.len().is_multiple_of(4) {
                elf.push(0);
            }
        }

        let note_off = elf.len();
        elf.extend_from_slice(&note);
        let shstr_off = elf.len();
        elf.extend_from_slice(shstrtab);
        while !elf.len().is_multiple_of(4) {
            elf.push(0);
        }
        let shoff = elf.len();

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x4007_8400u32.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&3u16.to_le_bytes());
        elf[50..52].copy_from_slice(&1u16.to_le_bytes());

        for (idx, &(vaddr, payload, flags)) in segments.iter().enumerate() {
            let ph = ELF_EHDR_SIZE + idx * ELF_PHDR_SIZE;
            let filesz = payload.len() as u32;
            elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[ph + 4..ph + 8].copy_from_slice(&(seg_offsets[idx] as u32).to_le_bytes());
            elf[ph + 8..ph + 12].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 12..ph + 16].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 16..ph + 20].copy_from_slice(&filesz.to_le_bytes());
            elf[ph + 20..ph + 24].copy_from_slice(&filesz.to_le_bytes());
            elf[ph + 24..ph + 28].copy_from_slice(&flags.to_le_bytes());
            elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
        }

        elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(shstr_off as u32).to_le_bytes());
        elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        elf.extend_from_slice(&note_name_off.to_le_bytes());
        elf.extend_from_slice(&SHT_PROGBITS.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(note_off as u32).to_le_bytes());
        elf.extend_from_slice(&(note.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        elf
    }

    #[test]
    fn round_trip_synthetic_multi_segment_bootloader_image() {
        let elf = build_synthetic_multi_segment_elf();
        verify_elf_no_gcc_comment(&elf).expect("synthetic ELF has no GCC comment");

        let bin = pack_esp_bootloader_bin(&elf).expect("pack synthetic multi-segment ELF");
        assert_eq!(bin[0], ESP_IMAGE_HEADER_MAGIC);
        assert_eq!(bin[1], 3);
        assert_eq!(
            u32::from_le_bytes([bin[4], bin[5], bin[6], bin[7]]),
            0x4007_8400
        );

        let elf2 = wrap_esp_image_to_elf(&bin, None).expect("wrap multi-segment bin to ELF");
        verify_elf_no_gcc_comment(&elf2).expect("wrapped ELF has no GCC comment");

        let bin2 = pack_esp_bootloader_bin(&elf2).expect("repack wrapped multi-segment ELF");
        assert_eq!(bin2, bin);
    }

    #[test]
    fn verify_elf_no_gcc_comment_rejects_gcc_and_accepts_rustc() {
        let rustc_elf = build_synthetic_elf_with_comment(Some(b"rustc version 1.97.0-nightly\0"));
        assert!(verify_elf_no_gcc_comment(&rustc_elf).is_ok());

        let no_comment_elf = build_synthetic_elf_with_comment(None);
        assert!(verify_elf_no_gcc_comment(&no_comment_elf).is_ok());

        let gcc_elf = build_synthetic_elf_with_comment(Some(
            b"rustc version 1.97.0\0GCC: (crosstool-NG esp-16.2.0) 16.2.0\0",
        ));
        let err = verify_elf_no_gcc_comment(&gcc_elf).expect_err("GCC: must be rejected");
        assert!(err.contains("GCC:"));
    }

    #[test]
    fn pack_esp_bootloader_bin_rejects_corrupt_phdr_and_pads_segments() {
        let mut bad_elf = build_synthetic_elf_with_comment(None);
        let ph = ELF_EHDR_SIZE;
        bad_elf[ph + 16..ph + 20].copy_from_slice(&8u32.to_le_bytes());
        let err = pack_esp_bootloader_bin(&bad_elf).expect_err("p_filesz > p_memsz must fail");
        assert!(err.contains("p_filesz"));

        let mut unaligned_elf = build_synthetic_elf_with_comment(None);
        unaligned_elf[ph + 16..ph + 20].copy_from_slice(&3u32.to_le_bytes());
        unaligned_elf[ph + 20..ph + 24].copy_from_slice(&3u32.to_le_bytes());
        unaligned_elf[ph + 32..ph + 36].copy_from_slice(&[0x11, 0x22, 0x33, 0x99]);
        let bin = pack_esp_bootloader_bin(&unaligned_elf).expect("pack unaligned segment");
        assert_eq!(u32::from_le_bytes([bin[28], bin[29], bin[30], bin[31]]), 4);
        assert_eq!(&bin[32..36], &[0x11, 0x22, 0x33, 0x00]);
        assert!(wrap_esp_image_to_elf(&bin, None).is_ok());
    }

    // ------------------------------------------------------------------
    // Synthetic ELF fixture builder with segments, symbols, and sections.
    // ------------------------------------------------------------------

    struct FixtureSeg {
        vaddr: u32,
        flags: u32,
        data: Vec<u8>,
    }

    struct FixtureSym {
        name: &'static str,
        value: u32,
        size: u32,
    }

    struct FixtureSec {
        name: &'static str,
        sh_type: u32,
        flags: u32,
        data: Vec<u8>,
    }

    struct ElfFixture {
        entry: u32,
        segs: Vec<FixtureSeg>,
        syms: Vec<FixtureSym>,
        extra: Vec<FixtureSec>,
        with_symtab: bool,
    }

    impl ElfFixture {
        fn new(entry: u32) -> Self {
            Self {
                entry,
                segs: Vec::new(),
                syms: Vec::new(),
                extra: Vec::new(),
                with_symtab: true,
            }
        }

        fn with_boot_cfg_note(
            mut self,
            chip: ChipTarget,
            part_offset: u32,
            journal_sectors: u8,
        ) -> Self {
            self.extra.push(FixtureSec {
                name: ".note.esp_boot_cfg",
                sh_type: SHT_PROGBITS,
                flags: 0,
                data: build_boot_cfg_note(chip, part_offset, journal_sectors).to_vec(),
            });
            self
        }

        fn align4(buf: &mut Vec<u8>) {
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        }

        fn push_shdr(elf: &mut Vec<u8>, fields: [u32; 10]) {
            for f in fields {
                elf.extend_from_slice(&f.to_le_bytes());
            }
        }

        fn build(&self) -> Vec<u8> {
            let phnum = self.segs.len();
            let mut elf = vec![0u8; ELF_EHDR_SIZE + phnum * ELF_PHDR_SIZE];

            let mut seg_offs = Vec::new();
            for seg in &self.segs {
                Self::align4(&mut elf);
                seg_offs.push(elf.len());
                elf.extend_from_slice(&seg.data);
            }
            let mut extra_offs = Vec::new();
            for sec in &self.extra {
                Self::align4(&mut elf);
                extra_offs.push(elf.len());
                elf.extend_from_slice(&sec.data);
            }

            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 16];
            for sym in &self.syms {
                let name_off = strtab.len() as u32;
                strtab.extend_from_slice(sym.name.as_bytes());
                strtab.push(0);
                symtab.extend_from_slice(&name_off.to_le_bytes());
                symtab.extend_from_slice(&sym.value.to_le_bytes());
                symtab.extend_from_slice(&sym.size.to_le_bytes());
                symtab.push((STB_GLOBAL << 4) | STT_FUNC);
                symtab.push(0);
                symtab.extend_from_slice(&1u16.to_le_bytes());
            }

            let mut shstrtab = vec![0u8];
            let mut name = |n: &str| {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(n.as_bytes());
                shstrtab.push(0);
                off
            };
            let seg_names: Vec<u32> = (0..phnum).map(|i| name(&format!(".seg{i}"))).collect();
            let extra_names: Vec<u32> = self.extra.iter().map(|s| name(s.name)).collect();
            let symtab_name = name(".symtab");
            let strtab_name = name(".strtab");
            let shstrtab_name = name(".shstrtab");

            let mut symtab_off = 0;
            let mut strtab_off = 0;
            if self.with_symtab {
                Self::align4(&mut elf);
                symtab_off = elf.len();
                elf.extend_from_slice(&symtab);
                strtab_off = elf.len();
                elf.extend_from_slice(&strtab);
            }
            let shstrtab_off = elf.len();
            elf.extend_from_slice(&shstrtab);
            Self::align4(&mut elf);
            let shoff = elf.len();

            let sym_secs = if self.with_symtab { 2 } else { 0 };
            let shnum = 1 + phnum + self.extra.len() + sym_secs + 1;
            let strtab_idx = (1 + phnum + self.extra.len() + 1) as u32;

            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = ELFCLASS32;
            elf[5] = ELFDATA2LSB;
            elf[6] = EV_CURRENT;
            elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
            elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[24..28].copy_from_slice(&self.entry.to_le_bytes());
            elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
            elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
            elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
            elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
            elf[44..46].copy_from_slice(&(phnum as u16).to_le_bytes());
            elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
            elf[48..50].copy_from_slice(&(shnum as u16).to_le_bytes());
            elf[50..52].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());

            for (i, seg) in self.segs.iter().enumerate() {
                let ph = ELF_EHDR_SIZE + i * ELF_PHDR_SIZE;
                let len = seg.data.len() as u32;
                elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
                elf[ph + 4..ph + 8].copy_from_slice(&(seg_offs[i] as u32).to_le_bytes());
                elf[ph + 8..ph + 12].copy_from_slice(&seg.vaddr.to_le_bytes());
                elf[ph + 12..ph + 16].copy_from_slice(&seg.vaddr.to_le_bytes());
                elf[ph + 16..ph + 20].copy_from_slice(&len.to_le_bytes());
                elf[ph + 20..ph + 24].copy_from_slice(&len.to_le_bytes());
                elf[ph + 24..ph + 28].copy_from_slice(&seg.flags.to_le_bytes());
                elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
            }

            elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
            for (i, seg) in self.segs.iter().enumerate() {
                let flags = if seg.flags & PF_X != 0 {
                    SHF_ALLOC | SHF_EXECINSTR
                } else {
                    SHF_ALLOC | SHF_WRITE
                };
                Self::push_shdr(
                    &mut elf,
                    [
                        seg_names[i],
                        SHT_PROGBITS,
                        flags,
                        seg.vaddr,
                        seg_offs[i] as u32,
                        seg.data.len() as u32,
                        0,
                        0,
                        4,
                        0,
                    ],
                );
            }
            for (i, sec) in self.extra.iter().enumerate() {
                Self::push_shdr(
                    &mut elf,
                    [
                        extra_names[i],
                        sec.sh_type,
                        sec.flags,
                        0,
                        extra_offs[i] as u32,
                        sec.data.len() as u32,
                        0,
                        0,
                        1,
                        0,
                    ],
                );
            }
            if self.with_symtab {
                Self::push_shdr(
                    &mut elf,
                    [
                        symtab_name,
                        SHT_SYMTAB,
                        0,
                        0,
                        symtab_off as u32,
                        symtab.len() as u32,
                        strtab_idx,
                        1,
                        4,
                        16,
                    ],
                );
                Self::push_shdr(
                    &mut elf,
                    [
                        strtab_name,
                        SHT_STRTAB,
                        0,
                        0,
                        strtab_off as u32,
                        strtab.len() as u32,
                        0,
                        0,
                        1,
                        0,
                    ],
                );
            }
            Self::push_shdr(
                &mut elf,
                [
                    shstrtab_name,
                    SHT_STRTAB,
                    0,
                    0,
                    shstrtab_off as u32,
                    shstrtab.len() as u32,
                    0,
                    0,
                    1,
                    0,
                ],
            );
            elf
        }
    }

    // ------------------------------------------------------------------
    // Minimal Xtensa (ESP32 LX6, density option) encoders for fixtures.
    // ------------------------------------------------------------------

    fn ins24(word: u32) -> [u8; 3] {
        let b = word.to_le_bytes();
        [b[0], b[1], b[2]]
    }

    fn ins16(word: u32) -> [u8; 2] {
        let b = word.to_le_bytes();
        [b[0], b[1]]
    }

    fn x_entry_a1_32() -> [u8; 3] {
        ins24(6 | (3 << 4) | (1 << 8) | (4 << 12))
    }

    fn x_l32r(t: u32, pc: u32, literal: u32) -> [u8; 3] {
        let base = (pc + 3) & !3;
        let delta = literal.wrapping_sub(base) as i32;
        assert!(delta < 0 && delta % 4 == 0, "l32r literal must precede pc");
        let imm16 = ((delta >> 2) as u32) & 0xFFFF;
        ins24(1 | (t << 4) | (imm16 << 8))
    }

    fn x_s32i(t: u32, s: u32, off: u32) -> [u8; 3] {
        ins24(2 | (t << 4) | (s << 8) | (6 << 12) | ((off / 4) << 16))
    }

    fn x_s32i_n(t: u32, s: u32, off: u32) -> [u8; 2] {
        ins16(9 | (t << 4) | (s << 8) | ((off / 4) << 12))
    }

    fn x_movi_n(s: u32, imm: u32) -> [u8; 2] {
        ins16(0xC | (((imm >> 4) & 7) << 4) | (s << 8) | ((imm & 0xF) << 12))
    }

    fn x_slli(r: u32, s: u32, shift: u32) -> [u8; 3] {
        let sa = 32 - shift;
        ins24(((sa & 0xF) << 4) | (s << 8) | (r << 12) | (1 << 16) | (((sa >> 4) & 1) << 20))
    }

    fn x_memw() -> [u8; 3] {
        ins24(0x20C0)
    }

    fn x_retw_n() -> [u8; 2] {
        ins16(0xF01D)
    }

    fn x_beqz(s: u32, pc: u32, target: u32) -> [u8; 3] {
        let off = target.wrapping_sub(pc + 4) & 0xFFF;
        ins24(6 | (1 << 4) | (s << 8) | (off << 12))
    }

    fn x_j(pc: u32, target: u32) -> [u8; 3] {
        let off = target.wrapping_sub(pc + 4) & 0x3_FFFF;
        ins24(6 | (off << 6))
    }

    fn x_call8(pc: u32, target: u32) -> [u8; 3] {
        let off = (target.wrapping_sub((pc & !3) + 4) >> 2) & 0x3_FFFF;
        ins24(5 | (2 << 4) | (off << 6))
    }

    const IRAM: u32 = 0x4007_8000;
    const DRAM: u32 = 0x3FFF_0030;
    const INIT_SYM: &str =
        "_ZN21esp32_cam_bootloader6gpio1618init_gpio16_xtensa17h0123456789abcdefE";

    /// Assembles an IRAM segment: a literal pool (`literals`) at `IRAM`,
    /// followed by one function whose body is produced by `body(pc_start,
    /// literal_addr)`; returns `(segment bytes, function addr, function len)`.
    fn iram_with_function(
        literals: &[u32],
        body: impl FnOnce(u32, &dyn Fn(usize) -> u32) -> Vec<u8>,
    ) -> (Vec<u8>, u32, u32) {
        let mut seg = Vec::new();
        for lit in literals {
            seg.extend_from_slice(&lit.to_le_bytes());
        }
        let func_addr = IRAM + seg.len() as u32;
        let lit_addr = |i: usize| IRAM + (i as u32) * 4;
        let code = body(func_addr, &lit_addr);
        let len = code.len() as u32;
        seg.extend_from_slice(&code);
        (seg, func_addr, len)
    }

    fn fixture_with_function(
        sym: &'static str,
        literals: &[u32],
        body: impl FnOnce(u32, &dyn Fn(usize) -> u32) -> Vec<u8>,
    ) -> Vec<u8> {
        let (seg, func_addr, len) = iram_with_function(literals, body);
        let mut fx = ElfFixture::new(func_addr).with_boot_cfg_note(ChipTarget::Esp32, 0x8000, 0);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: seg,
        });
        fx.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: vec![0u8; 16],
        });
        fx.syms.push(FixtureSym {
            name: sym,
            value: func_addr,
            size: len,
        });
        fx.build()
    }

    /// The canonical code shape: two literal loads, `memw`, `s32i`, return.
    fn canonical_store_body(pc: u32, lit: &dyn Fn(usize) -> u32) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&x_entry_a1_32());
        c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
        c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
        c.extend_from_slice(&x_memw());
        c.extend_from_slice(&x_s32i(9, 8, 0));
        c.extend_from_slice(&x_retw_n());
        c
    }

    #[test]
    fn gpio16_check_accepts_l32r_literal_store_in_named_function() {
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let ev = verify_gpio16_pullup_in_elf(&elf).expect("store must be proven");
        assert!(ev.named_symbol);
        assert_eq!(ev.function, INIT_SYM);
        assert_eq!(ev.store_pc, ev.function_addr + 3 + 3 + 3 + 3);
    }

    #[test]
    fn gpio16_check_rejects_static_table_only_in_rodata() {
        // A data-only table like the former gpio16.rs GPIO16_INVARIANT_WORDS:
        // the words
        // live in a data segment, but no code stores 0x2B00 to the register.
        let table: [u32; 7] = [
            0x3FF4_904C,
            0x0000_2B00,
            0x3FF4_80C8,
            0x3FF4_8474,
            0x3FF4_4008,
            0x3FF4_4570,
            0x3FF4_4024,
        ];
        let mut rodata = Vec::new();
        for w in table {
            rodata.extend_from_slice(&w.to_le_bytes());
        }
        let (code_seg, func_addr, len) = iram_with_function(&[], |_, _| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_retw_n());
            c
        });
        let mut fx = ElfFixture::new(func_addr);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code_seg,
        });
        fx.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: rodata,
        });
        fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: func_addr,
            size: len,
        });
        let elf = fx.build();
        // The table bytes are present in the image, as the old check required
        // ...
        assert!(contains_subslice(&elf, b"\x4c\x90\xf4\x3f"));
        assert!(contains_subslice(&elf, b"\x00\x2b\x00\x00"));
        // ... but there is no store, so the new check must fail.
        let err = verify_gpio16_pullup_in_elf(&elf).expect_err("table alone must not pass");
        assert!(err.contains("0x3ff4904c"), "{err}");

        // Same with no function symbol at all (fallback path).
        let mut fx2 = ElfFixture::new(IRAM);
        fx2.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x1D, 0xF0, 0x00, 0x00, 0x00],
        });
        fx2.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: table.iter().flat_map(|w| w.to_le_bytes()).collect(),
        });
        assert!(verify_gpio16_pullup_in_elf(&fx2.build()).is_err());
    }

    #[test]
    fn gpio16_check_rejects_literal_pool_without_store() {
        // Literals for both words are in the code segment (old substring
        // check would pass), but the store instruction was removed.
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_memw());
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(contains_subslice(&elf, b"\x4c\x90\xf4\x3f\x00\x2b\x00\x00"));
        assert!(verify_gpio16_pullup_in_elf(&elf).is_err());
    }

    #[test]
    fn gpio16_check_rejects_wrong_value_or_wrong_register() {
        let wrong_val = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, 0x0000_0B00],
            canonical_store_body,
        );
        assert!(verify_gpio16_pullup_in_elf(&wrong_val).is_err());

        let wrong_reg = fixture_with_function(
            INIT_SYM,
            &[0x3FF4_9048, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        assert!(verify_gpio16_pullup_in_elf(&wrong_reg).is_err());
    }

    #[test]
    fn gpio16_check_tracks_base_offset_movi_n_slli_and_narrow_store() {
        let elf = fixture_with_function(INIT_SYM, &[0x3FF4_9000], |pc, lit| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
            c.extend_from_slice(&x_movi_n(9, 0x2B));
            c.extend_from_slice(&x_slli(9, 9, 8));
            c.extend_from_slice(&x_memw());
            c.extend_from_slice(&x_s32i(9, 8, 0x4C));
            c.extend_from_slice(&x_retw_n());
            c
        });
        assert!(verify_gpio16_pullup_in_elf(&elf).is_ok());

        let narrow = fixture_with_function(INIT_SYM, &[0x3FF4_9040], |pc, lit| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
            c.extend_from_slice(&x_movi_n(9, 0x2B));
            c.extend_from_slice(&x_slli(9, 9, 8));
            c.extend_from_slice(&x_s32i_n(9, 8, 0xC));
            c.extend_from_slice(&x_retw_n());
            c
        });
        assert!(verify_gpio16_pullup_in_elf(&narrow).is_ok());
    }

    #[test]
    fn gpio16_check_resets_register_knowledge_at_branch_targets() {
        // beqz a2, L ; l32r a9, value ; L: s32i a9, a8, 0
        // On the taken path a9 is unknown, so the store is not proven.
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                let beqz_pc = pc + c.len() as u32;
                let target = beqz_pc + 3 + 3;
                c.extend_from_slice(&x_beqz(2, beqz_pc, target));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&elf).is_err());

        // A branch into the middle of an instruction makes the linear decode
        // untrustworthy: fail closed.
        let mid = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                let j_pc = pc + c.len() as u32;
                c.extend_from_slice(&x_j(j_pc, j_pc + 3 + 1));
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        let err = verify_gpio16_pullup_in_elf(&mid).expect_err("mid-instruction target");
        assert!(err.contains("instruction boundary"), "{err}");
    }

    #[test]
    fn gpio16_check_models_windowed_call_clobbers() {
        // call8 clobbers a8..a15 of the caller: values in a8/a9 are lost.
        let clobbered = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_call8(pc + c.len() as u32, 0x4007_9000));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&clobbered).is_err());

        // ... but a2..a7 survive a call8.
        let preserved = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(2, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(3, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_call8(pc + c.len() as u32, 0x4007_9000));
                c.extend_from_slice(&x_s32i(3, 2, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&preserved).is_ok());
    }

    #[test]
    fn gpio16_check_named_symbol_must_hold_the_store_and_fallback_is_reported() {
        // Named init symbol exists but is empty; store lives in `_start`.
        let mut seg = Vec::new();
        seg.extend_from_slice(&IO_MUX_GPIO16_REG_ADDR.to_le_bytes());
        seg.extend_from_slice(&GPIO16_PULLUP_CFG_VALUE.to_le_bytes());
        let start_addr = IRAM + seg.len() as u32;
        let start_body = canonical_store_body(start_addr, &|i| IRAM + (i as u32) * 4);
        seg.extend_from_slice(&start_body);
        let init_addr = IRAM + seg.len() as u32;
        let init_body = [x_entry_a1_32().to_vec(), x_retw_n().to_vec()].concat();
        seg.extend_from_slice(&init_body);

        let build = |with_named: bool| {
            let mut fx = ElfFixture::new(start_addr);
            fx.segs.push(FixtureSeg {
                vaddr: IRAM,
                flags: PF_R | PF_X,
                data: seg.clone(),
            });
            fx.syms.push(FixtureSym {
                name: "_start",
                value: start_addr,
                size: start_body.len() as u32,
            });
            if with_named {
                fx.syms.push(FixtureSym {
                    name: INIT_SYM,
                    value: init_addr,
                    size: init_body.len() as u32,
                });
            }
            fx.build()
        };

        let err = verify_gpio16_pullup_in_elf(&build(true)).expect_err("named fn lacks store");
        assert!(err.contains("init_gpio16"), "{err}");

        let ev = verify_gpio16_pullup_in_elf(&build(false)).expect("fallback finds _start");
        assert!(!ev.named_symbol);
        assert_eq!(ev.function, "_start");
    }

    #[test]
    fn gpio16_check_ignores_functions_outside_executable_segments_and_needs_symtab() {
        // Symbol points into a non-executable segment containing valid code.
        let (code, _, len) = iram_with_function(
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_W,
            data: code.clone(),
        });
        fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: IRAM + 8,
            size: len,
        });
        assert!(verify_gpio16_pullup_in_elf(&fx.build()).is_err());

        let mut stripped = ElfFixture::new(IRAM);
        stripped.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code,
        });
        stripped.with_symtab = false;
        let err = verify_elf_symbols_missing(&stripped.build());
        assert!(err.contains("symtab"), "{err}");
    }

    fn verify_elf_symbols_missing(elf: &[u8]) -> String {
        verify_gpio16_pullup_in_elf(elf).expect_err("stripped symtab must fail")
    }

    // ------------------------------------------------------------------
    // XTASK-023: zero-GCC gate.
    // ------------------------------------------------------------------

    #[test]
    fn gcc_gate_fails_closed_without_section_headers() {
        let mut elf = build_synthetic_elf_with_comment(None);
        elf[48..50].copy_from_slice(&0u16.to_le_bytes());
        let err = verify_elf_no_gcc_comment(&elf).expect_err("e_shnum == 0 must fail");
        assert!(err.contains("section headers"), "{err}");
    }

    #[test]
    fn gcc_gate_scans_all_non_alloc_sections_and_whole_file() {
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x00],
        });
        fx.extra.push(FixtureSec {
            name: ".debug_str",
            sh_type: SHT_PROGBITS,
            flags: 0,
            data: b"producer GCC: (crosstool-NG) 13.2.0\0".to_vec(),
        });
        let err = verify_elf_no_gcc_comment(&fx.build()).expect_err("renamed section");
        assert!(err.contains(".debug_str"), "{err}");

        let mut alloc = ElfFixture::new(IRAM);
        alloc.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: b"GCC:\0\0\0\0".to_vec(),
        });
        assert!(verify_elf_no_gcc_comment(&alloc.build()).is_err());

        let mut clean = ElfFixture::new(IRAM);
        clean.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x00],
        });
        clean.extra.push(FixtureSec {
            name: ".comment",
            sh_type: SHT_PROGBITS,
            flags: 0,
            data: b"rustc version 1.90.0-nightly\0".to_vec(),
        });
        assert!(verify_elf_no_gcc_comment(&clean.build()).is_ok());
    }

    // ------------------------------------------------------------------
    // XTASK-024: packer layout validation.
    // ------------------------------------------------------------------

    fn layout_elf(entry: u32, segs: &[(u32, u32, usize)]) -> Vec<u8> {
        let mut fx = ElfFixture::new(entry).with_boot_cfg_note(ChipTarget::Esp32, 0x8000, 0);
        for &(vaddr, flags, len) in segs {
            fx.segs.push(FixtureSeg {
                vaddr,
                flags,
                data: vec![0xA5; len],
            });
        }
        fx.build()
    }

    #[test]
    fn packer_accepts_bootloader_memory_map() {
        let elf = layout_elf(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 64),
                (0x3FFF_0030, PF_R | PF_W, 16),
            ],
        );
        assert!(pack_esp_bootloader_bin(&elf).is_ok());
        let last = layout_elf(0x4007_FFF8, &[(0x4007_FFF8, PF_R | PF_X, 8)]);
        assert!(pack_esp_bootloader_bin(&last).is_ok());
    }

    /// `(description, e_entry, [(vaddr, flags, len)], expected error
    /// fragment)`.
    type LayoutCase = (
        &'static str,
        u32,
        &'static [(u32, u32, usize)],
        &'static str,
    );

    #[test]
    fn packer_rejects_bad_load_addresses_alignment_overlap_and_entry() {
        let cases: &[LayoutCase] = &[
            (
                "flash-mapped IROM",
                0x400D_0000,
                &[(0x400D_0000, PF_R | PF_X, 16)],
                "outside",
            ),
            (
                "high IRAM",
                0x4008_0400,
                &[(0x4008_0400, PF_R | PF_X, 16)],
                "outside",
            ),
            (
                "DRAM end crossing",
                0x4007_8000,
                &[
                    (0x4007_8000, PF_R | PF_X, 4),
                    (0x3FFF_7FF8, PF_R | PF_W, 12),
                ],
                "outside",
            ),
            (
                "IRAM end crossing",
                0x4007_FFFC,
                &[(0x4007_FFFC, PF_R | PF_X, 8)],
                "outside",
            ),
            (
                "unaligned",
                0x4007_8000,
                &[(0x4007_8000, PF_R | PF_X, 4), (0x3FFF_0031, PF_R | PF_W, 4)],
                "aligned",
            ),
            (
                "overlap via padding",
                0x4007_8000,
                &[(0x4007_8000, PF_R | PF_X, 6), (0x4007_8004, PF_R | PF_X, 4)],
                "overlap",
            ),
            (
                "entry not in segment",
                0x4007_9000,
                &[(0x4007_8000, PF_R | PF_X, 16)],
                "entry",
            ),
            (
                "entry in data segment",
                0x3FFF_0030,
                &[
                    (0x4007_8000, PF_R | PF_X, 16),
                    (0x3FFF_0030, PF_R | PF_W, 16),
                ],
                "entry",
            ),
        ];
        for (what, entry, segs, needle) in cases {
            let err = pack_esp_bootloader_bin(&layout_elf(*entry, segs)).expect_err(what);
            assert!(err.contains(needle), "{what}: {err}");
        }
    }

    // ------------------------------------------------------------------
    // XTASK-025: checked arithmetic in the image parser.
    // ------------------------------------------------------------------

    #[test]
    fn wrap_rejects_huge_segment_length_without_panicking() {
        let mut img = vec![0u8; 64];
        img[0] = ESP_IMAGE_HEADER_MAGIC;
        img[1] = 1;
        img[24..28].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        img[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = wrap_esp_image_to_elf(&img, None).expect_err("huge len");
        assert!(err.contains("Truncated segment 0 payload"), "{err}");
    }

    // ------------------------------------------------------------------
    // XTASK-009 / XTASK-026: artifact discovery, env hygiene, --elf.
    // ------------------------------------------------------------------

    #[test]
    fn find_bootloader_executable_uses_cargo_json_artifact() {
        let stdout = concat!(
            "{\"reason\":\"compiler-artifact\",\"package_id\":\"path+file:///w/crates/esp32-cam-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"custom-build\"],\"name\":\"build-script-build\"},",
            "\"executable\":null,\"fresh\":true}\n",
            "{\"reason\":\"compiler-artifact\",",
            "\"package_id\":\"path+file:///w/crates/esp32-cam-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"lib\"],\"name\":\"esp32_cam_bootloader\"},",
            "\"executable\":null,\"fresh\":false}\n",
            "not json at all\n",
            "{\"reason\":\"compiler-artifact\",",
            "\"package_id\":\"path+file:///w/crates/esp32-cam-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-cam-bootloader\"},",
            "\"executable\":\"C:\\\\custom tgt\\\\xtensa-esp32-none-elf\\\\",
            "release\\\\esp32-cam-bootloader\",\"fresh\":false}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        let art = find_bootloader_executable(stdout).expect("artifact");
        assert_eq!(
            art.path,
            PathBuf::from("C:\\custom tgt\\xtensa-esp32-none-elf\\release\\esp32-cam-bootloader")
        );
        assert!(!art.fresh);

        let none = "{\"reason\":\"build-finished\",\"success\":true}\n";
        assert!(find_bootloader_executable(none).is_err());

        let dup = concat!(
            "{\"reason\":\"compiler-artifact\",",
            "\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-cam-bootloader\"},",
            "\"executable\":\"/a/x\",\"fresh\":true}\n",
            "{\"reason\":\"compiler-artifact\",",
            "\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-cam-bootloader\"},",
            "\"executable\":\"/b/x\",\"fresh\":true}\n",
        );
        assert!(find_bootloader_executable(dup).is_err());
    }

    #[test]
    fn json_parser_handles_escapes_unicode_and_rejects_garbage() {
        let v = parse_json(r#"{"a":[1,-2.5e3,true,false,null],"s":"\u00e9\ud83d\ude00\n\"\/"}"#)
            .expect("valid json");
        assert_eq!(
            v.get("s").and_then(JsonValue::as_str),
            Some("\u{e9}\u{1F600}\n\"/")
        );
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("{\"a\":1} x").is_err());
        assert!(parse_json(&"[".repeat(1000)).is_err());
    }

    #[test]
    fn build_command_clears_rustflags_and_requests_json() {
        let cmd = bootloader_build_command(Path::new("."));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args
            .iter()
            .any(|a| a == "--message-format=json-render-diagnostics"));
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for key in CLEARED_BUILD_ENV {
            assert!(removed.iter().any(|k| k == key), "{key} not removed");
        }
        for key in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_XTENSA_ESP32_NONE_ELF_LINKER",
            "CARGO_TARGET_XTENSA_ESP32_NONE_ELF_RUSTFLAGS",
        ] {
            assert!(removed.iter().any(|k| k == key), "{key} not removed");
        }
    }

    #[test]
    fn artifact_freshness_rule() {
        use std::time::{Duration, SystemTime};
        let start = SystemTime::now();
        let old = start - Duration::from_secs(3600);
        assert!(check_artifact_freshness(true, old, start).is_ok());
        assert!(check_artifact_freshness(false, start, start).is_ok());
        assert!(check_artifact_freshness(false, old, start).is_err());
    }

    #[test]
    fn elf_override_skips_build() {
        let parsed =
            parse_build_bootloader_args(&[OsString::from("--elf"), OsString::from("x.elf")])
                .expect("parse")
                .expect("args");
        assert_eq!(parsed.elf_override, Some(PathBuf::from("x.elf")));
        // A nonexistent prebuilt ELF must fail at read time, never by running
        // cargo; the message names the prebuilt path.
        let err = run_build_bootloader(&[
            OsString::from("--elf"),
            OsString::from("/nonexistent/definitely-missing.elf"),
        ])
        .expect_err("missing file");
        assert!(err.contains("prebuilt"), "{err}");
        assert!(err.contains("definitely-missing.elf"), "{err}");
    }

    // ------------------------------------------------------------------
    // C1A7-PROC-07: toolchain discovery.
    // ------------------------------------------------------------------

    #[test]
    fn rustup_home_prefers_env_then_home() {
        use std::ffi::OsString;
        assert_eq!(
            rustup_home_dir(
                Some(OsString::from("/opt/rustup")),
                Some(OsString::from("/h"))
            ),
            Some(PathBuf::from("/opt/rustup"))
        );
        assert_eq!(
            rustup_home_dir(Some(OsString::new()), Some(OsString::from("/h"))),
            Some(PathBuf::from("/h").join(".rustup"))
        );
        assert_eq!(rustup_home_dir(None, None), None);
    }

    static TEST_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let base = std::env::temp_dir();
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            for _ in 0..64u32 {
                let seq = TEST_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
                match fs::create_dir(&candidate) {
                    Ok(()) => return Self { path: candidate },
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create exclusive temp dir: {e}"),
                }
            }
            panic!("exhausted attempts creating exclusive temp dir");
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn create_fake_executable(path: &Path) {
        fs::write(path, b"").expect("touch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).expect("chmod");
        }
    }

    #[test]
    fn toolchain_versions_sort_numerically() {
        assert!(
            toolchain_version_key("esp-13.2.0_20230928")
                > toolchain_version_key("esp-9.9.0_20990101")
        );
        assert!(
            toolchain_version_key("esp-14.2.0_20240906")
                > toolchain_version_key("esp-14.2.0_20240101")
        );

        let root = TestTempDir::new("xtask-rustup-test");
        let base = root
            .path()
            .join("toolchains")
            .join("esp")
            .join("xtensa-esp-elf");
        for ver in [
            "esp-9.9.0_20990101",
            "esp-13.2.0_20230928",
            "esp-12.2.0_20230208",
        ] {
            let bin = base.join(ver).join("xtensa-esp-elf").join("bin");
            fs::create_dir_all(&bin).expect("mkdir");
            let gcc_name = if cfg!(windows) {
                "xtensa-esp32-elf-gcc.exe"
            } else {
                "xtensa-esp32-elf-gcc"
            };
            create_fake_executable(&bin.join(gcc_name));
        }
        let dirs = find_xtensa_gcc_bin_dirs_under(root.path());
        assert_eq!(dirs.len(), 3);
        assert!(dirs[0].to_string_lossy().contains("esp-13.2.0"));
        assert!(dirs[2].to_string_lossy().contains("esp-9.9.0"));
    }

    fn build_raw_esp_image(entry: u32, hash_byte: u8, segments: &[(u32, &[u8])]) -> Vec<u8> {
        let mut img = vec![
            ESP_IMAGE_HEADER_MAGIC,
            segments.len() as u8,
            ESP_FLASH_MODE_DIO,
            ESP_FLASH_SPI_40MHZ_4MB,
        ];
        img.extend_from_slice(&entry.to_le_bytes());
        img.push(ESP_WP_PIN_DISABLED);
        img.extend_from_slice(&[0u8; 3]);
        img.extend_from_slice(&0u16.to_le_bytes());
        img.push(0);
        img.extend_from_slice(&0u16.to_le_bytes());
        img.extend_from_slice(&ESP_MAX_CHIP_REV_V3_99.to_le_bytes());
        img.extend_from_slice(&[0u8; 4]);
        img.push(hash_byte);

        let mut xor_chk = ESP_CHECKSUM_SEED;
        for &(addr, data) in segments {
            img.extend_from_slice(&addr.to_le_bytes());
            img.extend_from_slice(&(data.len() as u32).to_le_bytes());
            for &b in data {
                xor_chk ^= b;
            }
            img.extend_from_slice(data);
        }
        let pad_len = 16 - (img.len() % 16);
        img.resize(img.len() + pad_len - 1, 0u8);
        img.push(xor_chk);
        if hash_byte == 1 {
            let digest = Sha256::digest(&img);
            img.extend_from_slice(&digest);
        }
        img
    }

    #[test]
    fn find_constant_stores_rejects_u32_pc_wraparound() {
        let code = [0x1D, 0xF0, 0x1D, 0xF0, 0x1D, 0xF0];
        let err = find_constant_stores(&code, 0xFFFF_FFFC, &[])
            .expect_err("wrapping function range must fail");
        assert!(err.contains("wraps past 32-bit"), "{err}");
    }

    #[test]
    fn elf_helpers_reject_integer_overflows_and_bad_phdr() {
        assert!(read_u16_le(&[0, 1], usize::MAX).is_err());
        assert!(read_u32_le(&[0, 1, 2, 3], usize::MAX - 2).is_err());
        assert!(padded_len(usize::MAX).is_err());
        assert!(padded_len(usize::MAX - 2).is_err());
        assert_eq!(padded_len(5).expect("padded"), 8);
        assert_eq!(checked_elf32_u32(42, "test").expect("u32"), 42);

        let bad_hdr = Elf32Header {
            machine: EM_XTENSA,
            entry: IRAM,
            phoff: 0,
            shoff: 0,
            phentsize: ELF_PHDR_SIZE,
            phnum: 1,
            shentsize: ELF_SHDR_SIZE,
            shnum: 0,
            shstrndx: 0,
        };
        assert!(collect_pt_load_segments(&[0u8; 128], &bad_hdr).is_err());
    }

    #[test]
    fn parse_elf32_header_and_table_offsets_enforce_strict_checks() {
        let base = build_synthetic_elf_with_comment(None);

        let mut bad_ident_ver = base.clone();
        bad_ident_ver[6] = 2;
        assert!(parse_elf32_header(&bad_ident_ver).is_err());

        let mut et_dyn = base.clone();
        et_dyn[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert!(parse_elf32_header(&et_dyn).is_err());

        let mut bad_e_ver = base.clone();
        bad_e_ver[20..24].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_elf32_header(&bad_e_ver).is_err());

        let mut pn_xnum = base.clone();
        pn_xnum[44..46].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert!(parse_elf32_header(&pn_xnum).is_err());

        let mut phoff_zero = base.clone();
        phoff_zero[28..32].copy_from_slice(&0u32.to_le_bytes());
        let hdr = parse_elf32_header(&phoff_zero).expect("hdr");
        assert!(validate_phdr_table(&hdr, phoff_zero.len()).is_err());

        let mut shoff_overlap = base;
        shoff_overlap[32..36].copy_from_slice(&16u32.to_le_bytes());
        let hdr = parse_elf32_header(&shoff_overlap).expect("hdr");
        assert!(validate_shdr_table(&hdr, shoff_overlap.len()).is_err());
    }

    #[test]
    fn packer_enforces_iram_dram_bus_flags() {
        let exec_in_dram = layout_elf(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16),
                (0x3FFF_0030, PF_R | PF_X, 16),
            ],
        );
        let err = pack_esp_bootloader_bin(&exec_in_dram).expect_err("PF_X in DRAM must fail");
        assert!(err.contains("IRAM"), "{err}");

        let data_in_iram = layout_elf(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16),
                (0x4007_8100, PF_R | PF_W, 16),
            ],
        );
        let err = pack_esp_bootloader_bin(&data_in_iram).expect_err("!PF_X in IRAM must fail");
        assert!(err.contains("DRAM"), "{err}");
    }

    #[test]
    fn gpio16_check_rejects_overlapping_pt_load_and_non_readable_literals() {
        let (code, func_addr, len) = iram_with_function(
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let mut fx = ElfFixture::new(func_addr);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code,
        });
        fx.segs.push(FixtureSeg {
            vaddr: IRAM + 4,
            flags: PF_R | PF_X,
            data: vec![0u8; 8],
        });
        fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: func_addr,
            size: len,
        });
        let err = verify_gpio16_pullup_in_elf(&fx.build()).expect_err("overlap must fail");
        assert!(err.contains("overlap"), "{err}");

        let data = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let no_read = PtLoad {
            index: 0,
            vaddr: IRAM,
            memsz: 8,
            flags: PF_X,
            data: &data,
        };
        assert_eq!(read_loaded_u32(&[no_read], IRAM), None);

        let readable = PtLoad {
            index: 0,
            vaddr: IRAM,
            memsz: 8,
            flags: PF_R | PF_X,
            data: &data,
        };
        assert_eq!(read_loaded_u32(&[readable], IRAM + 1), None);
        assert_eq!(read_loaded_u32(&[readable], IRAM), Some(0x4433_2211));
    }

    #[test]
    fn collect_function_symbols_validates_strtab_shndx_and_entsize() {
        let base = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let hdr = parse_elf32_header(&base).expect("hdr");
        let shdrs = read_section_headers(&base, &hdr).expect("shdrs");
        let sym_idx = shdrs
            .iter()
            .position(|s| s.sh_type == SHT_SYMTAB)
            .expect("symtab");
        let str_idx = shdrs[sym_idx].link;

        // Corrupt strtab sh_type -> SHT_PROGBITS.
        let mut bad_strtab = base.clone();
        let str_sh = hdr.shoff + str_idx * hdr.shentsize;
        bad_strtab[str_sh + 4..str_sh + 8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        assert!(verify_gpio16_pullup_in_elf(&bad_strtab).is_err());

        // Corrupt symtab sh_size so it is not a multiple of 16.
        let mut bad_size = base.clone();
        let sym_sh = hdr.shoff + sym_idx * hdr.shentsize;
        let orig_size = shdrs[sym_idx].size as u32;
        bad_size[sym_sh + 20..sym_sh + 24].copy_from_slice(&(orig_size - 1).to_le_bytes());
        assert!(verify_gpio16_pullup_in_elf(&bad_size).is_err());

        // Mark function symbol as SHN_UNDEF (st_shndx == 0) so it is skipped.
        let mut undef_sym = base;
        let sym_off = shdrs[sym_idx].offset + 16;
        undef_sym[sym_off + 14..sym_off + 16].copy_from_slice(&0u16.to_le_bytes());
        assert!(verify_gpio16_pullup_in_elf(&undef_sym).is_err());
    }

    #[test]
    fn decoder_handles_sign_extend_calln_targets_break_n_sync_and_reserved_slli() {
        assert_eq!(sign_extend::<8>(0x80), 0xFFFF_FF80);
        assert_eq!(sign_extend::<12>(0x7FF), 0x0000_07FF);
        assert_eq!(sign_extend::<18>(0x2_0000), 0xFFFE_0000);
        assert_eq!(sign_extend::<1>(1), 0xFFFF_FFFF);
        assert_eq!(sign_extend::<32>(0x8000_0000), 0x8000_0000);

        // BREAK.N (op0=0xD, r=0xF, t=2) must clobber registers.
        let break_n = ins16(0xF02D);
        assert_eq!(
            decode_xtensa(&break_n, 0, IRAM).expect("break.n").1,
            XtInsn::ClobberAll
        );
        // NOP.N with s=0 (0xF03D) is NoWrite; s=1 (0xF13D) is reserved ->
        // ClobberAll.
        let nop_n = ins16(0xF03D);
        assert_eq!(
            decode_xtensa(&nop_n, 0, IRAM).expect("nop.n").1,
            XtInsn::NoWrite
        );
        let bad_nop_n = ins16(0xF13D);
        assert_eq!(
            decode_xtensa(&bad_nop_n, 0, IRAM).expect("bad nop.n").1,
            XtInsn::ClobberAll
        );
        // Reserved SYNC encoding (r=2, s=1, t=12) -> ClobberAll; valid MEMW
        // (r=2, s=0, t=12) -> NoWrite.
        let bad_sync = ins24(0x21C0);
        assert_eq!(
            decode_xtensa(&bad_sync, 0, IRAM).expect("bad sync").1,
            XtInsn::ClobberAll
        );
        let bad_sync_t = ins24(0x2040); // r=2, s=0, t=4 (reserved)
        assert_eq!(
            decode_xtensa(&bad_sync_t, 0, IRAM).expect("bad sync t").1,
            XtInsn::ClobberAll
        );
        assert_eq!(
            decode_xtensa(&x_memw(), 0, IRAM).expect("memw").1,
            XtInsn::NoWrite
        );

        // Reserved SLLI with op2=0, t=0 (shift=32) must clobber instead of
        // fabricating 0.
        let reserved_slli = ins24((1 << 16) | (2 << 12) | (2 << 8));
        assert_eq!(
            decode_xtensa(&reserved_slli, 0, IRAM)
                .expect("reserved slli")
                .1,
            XtInsn::ClobberAll
        );

        // Direct intra-function CALL8 targeting a mid-instruction address fails
        // closed.
        let mid_call = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32()); // pc+0..3
                let call_pc = pc + c.len() as u32; // pc+3
                                                   // Next instruction starts at
                                                   // pc+6 (3 bytes); target
                                                   // pc+8 is mid-instruction!
                c.extend_from_slice(&x_call8(call_pc, pc + 8));
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0))); // pc+6..9
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        let err = verify_gpio16_pullup_in_elf(&mid_call).expect_err("mid-insn call8 target");
        assert!(err.contains("instruction boundary"), "{err}");

        // Direct intra-function CALL8 targeting a valid boundary resets
        // registers at that label.
        let local_call = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32()); // pc+0..3
                c.extend_from_slice(&x_l32r(2, pc + c.len() as u32, lit(0))); // pc+3..6
                c.extend_from_slice(&x_l32r(3, pc + c.len() as u32, lit(1))); // pc+6..9
                let call_pc = pc + c.len() as u32; // pc+9
                                                   // Target pc+12 (aligned to
                                                   // 4: pc is IRAM+8 which is
                                                   // 4-byte aligned, so pc+12
                                                   // is aligned)
                c.extend_from_slice(&x_call8(call_pc, pc + 12)); // pc+9..12
                c.extend_from_slice(&x_s32i(3, 2, 0)); // pc+12..15 (call target -> regs reset!)
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&local_call).is_err());
    }

    #[test]
    fn wrap_esp_image_validates_hash_byte_alignment_regions_and_u32_max_entry() {
        // Invalid hash_appended byte (0x02, 0xFF).
        let bad_hash_even = build_raw_esp_image(0x4007_8000, 0x02, &[(0x4007_8000, &[0u8; 4])]);
        assert!(wrap_esp_image_to_elf(&bad_hash_even, None).is_err());
        let bad_hash_ff = build_raw_esp_image(0x4007_8000, 0xFF, &[(0x4007_8000, &[0u8; 4])]);
        assert!(wrap_esp_image_to_elf(&bad_hash_ff, None).is_err());

        // Unaligned load_addr rejected.
        let unaligned = build_raw_esp_image(0x4007_8000, 0, &[(0x4007_8001, &[0u8; 4])]);
        let err = wrap_esp_image_to_elf(&unaligned, None).expect_err("unaligned load_addr");
        assert!(err.contains("4-byte aligned"), "{err}");

        // 32-bit wraparound rejected.
        let wraps = build_raw_esp_image(0xFFFF_FFFC, 0, &[(0xFFFF_FFFC, &[0u8; 8])]);
        let err = wrap_esp_image_to_elf(&wraps, None).expect_err("32-bit wraparound");
        assert!(err.contains("wraps past 32-bit"), "{err}");

        // Segment reaching exact u32::MAX + 1 assigns section 1 for entry_addr
        // == u32::MAX.
        let top_img = build_raw_esp_image(0xFFFF_FFFF, 0, &[(0xFFFF_FFFC, &[1, 2, 3, 4])]);
        let top_elf = wrap_esp_image_to_elf(&top_img, None).expect("exact top of 32-bit space");
        let hdr = parse_elf32_header(&top_elf).expect("hdr");
        let shdrs = read_section_headers(&top_elf, &hdr).expect("shdrs");
        let symtab = shdrs
            .iter()
            .find(|s| s.sh_type == SHT_SYMTAB)
            .expect("symtab");
        let syms = section_data(&top_elf, symtab, ".symtab").expect("syms");
        let st_shndx = read_u16_le(syms, 16 + 14).expect("shndx");
        assert_eq!(st_shndx, 1);

        // RTC FAST IRAM and Flash IROM get PF_X and SHF_EXECINSTR.
        let exec_img = build_raw_esp_image(
            0x400D_0000,
            1,
            &[(0x400C_0000, &[0u8; 4]), (0x400D_0000, &[0u8; 4])],
        );
        let exec_elf = wrap_esp_image_to_elf(&exec_img, None).expect("rtc fast + irom");
        let hdr = parse_elf32_header(&exec_elf).expect("hdr");
        let segs = collect_pt_load_segments(&exec_elf, &hdr).expect("segs");
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].flags, PF_R | PF_X);
        assert_eq!(segs[1].flags, PF_R | PF_X);
        let shdrs = read_section_headers(&exec_elf, &hdr).expect("shdrs");
        assert_eq!(shdrs[1].flags, SHF_ALLOC | SHF_EXECINSTR);
        assert_eq!(shdrs[2].flags, SHF_ALLOC | SHF_EXECINSTR);

        // Cross-region segment straddling 0x4000_0000 is rejected.
        let straddle = build_raw_esp_image(0x4000_0000, 0, &[(0x3FFF_FFFC, &[0u8; 8])]);
        let err = wrap_esp_image_to_elf(&straddle, None).expect_err("cross-region");
        assert!(err.contains("crosses"), "{err}");
    }

    #[test]
    fn gcc_gate_rejects_compressed_sections_and_bad_shstrndx() {
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0u8; 4],
        });
        fx.extra.push(FixtureSec {
            name: ".debug_info",
            sh_type: SHT_PROGBITS,
            flags: SHF_COMPRESSED,
            data: vec![0x78, 0x9C, 0x03, 0x00],
        });
        let err = verify_elf_no_gcc_comment(&fx.build()).expect_err("compressed section");
        assert!(err.contains("SHF_COMPRESSED"), "{err}");

        // e_shstrndx == 0 rejected.
        let mut bad_idx = build_synthetic_elf_with_comment(None);
        bad_idx[50..52].copy_from_slice(&0u16.to_le_bytes());
        assert!(verify_elf_no_gcc_comment(&bad_idx).is_err());

        // e_shstrndx pointing to non-SHT_STRTAB section rejected.
        let mut bad_type = build_synthetic_elf_with_comment(Some(b"rustc\0"));
        bad_type[50..52].copy_from_slice(&2u16.to_le_bytes());
        assert!(verify_elf_no_gcc_comment(&bad_type).is_err());
    }

    #[test]
    fn path_home_and_toolchain_executable_hygiene() {
        // Unset or empty PATH must not append trailing ':' (which injects CWD).
        let discovered = vec![PathBuf::from("/opt/xtensa/bin")];
        let joined_none = build_xtensa_child_path_with(None, || discovered.clone()).expect("path");
        let parts_none: Vec<PathBuf> = std::env::split_paths(&joined_none).collect();
        assert_eq!(parts_none, vec![PathBuf::from("/opt/xtensa/bin")]);

        let empty_path = OsString::new();
        let joined_empty =
            build_xtensa_child_path_with(Some(&empty_path), || discovered.clone()).expect("path");
        let parts_empty: Vec<PathBuf> = std::env::split_paths(&joined_empty).collect();
        assert_eq!(parts_empty, vec![PathBuf::from("/opt/xtensa/bin")]);

        // Empty HOME falls back to USERPROFILE.
        assert_eq!(
            resolve_home_dir(Some(OsString::new()), Some(OsString::from("/win/user"))),
            Some(OsString::from("/win/user"))
        );

        // Non-executable stub or wrong-platform .exe on Unix must be rejected.
        let tmp = TestTempDir::new("xtask-gcc-perm");
        let stub = tmp.path().join("xtensa-esp32-elf-gcc");
        fs::write(&stub, b"not executable").expect("write stub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&stub).expect("meta").permissions();
            perms.set_mode(0o644);
            fs::set_permissions(&stub, perms.clone()).expect("chmod");
            assert!(!has_xtensa_gcc(tmp.path()));

            let win_exe = tmp.path().join("xtensa-esp32-elf-gcc.exe");
            create_fake_executable(&win_exe);
            assert!(!has_xtensa_gcc(tmp.path()));

            perms.set_mode(0o755);
            fs::set_permissions(&stub, perms).expect("chmod");
            assert!(has_xtensa_gcc(tmp.path()));
        }
    }

    #[test]
    fn atomic_write_replaces_target_cleanly() {
        let tmp = TestTempDir::new("xtask-atomic-write");
        let out = tmp.path().join("esp32-cam-bootloader.bin");
        write_file_atomic(&out, b"first").expect("write 1");
        assert_eq!(fs::read(&out).expect("read 1"), b"first");
        write_file_atomic(&out, b"second-payload").expect("write 2");
        assert_eq!(fs::read(&out).expect("read 2"), b"second-payload");

        let entries: Vec<_> = fs::read_dir(tmp.path())
            .expect("readdir")
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1, "no leftover temp files");
    }

    #[test]
    fn json_parser_strict_numbers_duplicate_keys_and_hex4() {
        for valid in ["0", "-0", "42", "-123.456", "1e10", "1.5E+2", "-0.25e-3"] {
            assert!(
                parse_json(valid).is_ok(),
                "expected valid JSON number: {valid}"
            );
        }
        for invalid in ["-", "--1", "01", "-01", "1.", "1.2.3", "1e", "1e+", "0+-."] {
            assert!(
                parse_json(invalid).is_err(),
                "expected invalid JSON number: {invalid}"
            );
        }

        // Duplicate object keys resolve last-wins.
        let dup = parse_json(r#"{"k":"first","k":"second"}"#).expect("dup keys");
        assert_eq!(dup.get("k").and_then(JsonValue::as_str), Some("second"));

        // \uXXXX rejects leading '+' or '-' sign.
        assert!(parse_json(r#""\u+041""#).is_err());
        assert!(parse_json(r#""\u-041""#).is_err());
        assert_eq!(
            parse_json(r#""\u0041""#).expect("valid hex4").as_str(),
            Some("A")
        );
    }

    #[test]
    fn segment_slice_rejects_u32_address_wraparound() {
        let data = [0xAAu8; 32];
        let seg = PtLoad {
            index: 0,
            vaddr: 0xFFFF_FFF0,
            memsz: 32,
            flags: PF_R | PF_X,
            data: &data,
        };

        // Exact end of the 32-bit address space [0xFFFF_FFFC..=0xFFFF_FFFF] is
        // valid.
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFC, 4), Some(&data[12..16]));
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFF, 1), Some(&data[15..16]));
        assert_eq!(segment_slice(&seg, 0xFFFF_FFF0, 16), Some(&data[0..16]));

        // Any slice that crosses past u32::MAX must fail closed.
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFD, 4), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFE, 4), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFF, 2), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFF0, 17), None);
        assert_eq!(read_loaded_u32(&[seg], 0xFFFF_FFFD), None);
        assert_eq!(read_loaded_u32(&[seg], 0xFFFF_FFFC), Some(0xAAAA_AAAA));
    }

    /// Builds a minimal ELF32 with explicit `(vaddr, flags, filesz, memsz)`
    /// `PT_LOAD`
    /// program headers (supporting `NOLOAD` segments where `filesz == 0 &&
    /// memsz > 0`).
    fn layout_elf_with_memsz(entry: u32, segs: &[(u32, u32, usize, u32)]) -> Vec<u8> {
        let phnum = segs.len();
        let mut elf = vec![0u8; ELF_EHDR_SIZE + phnum * ELF_PHDR_SIZE];
        let mut seg_offs = Vec::with_capacity(phnum);
        for &(_, _, filesz, _) in segs {
            while !elf.len().is_multiple_of(4) {
                elf.push(0);
            }
            seg_offs.push(elf.len());
            elf.resize(elf.len() + filesz, 0xA5);
        }
        let shstrtab = b"\0.shstrtab\0";
        let shstr_off = elf.len();
        elf.extend_from_slice(shstrtab);
        while !elf.len().is_multiple_of(4) {
            elf.push(0);
        }
        let shoff = elf.len();

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&entry.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&(phnum as u16).to_le_bytes());
        elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&2u16.to_le_bytes());
        elf[50..52].copy_from_slice(&1u16.to_le_bytes());

        for (i, &(vaddr, flags, filesz, memsz)) in segs.iter().enumerate() {
            let ph = ELF_EHDR_SIZE + i * ELF_PHDR_SIZE;
            elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[ph + 4..ph + 8].copy_from_slice(&(seg_offs[i] as u32).to_le_bytes());
            elf[ph + 8..ph + 12].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 12..ph + 16].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 16..ph + 20].copy_from_slice(&(filesz as u32).to_le_bytes());
            elf[ph + 20..ph + 24].copy_from_slice(&memsz.to_le_bytes());
            elf[ph + 24..ph + 28].copy_from_slice(&flags.to_le_bytes());
            elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
        }

        elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(shstr_off as u32).to_le_bytes());
        elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        elf
    }

    #[test]
    fn packer_validates_noload_segments_and_enforces_dram_stack_and_floor_bounds() {
        // Valid IRAM + DRAM data + NOLOAD .bss ending exactly at
        // BOOTLOADER_STACK_BOTTOM
        // (plus a zero-sized dummy PT_LOAD that is ignored).
        let valid_noload = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 64, 64),
                (0x3FFF_0030, PF_R | PF_W, 16, 16),
                (
                    0x3FFF_0040,
                    PF_R | PF_W,
                    0,
                    BOOTLOADER_STACK_BOTTOM - 0x3FFF_0040,
                ),
                (0x3FFF_0030, PF_R | PF_W, 0, 0),
            ],
        );
        let bin = pack_esp_bootloader_bin(&valid_noload).expect("valid NOLOAD .bss must pack");
        // Only the 2 file-backed segments are emitted to the 0xE9 image.
        assert_eq!(bin[1], 2);
        assert!(wrap_esp_image_to_elf(&bin, None).is_ok());

        // NOLOAD .bss crossing BOOTLOADER_STACK_BOTTOM (0x3FFF_5FF0) must fail.
        let noload_stack = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_5FE0, PF_R | PF_W, 0, 0x20),
            ],
        );
        let err = pack_esp_bootloader_bin(&noload_stack).expect_err("NOLOAD in stack must fail");
        assert!(err.contains("outside"), "{err}");

        // File-backed DRAM crossing BOOTLOADER_STACK_BOTTOM must also fail.
        let data_stack = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_5FE8, PF_R | PF_W, 12, 12),
            ],
        );
        let err = pack_esp_bootloader_bin(&data_stack).expect_err("DRAM data in stack must fail");
        assert!(err.contains("outside"), "{err}");

        // NOLOAD .bss or DRAM data below reserved 0x3FFF_0030 floor must fail.
        let noload_below_floor = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_0000, PF_R | PF_W, 0, 0x30),
            ],
        );
        let err =
            pack_esp_bootloader_bin(&noload_below_floor).expect_err("NOLOAD below floor must fail");
        assert!(err.contains("outside"), "{err}");

        let data_below_floor = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_0000, PF_R | PF_W, 16, 16),
            ],
        );
        let err =
            pack_esp_bootloader_bin(&data_below_floor).expect_err("DRAM below floor must fail");
        assert!(err.contains("outside"), "{err}");

        // Unaligned NOLOAD .bss must fail.
        let noload_unaligned = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_0031, PF_R | PF_W, 0, 16),
            ],
        );
        let err =
            pack_esp_bootloader_bin(&noload_unaligned).expect_err("unaligned NOLOAD must fail");
        assert!(err.contains("aligned"), "{err}");

        // NOLOAD .bss overlapping padded file-backed DRAM segment must fail.
        let noload_overlap = layout_elf_with_memsz(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 16, 16),
                (0x3FFF_0030, PF_R | PF_W, 6, 6),
                (0x3FFF_0034, PF_R | PF_W, 0, 16),
            ],
        );
        let err =
            pack_esp_bootloader_bin(&noload_overlap).expect_err("overlapping NOLOAD must fail");
        assert!(err.contains("overlap"), "{err}");

        // ELF with only a NOLOAD PT_LOAD (0 file-backed segments) must fail.
        let only_noload = layout_elf_with_memsz(0x4007_8000, &[(0x3FFF_0030, PF_R | PF_W, 0, 16)]);
        let err = pack_esp_bootloader_bin(&only_noload).expect_err("zero emitted segments");
        assert!(err.contains("Invalid PT_LOAD segment count 0"), "{err}");
    }

    #[test]
    fn bootloader_dram_window_matches_build_rs_linker_script() {
        let build_rs_path = workspace_root()
            .expect("workspace root")
            .join("crates")
            .join("esp32-cam-bootloader")
            .join("build.rs");
        let build_rs = fs::read_to_string(&build_rs_path).expect("read build.rs");
        assert!(build_rs.contains("iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000"));
        assert!(build_rs.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0"));
        assert!(build_rs.contains("_stack_top = 0x3FFF7FF0;"));
        assert!(build_rs.contains("_stack_size = 0x2000;"));
        assert_eq!(BOOTLOADER_IRAM, 0x4007_8000..0x4008_0000);
        assert_eq!(BOOTLOADER_STACK_BOTTOM, 0x3FFF_7FF0 - 0x2000);
        assert_eq!(BOOTLOADER_DRAM, 0x3FFF_0030..(0x3FFF_0030 + 0x5FC0));
        assert_eq!(BOOTLOADER_DRAM.end, BOOTLOADER_STACK_BOTTOM);
    }

    #[cfg(unix)]
    #[test]
    fn cli_handles_non_utf8_os_paths_and_flags_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let non_utf8_flag = OsString::from_vec(vec![b'-', b'-', 0xFF]);
        let err = parse_build_bootloader_args(std::slice::from_ref(&non_utf8_flag))
            .err()
            .expect("non-UTF-8 build-bootloader flag must return Err");
        assert!(err.contains("non-UTF-8"), "{err}");

        let err = run(std::slice::from_ref(&non_utf8_flag))
            .expect_err("non-UTF-8 wrap-esp-image-elf flag must return Err");
        assert!(err.contains("non-UTF-8"), "{err}");

        let err = run(&[
            OsString::from("--input"),
            OsString::from("in.bin"),
            OsString::from("--output"),
            OsString::from("out.elf"),
            OsString::from("--entry"),
            OsString::from_vec(vec![b'0', b'x', 0xFF]),
        ])
        .expect_err("non-UTF-8 --entry must return Err");
        assert!(err.contains("non-UTF-8"), "{err}");

        let tmp = TestTempDir::new("xtask-non-utf8");
        let mut in_os = tmp.path().as_os_str().to_os_string();
        in_os.push("/in-");
        in_os.push(OsString::from_vec(vec![0xFF, b'.', b'b', b'i', b'n']));
        let mut out_os = tmp.path().as_os_str().to_os_string();
        out_os.push("/out-");
        out_os.push(OsString::from_vec(vec![0xFE, b'.', b'e', b'l', b'f']));

        let parsed = parse_build_bootloader_args(&[
            OsString::from("--elf"),
            in_os.clone(),
            OsString::from("--out"),
            out_os.clone(),
        ])
        .expect("parse non-UTF-8 paths")
        .expect("args");
        assert_eq!(parsed.elf_override, Some(PathBuf::from(&in_os)));
        assert_eq!(parsed.out_override, Some(PathBuf::from(&out_os)));

        let img = build_raw_esp_image(0x4007_8000, 1, &[(0x4007_8000, &[0x11, 0x22, 0x33, 0x44])]);
        fs::write(Path::new(&in_os), &img).expect("write non-UTF-8 input");
        run(&[
            OsString::from("--input"),
            in_os.clone(),
            OsString::from("--output"),
            out_os.clone(),
        ])
        .expect("wrap-esp-image-elf must support non-UTF-8 OS paths");
        let wrapped = fs::read(Path::new(&out_os)).expect("read non-UTF-8 output");
        assert_eq!(&wrapped[0..4], b"\x7fELF");

        let missing_err = run_build_bootloader(&[
            OsString::from("--elf"),
            OsString::from_vec(b"/nonexistent/elf-\xff.elf".to_vec()),
        ])
        .expect_err("missing non-UTF-8 prebuilt ELF must fail cleanly");
        assert!(missing_err.contains("prebuilt"), "{missing_err}");
    }

    #[test]
    fn boot_cfg_note_and_partition_offset_validation() {
        let parsed = parse_build_bootloader_args(&[
            OsString::from("--partition-offset"),
            OsString::from("0xD000"),
        ])
        .expect("valid offset")
        .expect("args");
        assert_eq!(parsed.partition_offset, 0xD000);

        assert!(parse_build_bootloader_args(&[
            OsString::from("--partition-offset"),
            OsString::from("0x8500"),
        ])
        .is_err());

        let mut note = [0u8; 16];
        note[0..4].copy_from_slice(&0x4553_5042u32.to_le_bytes());
        note[4..6].copy_from_slice(&0x0000u16.to_le_bytes());
        note[6..10].copy_from_slice(&0x1000u32.to_le_bytes());
        note[10..14].copy_from_slice(&0xD000u32.to_le_bytes());
        note[14] = 1;

        let mut elf = ElfFixture::new(0x4007_8000);
        elf.extra.push(FixtureSec {
            name: ".note.esp_boot_cfg",
            sh_type: 1,
            flags: 0,
            data: note.to_vec(),
        });
        let bytes = elf.build();

        let max_bytes = validate_boot_cfg_note(&bytes, 0xD000).expect("matching note");
        assert_eq!(max_bytes, 0xD000 - 0x1000 - 0x1000);

        let mismatch = validate_boot_cfg_note(&bytes, 0x8000)
            .expect_err("mismatched partition offset must fail");
        assert!(mismatch.contains("0xD000"), "{mismatch}");
    }

    #[test]
    fn nine_chip_cli_and_riscv_start_invariants() {
        assert_eq!(EM_RISCV, 243);
        let chips = [
            ("esp32", 0x0000u16, 28_672usize),
            ("esp32s2", 0x0002, 28_672),
            ("esp32s3", 0x0009, 32_768),
            ("esp32c2", 0x000C, 32_768),
            ("esp32c3", 0x0005, 32_768),
            ("esp32c5", 0x0017, 24_576),
            ("esp32c6", 0x000D, 32_768),
            ("esp32h2", 0x0010, 32_768),
            ("esp32p4", 0x0012, 24_576),
        ];
        for (name, expected_id, expected_max) in chips {
            let parsed = parse_build_bootloader_args(&[
                OsString::from("--chip"),
                OsString::from(name),
                OsString::from("--flash-mode"),
                OsString::from("qio"),
                OsString::from("--flash-freq"),
                OsString::from("80m"),
                OsString::from("--flash-size"),
                OsString::from("16m"),
            ])
            .expect("valid chip args")
            .expect("args");
            assert_eq!(parsed.chip.chip_id(), expected_id);
            assert_eq!(
                0x8000 - parsed.chip.bootloader_flash_offset() as usize,
                expected_max
            );
        }

        // Build a minimal EM_RISCV ELF for esp32c5 (stack_top = 0x4085_C5A0).
        // csrw mie, zero (0x3040_1073)
        // csrci mstatus, 8 (0x3004_7073)
        // lui a0, 0x4085D (0x4085_D537) -> 0x4085_D000
        // addi a0, a0, -0xA60 (0x5A05_0513) -> 0x4085_C5A0
        // mv sp, a0 (0x0005_0113)
        let mut rv_code = Vec::new();
        for insn in [
            0x3040_1073u32,
            0x3004_7073,
            0x4085_C537,
            0x5A05_0513,
            0x0005_0113,
        ] {
            rv_code.extend_from_slice(&insn.to_le_bytes());
        }
        let c5 = ChipTarget::Esp32C5;
        let mut elf = ElfFixture::new(c5.iram_range().start).with_boot_cfg_note(c5, 0x8000, 0);
        elf.segs.push(FixtureSeg {
            vaddr: c5.iram_range().start,
            flags: PF_X | PF_R,
            data: rv_code,
        });
        elf.segs.push(FixtureSeg {
            vaddr: c5.dram_range().start,
            flags: PF_R | PF_W,
            data: vec![0u8; 4],
        });
        let mut bytes = elf.build();
        bytes[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());

        let ev = verify_riscv_start_invariants_in_elf(&bytes, c5.stack_top())
            .expect("valid riscv _start");
        assert!(ev.masked_mie);
        assert!(ev.cleared_mstatus_mie);
        assert_eq!(ev.sp_value, Some(c5.stack_top()));

        let packed = pack_esp_bootloader_bin_for_chip(&bytes, c5, 0, 0x4F).expect("pack EM_RISCV");
        assert_eq!(u16::from_le_bytes([packed[12], packed[13]]), 0x0017);

        // Missing csrw mie, zero must fail.
        let mut bad_elf = ElfFixture::new(c5.iram_range().start).with_boot_cfg_note(c5, 0x8000, 0);
        bad_elf.segs.push(FixtureSeg {
            vaddr: c5.iram_range().start,
            flags: PF_X | PF_R,
            data: 0x0005_0113u32.to_le_bytes().to_vec(),
        });
        bad_elf.segs.push(FixtureSeg {
            vaddr: c5.dram_range().start,
            flags: PF_R | PF_W,
            data: vec![0u8; 4],
        });
        let mut bad_bytes = bad_elf.build();
        bad_bytes[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        assert!(verify_riscv_start_invariants_in_elf(&bad_bytes, c5.stack_top()).is_err());
    }

    #[test]
    fn missing_boot_cfg_note_is_rejected_fail_closed() {
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0u8; 16],
        });
        let missing_elf = fx.build();

        let err = validate_boot_cfg_note(&missing_elf, 0x8000)
            .expect_err("ELF missing .note.esp_boot_cfg must fail closed");
        assert!(err.contains(".note.esp_boot_cfg"), "{err}");

        let chip_err = validate_boot_cfg_note_for_chip(
            &missing_elf,
            0x8000,
            Some(ChipTarget::Esp32.chip_id()),
        )
        .expect_err("chip validation must fail when .note.esp_boot_cfg is absent");
        assert!(chip_err.contains(".note.esp_boot_cfg"), "{chip_err}");

        // End-to-end run_build_bootloader --elf must fail closed without note
        // and succeed once .note.esp_boot_cfg is present.
        let tmp = TestTempDir::new("xtask-boot-cfg-note");
        let (mut code, func_addr, len) = iram_with_function(
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        code.resize(BOOTLOADER_MIN_BYTES, 0);

        let mut no_note_fx = ElfFixture::new(func_addr);
        no_note_fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code,
        });
        no_note_fx.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: vec![0u8; 16],
        });
        no_note_fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: func_addr,
            size: len,
        });
        let no_note_path = tmp.path().join("no-note.elf");
        let out_path = tmp.path().join("out.bin");
        fs::write(&no_note_path, no_note_fx.build()).expect("write no-note elf");
        let run_err = run_build_bootloader(&[
            OsString::from("--elf"),
            no_note_path.into_os_string(),
            OsString::from("--out"),
            out_path.clone().into_os_string(),
        ])
        .expect_err("run_build_bootloader must fail when .note.esp_boot_cfg is missing");
        assert!(run_err.contains(".note.esp_boot_cfg"), "{run_err}");

        let with_note_elf = no_note_fx
            .with_boot_cfg_note(ChipTarget::Esp32, 0x8000, 0)
            .build();
        let with_note_path = tmp.path().join("with-note.elf");
        fs::write(&with_note_path, with_note_elf).expect("write with-note elf");
        run_build_bootloader(&[
            OsString::from("--elf"),
            with_note_path.into_os_string(),
            OsString::from("--out"),
            out_path.clone().into_os_string(),
        ])
        .expect("run_build_bootloader must accept valid .note.esp_boot_cfg");
        assert!(out_path.exists());
    }

    #[test]
    fn cli_features_parsing_and_build_command() {
        // Default features when none provided: log-none,<chip>
        let default_cmd =
            bootloader_build_command_for_chip(Path::new("."), ChipTarget::Esp32C3, &[])
                .expect("default command");
        let default_args: Vec<String> = default_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let feat_idx = default_args
            .iter()
            .position(|a| a == "--features")
            .expect("--features flag");
        assert_eq!(default_args[feat_idx + 1], "log-none,esp32c3");

        // Extra non-log features keep log-none prefix.
        let parsed_profile = parse_build_bootloader_args_with_env(
            &[
                OsString::from("--chip"),
                OsString::from("esp32s3"),
                OsString::from("--features"),
                OsString::from("profile-secboot-v2"),
            ],
            None,
        )
        .expect("parse profile feature")
        .expect("args");
        assert_eq!(parsed_profile.extra_features, vec!["profile-secboot-v2"]);
        let prof_cmd = bootloader_build_command_for_chip(
            Path::new("."),
            parsed_profile.chip,
            &parsed_profile.extra_features,
        )
        .expect("profile build cmd");
        let prof_args: Vec<String> = prof_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let prof_idx = prof_args
            .iter()
            .position(|a| a == "--features")
            .expect("--features");
        assert_eq!(
            prof_args[prof_idx + 1],
            "log-none,esp32s3,profile-secboot-v2"
        );

        // Invalid --features inputs fail closed.
        for bad in [
            "",
            ",",
            "log-info,",
            ",log-info",
            "log info",
            "log-info;rm",
            "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q",
        ] {
            assert!(
                parse_build_bootloader_args_with_env(
                    &[OsString::from("--features"), OsString::from(bad)],
                    None,
                )
                .is_err(),
                "expected invalid --features '{bad}' to fail"
            );
        }
    }

    #[test]
    fn cli_part_offset_and_env_propagation() {
        // Extra features including log-* drop log-none prefix; decimal offset.
        let parsed_log = parse_build_bootloader_args_with_env(
            &[
                OsString::from("--chip"),
                OsString::from("esp32c6"),
                OsString::from("--features"),
                OsString::from("log-info,profile-flash-enc"),
                OsString::from("--part-offset"),
                OsString::from("53248"),
            ],
            None,
        )
        .expect("parse log + profile + decimal part-offset")
        .expect("args");
        assert_eq!(parsed_log.partition_offset, 0xD000);
        let log_cmd = prepare_bootloader_build_cmd(
            parsed_log.chip,
            parsed_log.partition_offset,
            &parsed_log.extra_features,
        )
        .expect("prepare build cmd");
        let log_args: Vec<String> = log_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let log_idx = log_args
            .iter()
            .position(|a| a == "--features")
            .expect("--features");
        assert_eq!(log_args[log_idx + 1], "esp32c6,log-info,profile-flash-enc");
        assert!(log_cmd.get_envs().any(|(k, v)| {
            k == "ESP_BOOT_PART_OFFSET" && v == Some(std::ffi::OsStr::new("0xD000"))
        }));

        // ESP_BOOT_PART_OFFSET env fallback (hex/decimal) and CLI precedence.
        let env_hex = OsString::from("0xE000");
        let from_env = parse_build_bootloader_args_with_env(&[], Some(&env_hex))
            .expect("env hex")
            .expect("args");
        assert_eq!(from_env.partition_offset, 0xE000);

        let env_dec = OsString::from("57344");
        let from_env_dec = parse_build_bootloader_args_with_env(&[], Some(&env_dec))
            .expect("env dec")
            .expect("args");
        assert_eq!(from_env_dec.partition_offset, 0xE000);

        let cli_wins = parse_build_bootloader_args_with_env(
            &[OsString::from("--part-offset"), OsString::from("0x9000")],
            Some(&OsString::from("invalid")),
        )
        .expect("cli overrides env")
        .expect("args");
        assert_eq!(cli_wins.partition_offset, 0x9000);

        assert!(
            parse_build_bootloader_args_with_env(&[], Some(&OsString::from("0x8500"))).is_err()
        );
    }

    fn build_riscv_start_elf(chip: ChipTarget, code: &[u8]) -> Vec<u8> {
        let mut elf = ElfFixture::new(chip.iram_range().start).with_boot_cfg_note(chip, 0x8000, 0);
        elf.segs.push(FixtureSeg {
            vaddr: chip.iram_range().start,
            flags: PF_X | PF_R,
            data: code.to_vec(),
        });
        elf.segs.push(FixtureSeg {
            vaddr: chip.dram_range().start,
            flags: PF_R | PF_W,
            data: vec![0u8; 4],
        });
        let mut bytes = elf.build();
        bytes[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        bytes
    }

    #[test]
    fn riscv_start_decoder_handles_auipc_lw_clui_and_caddi16sp() {
        let c5 = ChipTarget::Esp32C5;
        let target_sp = c5.stack_top(); // 0x4085_C5A0

        // 1. auipc a0, 0x12 (at pc = 0x4084_ABA8 -> 0x4085_CBA8)
        //    addi sp, a0, -0x608 (0x9F85_0113 -> 0x4085_C5A0)
        let mut auipc_addi = Vec::new();
        for insn in [0x3040_1073u32, 0x3004_7073, 0x0001_2517, 0x9F85_0113] {
            auipc_addi.extend_from_slice(&insn.to_le_bytes());
        }
        let ev_auipc = verify_riscv_start_invariants_in_elf(
            &build_riscv_start_elf(c5, &auipc_addi),
            target_sp,
        )
        .expect("auipc + addi must resolve sp");
        assert_eq!(ev_auipc.sp_value, Some(target_sp));

        // 2. auipc t0, 0 (pc = 0x4084_ABA8) + lw sp, 8(t0) -> literal at +16.
        let mut auipc_lw = Vec::new();
        for word in [
            0x3040_1073u32,
            0x3004_7073,
            0x0000_0297,
            0x0082_A103,
            target_sp,
        ] {
            auipc_lw.extend_from_slice(&word.to_le_bytes());
        }
        let ev_lw =
            verify_riscv_start_invariants_in_elf(&build_riscv_start_elf(c5, &auipc_lw), target_sp)
                .expect("auipc + lw literal pool must resolve sp");
        assert_eq!(ev_lw.sp_value, Some(target_sp));

        // 3a. c.lui a0, 0x1E (0x6579 -> 0x0001_E000) + addi sp, a0, 0x5A0.
        let mut clui_pos = Vec::new();
        clui_pos.extend_from_slice(&0x3040_1073u32.to_le_bytes());
        clui_pos.extend_from_slice(&0x3004_7073u32.to_le_bytes());
        clui_pos.extend_from_slice(&0x6579u16.to_le_bytes());
        clui_pos.extend_from_slice(&0x5A05_0113u32.to_le_bytes());
        let ev_clui_pos = verify_riscv_start_invariants_in_elf(
            &build_riscv_start_elf(c5, &clui_pos),
            0x0001_E5A0,
        )
        .expect("positive c.lui + addi must resolve sp");
        assert_eq!(ev_clui_pos.sp_value, Some(0x0001_E5A0));

        // 3b. negative c.lui a0, -1 (0x757D -> 0xFFFF_F000) + addi sp, a0.
        let mut clui_neg = Vec::new();
        clui_neg.extend_from_slice(&0x3040_1073u32.to_le_bytes());
        clui_neg.extend_from_slice(&0x3004_7073u32.to_le_bytes());
        clui_neg.extend_from_slice(&0x757Du16.to_le_bytes());
        clui_neg.extend_from_slice(&0x5A05_0113u32.to_le_bytes());
        let ev_clui_neg = verify_riscv_start_invariants_in_elf(
            &build_riscv_start_elf(c5, &clui_neg),
            0xFFFF_F5A0,
        )
        .expect("negative c.lui + addi must resolve sp");
        assert_eq!(ev_clui_neg.sp_value, Some(0xFFFF_F5A0));

        // 4a. negative c.addi16sp sp, -64 (0x7139) from 0x4085_C5E0 -> target.
        let mut addi16_neg = Vec::new();
        for insn in [0x3040_1073u32, 0x3004_7073, 0x4085_C137, 0x5E01_0113] {
            addi16_neg.extend_from_slice(&insn.to_le_bytes());
        }
        addi16_neg.extend_from_slice(&0x7139u16.to_le_bytes());
        let ev_addi16_neg = verify_riscv_start_invariants_in_elf(
            &build_riscv_start_elf(c5, &addi16_neg),
            target_sp,
        )
        .expect("negative c.addi16sp must adjust sp");
        assert_eq!(ev_addi16_neg.sp_value, Some(target_sp));

        // 4b. positive c.addi16sp sp, +304 (0x6155) + c.addi16sp sp, +192 (0x6129)
        //     from 0x4085_C3B0 -> 0x4085_C5A0 (exercises bits b8, b7, b6, b5, b4)
        let mut addi16_pos = Vec::new();
        for insn in [0x3040_1073u32, 0x3004_7073, 0x4085_C137, 0x3B01_0113] {
            addi16_pos.extend_from_slice(&insn.to_le_bytes());
        }
        addi16_pos.extend_from_slice(&0x6155u16.to_le_bytes());
        addi16_pos.extend_from_slice(&0x6129u16.to_le_bytes());
        let ev_addi16_pos = verify_riscv_start_invariants_in_elf(
            &build_riscv_start_elf(c5, &addi16_pos),
            target_sp,
        )
        .expect("positive c.addi16sp must adjust sp");
        assert_eq!(ev_addi16_pos.sp_value, Some(target_sp));
    }
}
