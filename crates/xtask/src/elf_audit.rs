//! Pure-Rust ESP32 ELF32 and firmware `.bin` layout & hot-symbol auditor.
//!
//! Parses `EM_XTENSA` ELF32 section headers and `.symtab`/`.strtab` directly
//! in pure Rust (zero external `readelf` or `size` subprocesses) to compare
//! baseline vs. candidate `.bin`, static DRAM, IRAM, `.text`, `.rodata`/DROM,
//! and exact byte deltas + `mod 32` SPI0 cache-line phase for hot symbols.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json_lite::{parse_json, to_json_pretty, JsonValue};

/// Locked Wave 11 (`811220d`) immutable `.bin` size ceiling in bytes.
pub const WAVE11_MAX_BIN_BYTES: u64 = 1_178_032;
/// Locked Wave 11 (`811220d`) immutable static DRAM ceiling in bytes.
pub const WAVE11_MAX_STATIC_DRAM_BYTES: u64 = 262_136;
/// Locked Wave 11 (`811220d`) immutable IRAM ceiling in bytes.
pub const WAVE11_MAX_IRAM_BYTES: u64 = 50_856;
/// Wave 11 reference address for `StaMacCore::handle_tx_done_action`.
pub const FLOOR_TX_DONE_ADDR: u32 = 0x4015_5930;
/// Wave 11 reference address for `StaMacCore::poll_tick`.
pub const FLOOR_POLL_TICK_ADDR: u32 = 0x4015_DA28;

const ELF_EHDR_LEN: usize = 52;
const ELF_SHDR_LEN: usize = 40;
const ELF_SYM_LEN: usize = 16;
const ELFCLASS32: u8 = 1;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const STT_FUNC: u8 = 2;
const MAX_ELF_BYTES: usize = 128 * 1024 * 1024;
const MAX_SECTIONS: usize = 1024;
const MAX_SYMBOLS: usize = 131_072;
const MAX_CSTR_LEN: usize = 4096;
const MAX_CLI_ARGS: usize = 64;

/// Canonical tracked hot symbols across Wi-Fi MAC, networking, crypto, and PHY.
pub const CANONICAL_HOT_SYMBOLS: [&str; 10] = [
    "LmacHal::reload_rx_dma_ring",
    "poll_net_burst",
    "poll_net_device",
    "StaMacCore::handle_tx_done_action",
    "StaMacCore::poll_tick",
    "Aes128Key2x::encrypt_rounds",
    "esp_hal_start_app_core",
    "bb_init",
    "register_chipv7_phy",
    "ram_rfcal_pwrctrl",
];

/// Extracted ELF32 function symbol location and SPI0 cache-line phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSymbolInfo {
    /// Logical symbol label (canonical name or raw ELF symbol name).
    pub label: String,
    /// Raw symbol name from `.strtab`.
    pub raw_name: String,
    /// Virtual address (`st_value`).
    pub address: u32,
    /// Function size in bytes (`st_size`).
    pub size_bytes: u32,
    /// SPI0 32-byte cache-line phase (`address % 32`).
    pub mod32: u32,
}

/// Extracted ELF32 + optional `.bin` memory footprint summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFootprint {
    /// Packaged `.bin` size in bytes, if a `.bin` path was provided.
    pub packaged_bin_bytes: Option<u64>,
    /// Static DRAM sum (`.data`, `.data.wifi`, `.bss`, `.noinit`, `.stack`,
    /// `.dram2_uninit`).
    pub static_dram_bytes: u64,
    /// IRAM sum (`.vectors`, `.rwtext.checked`, `.rwtext`, `.rwtext.wifi`).
    pub iram_bytes: u64,
    /// Flash `.text` size in bytes.
    pub flash_text_bytes: u64,
    /// Flash `.rodata` size in bytes.
    pub flash_rodata_bytes: u64,
    /// Flash DROM sum (`.flash.appdesc` + `.rodata`).
    pub flash_drom_bytes: u64,
    /// Individual parsed section sizes keyed by section name.
    pub sections: BTreeMap<String, u64>,
    /// Matched canonical hot symbols keyed by canonical label.
    pub canonical_symbols: BTreeMap<String, ElfSymbolInfo>,
    /// All function symbols matching key families (`LmacHal`, `poll_net_*`,
    /// `StaMacCore`, `Aes128Key2x`, `esp_hal_start_app_core`, `libphy`).
    pub family_symbols: BTreeMap<String, ElfSymbolInfo>,
}

/// Comparison delta for one tracked symbol between baseline and candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolDelta {
    /// Canonical or raw symbol name.
    pub label: String,
    /// Baseline address, if present.
    pub baseline_addr: Option<u32>,
    /// Candidate address, if present.
    pub candidate_addr: Option<u32>,
    /// Baseline size in bytes, if present.
    pub baseline_size: Option<u32>,
    /// Candidate size in bytes, if present.
    pub candidate_size: Option<u32>,
    /// Baseline `address % 32`, if present.
    pub baseline_mod32: Option<u32>,
    /// Candidate `address % 32`, if present.
    pub candidate_mod32: Option<u32>,
    /// Signed byte delta (`candidate_addr - baseline_addr`), if both present.
    pub addr_delta_bytes: Option<i64>,
    /// Signed size delta (`candidate_size - baseline_size`), if both present.
    pub size_delta_bytes: Option<i64>,
    /// `true` when `baseline_mod32 != candidate_mod32` or a symbol is missing.
    pub phase_changed: bool,
}

/// Comparison delta for one footprint counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizeDelta {
    /// Footprint metric name.
    pub metric: String,
    /// Baseline byte count.
    pub baseline_bytes: u64,
    /// Candidate byte count.
    pub candidate_bytes: u64,
    /// Signed delta (`candidate - baseline`).
    pub delta_bytes: i64,
}

/// Full ELF and binary comparison report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfAuditReport {
    /// Footprint size deltas.
    pub size_deltas: Vec<SizeDelta>,
    /// Per-symbol address, size, and `mod 32` phase deltas.
    pub symbol_deltas: Vec<SymbolDelta>,
    /// Sum of `|Δ handle_tx_done_action| + |Δ poll_tick|` (floor metric).
    pub hot_symbol_shift_bytes: u64,
    /// Sum of `|addr_delta_bytes|` across all compared symbols.
    pub total_tracked_shift_bytes: u64,
    /// Number of tracked symbols whose `mod 32` phase changed or went missing.
    pub cache_phase_shifts: usize,
    /// Wave 11 ceiling violations (empty when within limits).
    pub floor_violations: Vec<String>,
}

fn ensure(condition: bool, err: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "ELF u16 offset overflow".to_string())?;
    ensure(end <= bytes.len(), "Truncated ELF u16 field")?;
    let b0 = bytes
        .get(off)
        .copied()
        .ok_or_else(|| "OOB u16".to_string())?;
    let b1 = bytes
        .get(off + 1)
        .copied()
        .ok_or_else(|| "OOB u16".to_string())?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "ELF u32 offset overflow".to_string())?;
    ensure(end <= bytes.len(), "Truncated ELF u32 field")?;
    let b0 = bytes
        .get(off)
        .copied()
        .ok_or_else(|| "OOB u32".to_string())?;
    let b1 = bytes
        .get(off + 1)
        .copied()
        .ok_or_else(|| "OOB u32".to_string())?;
    let b2 = bytes
        .get(off + 2)
        .copied()
        .ok_or_else(|| "OOB u32".to_string())?;
    let b3 = bytes
        .get(off + 3)
        .copied()
        .ok_or_else(|| "OOB u32".to_string())?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&str, String> {
    ensure(!table.is_empty(), "ELF string table is empty")?;
    ensure(offset < table.len(), "ELF string table offset out of range")?;
    let tail = table
        .get(offset..)
        .ok_or_else(|| "ELF string slice OOB".to_string())?;
    let mut nul_pos = None;
    let limit = tail.len().min(MAX_CSTR_LEN);
    for idx in 0..MAX_CSTR_LEN {
        if idx >= limit {
            break;
        }
        if tail.get(idx).copied() == Some(0) {
            nul_pos = Some(idx);
            break;
        }
    }
    let end = nul_pos.ok_or_else(|| "Unterminated ELF string entry".to_string())?;
    let raw = tail
        .get(..end)
        .ok_or_else(|| "ELF string end OOB".to_string())?;
    std::str::from_utf8(raw).map_err(|e| format!("Invalid UTF-8 in ELF string: {e}"))
}

#[derive(Debug, Clone)]
struct SectionMeta {
    name: String,
    sh_type: u32,
    sh_offset: usize,
    sh_size: usize,
    sh_link: usize,
    sh_entsize: usize,
}

#[derive(Debug, Clone, Copy)]
struct RawSectionHdr {
    sh_name: usize,
    sh_type: u32,
    sh_offset: usize,
    sh_size: usize,
    sh_link: usize,
    sh_entsize: usize,
}

fn parse_elf32_shdr_table(elf: &[u8]) -> Result<(Vec<RawSectionHdr>, usize), String> {
    ensure(elf.len() >= ELF_EHDR_LEN, "ELF file shorter than 52 bytes")?;
    ensure(elf.len() <= MAX_ELF_BYTES, "ELF file exceeds 128 MiB limit")?;
    ensure(
        elf.get(0..4) == Some(b"\x7fELF"),
        "Invalid ELF magic header",
    )?;
    ensure(
        elf.get(4) == Some(&ELFCLASS32),
        "Expected 32-bit ELFCLASS32",
    )?;
    ensure(
        elf.get(5) == Some(&ELFDATA2LSB),
        "Expected little-endian ELFDATA2LSB",
    )?;
    ensure(elf.get(6) == Some(&EV_CURRENT), "Unsupported ELF version")?;

    let shoff = read_u32_le(elf, 32)? as usize;
    let shentsize = usize::from(read_u16_le(elf, 46)?);
    let shnum = usize::from(read_u16_le(elf, 48)?);
    let shstrndx = usize::from(read_u16_le(elf, 50)?);

    ensure(shnum > 0 && shnum <= MAX_SECTIONS, "Invalid ELF shnum")?;
    ensure(shentsize >= ELF_SHDR_LEN, "Invalid ELF shentsize")?;
    ensure(shstrndx < shnum, "ELF e_shstrndx out of range")?;

    let mut raw_hdrs = Vec::with_capacity(shnum);
    for idx in 0..MAX_SECTIONS {
        if idx >= shnum {
            break;
        }
        let base = shoff
            .checked_add(idx * shentsize)
            .ok_or_else(|| "Section header offset overflow".to_string())?;
        raw_hdrs.push(RawSectionHdr {
            sh_name: read_u32_le(elf, base)? as usize,
            sh_type: read_u32_le(elf, base + 4)?,
            sh_offset: read_u32_le(elf, base + 16)? as usize,
            sh_size: read_u32_le(elf, base + 20)? as usize,
            sh_link: read_u32_le(elf, base + 24)? as usize,
            sh_entsize: read_u32_le(elf, base + 36)? as usize,
        });
    }
    ensure(raw_hdrs.len() == shnum, "Section table loop incomplete")?;
    Ok((raw_hdrs, shstrndx))
}

fn section_bytes(elf: &[u8], offset: usize, size: usize) -> Result<&[u8], String> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| "ELF section slice overflow".to_string())?;
    ensure(end <= elf.len(), "ELF section range exceeds file length")?;
    elf.get(offset..end)
        .ok_or_else(|| "ELF section slice OOB".to_string())
}

fn resolve_sections(elf: &[u8]) -> Result<Vec<SectionMeta>, String> {
    let (raw_hdrs, shstrndx) = parse_elf32_shdr_table(elf)?;
    let shstr_hdr = raw_hdrs
        .get(shstrndx)
        .ok_or_else(|| "Missing .shstrtab header".to_string())?;
    ensure(
        shstr_hdr.sh_type == SHT_STRTAB,
        ".shstrtab does not have SHT_STRTAB type",
    )?;
    let shstrtab = section_bytes(elf, shstr_hdr.sh_offset, shstr_hdr.sh_size)?;
    let mut out = Vec::with_capacity(raw_hdrs.len());
    for hdr in &raw_hdrs {
        let name = read_cstr(shstrtab, hdr.sh_name)?.to_string();
        out.push(SectionMeta {
            name,
            sh_type: hdr.sh_type,
            sh_offset: hdr.sh_offset,
            sh_size: hdr.sh_size,
            sh_link: hdr.sh_link,
            sh_entsize: hdr.sh_entsize,
        });
    }
    ensure(out.len() == raw_hdrs.len(), "Section resolution incomplete")?;
    Ok(out)
}

/// Returns `true` if a raw ELF symbol matches a Rust mangled or plain method
/// segment (`<len><ident>` or `::<ident>` or exact `<ident>`).
#[must_use]
fn matches_ident_segment(raw: &str, ident: &str) -> bool {
    if raw == ident {
        return true;
    }
    let len_prefixed = format!("{}{ident}", ident.len());
    if raw.contains(&len_prefixed) {
        return true;
    }
    let scoped = format!("::{ident}");
    raw.ends_with(&scoped)
}

/// Maps a raw ELF symbol name to one of the 10 canonical hot-symbol labels.
#[must_use]
pub fn classify_canonical_symbol(raw_name: &str) -> Option<&'static str> {
    match raw_name {
        "esp_hal_start_app_core" => return Some("esp_hal_start_app_core"),
        "bb_init" => return Some("bb_init"),
        "register_chipv7_phy" => return Some("register_chipv7_phy"),
        "ram_rfcal_pwrctrl" => return Some("ram_rfcal_pwrctrl"),
        _ => {}
    }
    if raw_name.contains("LmacHal") && matches_ident_segment(raw_name, "reload_rx_dma_ring") {
        return Some("LmacHal::reload_rx_dma_ring");
    }
    if matches_ident_segment(raw_name, "poll_net_burst") {
        return Some("poll_net_burst");
    }
    if matches_ident_segment(raw_name, "poll_net_device") {
        return Some("poll_net_device");
    }
    if raw_name.contains("StaMacCore") && matches_ident_segment(raw_name, "handle_tx_done_action") {
        return Some("StaMacCore::handle_tx_done_action");
    }
    if raw_name.contains("StaMacCore") && matches_ident_segment(raw_name, "poll_tick") {
        return Some("StaMacCore::poll_tick");
    }
    if raw_name.contains("Aes128Key2x") && matches_ident_segment(raw_name, "encrypt_rounds") {
        return Some("Aes128Key2x::encrypt_rounds");
    }
    None
}

/// Returns `true` if a symbol belongs to any audited hot symbol family.
#[must_use]
pub fn is_key_family_symbol(raw_name: &str) -> bool {
    classify_canonical_symbol(raw_name).is_some()
        || raw_name.contains("LmacHal")
        || raw_name.contains("poll_net_")
        || raw_name.contains("StaMacCore")
        || raw_name.contains("Aes128Key2x")
}

type SymbolMap = BTreeMap<String, ElfSymbolInfo>;

fn parse_symtab_entries(
    elf: &[u8],
    sections: &[SectionMeta],
) -> Result<(SymbolMap, SymbolMap), String> {
    ensure(!sections.is_empty(), "ELF contains no sections")?;
    let symtab = sections
        .iter()
        .find(|sec| sec.sh_type == SHT_SYMTAB)
        .ok_or_else(|| "ELF contains no .symtab section (stripped)".to_string())?;
    let strtab = sections
        .get(symtab.sh_link)
        .ok_or_else(|| "Invalid .symtab sh_link index".to_string())?;
    ensure(
        strtab.sh_type == SHT_STRTAB,
        ".symtab link target is not SHT_STRTAB",
    )?;
    let syms = section_bytes(elf, symtab.sh_offset, symtab.sh_size)?;
    let strs = section_bytes(elf, strtab.sh_offset, strtab.sh_size)?;
    let entsize = if symtab.sh_entsize == 0 {
        ELF_SYM_LEN
    } else {
        symtab.sh_entsize
    };
    ensure(entsize >= ELF_SYM_LEN, ".symtab sh_entsize < 16")?;
    ensure(
        syms.len() % entsize == 0,
        ".symtab size not divisible by sh_entsize",
    )?;
    let count = syms.len() / entsize;
    ensure(count <= MAX_SYMBOLS, ".symtab exceeds maximum symbol bound")?;

    let mut canonical = BTreeMap::new();
    let mut family = BTreeMap::new();
    for idx in 0..MAX_SYMBOLS {
        if idx >= count {
            break;
        }
        record_symbol_entry(syms, strs, idx * entsize, &mut canonical, &mut family)?;
    }
    Ok((canonical, family))
}

fn record_symbol_entry(
    syms: &[u8],
    strs: &[u8],
    base: usize,
    canonical: &mut BTreeMap<String, ElfSymbolInfo>,
    family: &mut BTreeMap<String, ElfSymbolInfo>,
) -> Result<(), String> {
    ensure(base + ELF_SYM_LEN <= syms.len(), "Truncated .symtab entry")?;
    ensure(!strs.is_empty(), ".strtab is empty")?;
    let st_info = syms
        .get(base + 12)
        .copied()
        .ok_or_else(|| "Missing st_info byte".to_string())?;
    let st_shndx = read_u16_le(syms, base + 14)?;
    if (st_info & 0x0F) != STT_FUNC || st_shndx == 0 {
        return Ok(());
    }
    let st_name = read_u32_le(syms, base)? as usize;
    let address = read_u32_le(syms, base + 4)?;
    let size_bytes = read_u32_le(syms, base + 8)?;
    let raw_name = read_cstr(strs, st_name)?;
    if let Some(canon_label) = classify_canonical_symbol(raw_name) {
        let info = ElfSymbolInfo {
            label: canon_label.to_string(),
            raw_name: raw_name.to_string(),
            address,
            size_bytes,
            mod32: address % 32,
        };
        let _prev = canonical.insert(canon_label.to_string(), info);
    }
    if is_key_family_symbol(raw_name) {
        let info = ElfSymbolInfo {
            label: raw_name.to_string(),
            raw_name: raw_name.to_string(),
            address,
            size_bytes,
            mod32: address % 32,
        };
        let _prev = family.insert(raw_name.to_string(), info);
    }
    Ok(())
}

fn section_size(sections: &BTreeMap<String, u64>, name: &str) -> u64 {
    sections.get(name).copied().unwrap_or(0)
}

/// Parses an ESP32 ELF32 binary in memory and computes exact section totals and
/// tracked hot-symbol addresses.
///
/// # Errors
/// Returns an error if the ELF header, section table, or `.symtab` is invalid.
pub fn inspect_elf_bytes(
    elf_bytes: &[u8],
    packaged_bin_bytes: Option<u64>,
) -> Result<ElfFootprint, String> {
    ensure(!elf_bytes.is_empty(), "ELF byte buffer is empty")?;
    let section_list = resolve_sections(elf_bytes)?;
    let (canonical_symbols, family_symbols) = parse_symtab_entries(elf_bytes, &section_list)?;

    let mut sections = BTreeMap::new();
    for sec in &section_list {
        if sec.name.starts_with('.') {
            let size_u64 =
                u64::try_from(sec.sh_size).map_err(|_| "Section size overflow".to_string())?;
            let _prev = sections.insert(sec.name.clone(), size_u64);
        }
    }
    ensure(!sections.is_empty(), "ELF has no named dot sections")?;

    let static_dram_bytes = section_size(&sections, ".data")
        + section_size(&sections, ".data.wifi")
        + section_size(&sections, ".bss")
        + section_size(&sections, ".noinit")
        + section_size(&sections, ".stack")
        + section_size(&sections, ".dram2_uninit");
    let iram_bytes = section_size(&sections, ".vectors")
        + section_size(&sections, ".rwtext.checked")
        + section_size(&sections, ".rwtext")
        + section_size(&sections, ".rwtext.wifi");
    let flash_text_bytes = section_size(&sections, ".text") + section_size(&sections, ".text.app");
    let flash_rodata_bytes = section_size(&sections, ".rodata");
    let appdesc_bytes = sections.get(".flash.appdesc").copied().unwrap_or(256);
    let flash_drom_bytes = appdesc_bytes + flash_rodata_bytes;

    Ok(ElfFootprint {
        packaged_bin_bytes,
        static_dram_bytes,
        iram_bytes,
        flash_text_bytes,
        flash_rodata_bytes,
        flash_drom_bytes,
        sections,
        canonical_symbols,
        family_symbols,
    })
}

/// Reads an ELF file (and optional `.bin` image) from disk and inspects it.
///
/// # Errors
/// Returns an error if reading either file fails or the ELF is malformed.
pub fn inspect_elf_file(elf_path: &Path, bin_path: Option<&Path>) -> Result<ElfFootprint, String> {
    ensure(
        elf_path.is_file(),
        "ELF path does not exist or is not a file",
    )?;
    let elf_bytes = fs::read(elf_path)
        .map_err(|e| format!("Failed to read ELF '{}': {e}", elf_path.display()))?;
    let bin_size = match bin_path {
        Some(path) => {
            ensure(path.is_file(), "BIN path does not exist or is not a file")?;
            let meta = fs::metadata(path)
                .map_err(|e| format!("Failed to stat BIN '{}': {e}", path.display()))?;
            Some(meta.len())
        }
        None => None,
    };
    inspect_elf_bytes(&elf_bytes, bin_size)
}

fn parse_hex_u32(raw: &str) -> Result<u32, String> {
    ensure(!raw.is_empty(), "Empty hex address string")?;
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    ensure(!trimmed.is_empty(), "Hex address missing digits")?;
    u32::from_str_radix(trimmed, 16).map_err(|_| format!("Invalid hex address '{raw}'"))
}

fn floor_dim_u64(floor: &JsonValue, metric: &str) -> Option<u64> {
    let val = floor
        .field("dimensions")?
        .field("footprint_layout")?
        .field(metric)?
        .field("value")?;
    if let Some(i) = val.as_i64() {
        return u64::try_from(i).ok();
    }
    let flt = val.as_f64()?;
    if !flt.is_finite() || flt < 0.0 {
        return None;
    }
    format!("{:.0}", flt.round()).parse::<u64>().ok()
}

/// Loads a synthetic baseline [`ElfFootprint`] from a silicon floor JSON file.
///
/// # Errors
/// Returns an error if the JSON file cannot be read or lacks required fields.
pub fn load_footprint_from_floor_json(floor_path: &Path) -> Result<ElfFootprint, String> {
    ensure(floor_path.is_file(), "Floor JSON path does not exist")?;
    let raw = fs::read_to_string(floor_path)
        .map_err(|e| format!("Failed to read floor JSON '{}': {e}", floor_path.display()))?;
    let doc = parse_json(&raw)?;
    let mut canonical_symbols = BTreeMap::new();
    if let Some(hot_obj) = doc
        .field("metadata")
        .and_then(|m| m.field("elf_hot_symbols"))
        .and_then(JsonValue::as_object)
    {
        for (name, spec) in hot_obj {
            let addr_str = spec
                .field_str("address")
                .ok_or_else(|| format!("Floor symbol '{name}' missing address"))?;
            let address = parse_hex_u32(addr_str)?;
            let size_i64 = spec.field_i64("size_bytes").unwrap_or(0);
            let size_bytes = u32::try_from(size_i64).unwrap_or(0);
            let _prev = canonical_symbols.insert(
                name.clone(),
                ElfSymbolInfo {
                    label: name.clone(),
                    raw_name: name.clone(),
                    address,
                    size_bytes,
                    mod32: address % 32,
                },
            );
        }
    }
    ensure(
        !canonical_symbols.is_empty(),
        "Floor JSON contains no metadata.elf_hot_symbols entries",
    )?;
    let flash_drom = floor_dim_u64(&doc, "flash_drom_bytes").unwrap_or(0);
    Ok(ElfFootprint {
        packaged_bin_bytes: floor_dim_u64(&doc, "packaged_bin_bytes"),
        static_dram_bytes: floor_dim_u64(&doc, "static_dram_bytes").unwrap_or(0),
        iram_bytes: floor_dim_u64(&doc, "iram_bytes").unwrap_or(0),
        flash_text_bytes: floor_dim_u64(&doc, "flash_text_bytes").unwrap_or(0),
        flash_rodata_bytes: flash_drom.saturating_sub(256),
        flash_drom_bytes: flash_drom,
        sections: BTreeMap::new(),
        canonical_symbols,
        family_symbols: BTreeMap::new(),
    })
}

fn signed_delta(cand: u64, base: u64) -> Result<i64, String> {
    let cand_i = i64::try_from(cand).map_err(|_| "Candidate size exceeds i64".to_string())?;
    let base_i = i64::try_from(base).map_err(|_| "Baseline size exceeds i64".to_string())?;
    ensure(cand_i >= 0 && base_i >= 0, "Negative byte size")?;
    Ok(cand_i - base_i)
}

fn build_size_deltas(
    baseline: &ElfFootprint,
    candidate: &ElfFootprint,
) -> Result<Vec<SizeDelta>, String> {
    let mut deltas = Vec::with_capacity(6);
    if let (Some(base_bin), Some(cand_bin)) =
        (baseline.packaged_bin_bytes, candidate.packaged_bin_bytes)
    {
        deltas.push(SizeDelta {
            metric: "packaged_bin_bytes".to_string(),
            baseline_bytes: base_bin,
            candidate_bytes: cand_bin,
            delta_bytes: signed_delta(cand_bin, base_bin)?,
        });
    }
    let pairs: [(&str, u64, u64); 5] = [
        (
            "static_dram_bytes",
            baseline.static_dram_bytes,
            candidate.static_dram_bytes,
        ),
        ("iram_bytes", baseline.iram_bytes, candidate.iram_bytes),
        (
            "flash_text_bytes",
            baseline.flash_text_bytes,
            candidate.flash_text_bytes,
        ),
        (
            "flash_rodata_bytes",
            baseline.flash_rodata_bytes,
            candidate.flash_rodata_bytes,
        ),
        (
            "flash_drom_bytes",
            baseline.flash_drom_bytes,
            candidate.flash_drom_bytes,
        ),
    ];
    for (metric, base_v, cand_v) in pairs {
        deltas.push(SizeDelta {
            metric: metric.to_string(),
            baseline_bytes: base_v,
            candidate_bytes: cand_v,
            delta_bytes: signed_delta(cand_v, base_v)?,
        });
    }
    ensure(!deltas.is_empty(), "No footprint deltas computed")?;
    Ok(deltas)
}

fn compare_one_symbol(
    label: &str,
    base: Option<&ElfSymbolInfo>,
    cand: Option<&ElfSymbolInfo>,
) -> SymbolDelta {
    let base_addr = base.map(|s| s.address);
    let cand_addr = cand.map(|s| s.address);
    let base_size = base.map(|s| s.size_bytes);
    let cand_size = cand.map(|s| s.size_bytes);
    let base_mod32 = base.map(|s| s.mod32);
    let cand_mod32 = cand.map(|s| s.mod32);
    let addr_delta = match (base_addr, cand_addr) {
        (Some(b), Some(c)) => Some(i64::from(c) - i64::from(b)),
        _ => None,
    };
    let size_delta = match (base_size, cand_size) {
        (Some(b), Some(c)) => Some(i64::from(c) - i64::from(b)),
        _ => None,
    };
    let phase_changed = match (base_mod32, cand_mod32) {
        (Some(b), Some(c)) => b != c,
        (Some(_), None) => true,
        (None, Some(_) | None) => false,
    };
    SymbolDelta {
        label: label.to_string(),
        baseline_addr: base_addr,
        candidate_addr: cand_addr,
        baseline_size: base_size,
        candidate_size: cand_size,
        baseline_mod32: base_mod32,
        candidate_mod32: cand_mod32,
        addr_delta_bytes: addr_delta,
        size_delta_bytes: size_delta,
        phase_changed,
    }
}

/// Computes `hot_symbol_shift_bytes` against baseline addresses for
/// `StaMacCore::handle_tx_done_action` and `StaMacCore::poll_tick`.
///
/// # Errors
/// Returns an error if either required `StaMacCore` hot symbol is missing.
pub fn compute_hot_symbol_shift(
    candidate: &ElfFootprint,
    ref_tx_done_addr: u32,
    ref_poll_tick_addr: u32,
) -> Result<u64, String> {
    let tx_done = candidate
        .canonical_symbols
        .get("StaMacCore::handle_tx_done_action")
        .ok_or_else(|| "Missing StaMacCore::handle_tx_done_action in ELF".to_string())?;
    let poll_tick = candidate
        .canonical_symbols
        .get("StaMacCore::poll_tick")
        .ok_or_else(|| "Missing StaMacCore::poll_tick in ELF".to_string())?;
    ensure(tx_done.address > 0, "Invalid handle_tx_done_action address")?;
    ensure(poll_tick.address > 0, "Invalid poll_tick address")?;
    let tx_shift = u64::from(tx_done.address.abs_diff(ref_tx_done_addr));
    let pt_shift = u64::from(poll_tick.address.abs_diff(ref_poll_tick_addr));
    Ok(tx_shift + pt_shift)
}

/// Symbol audit scope selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolScope {
    /// Audit the 10 canonical hot symbols.
    CanonicalOnly,
    /// Audit the 10 canonical hot symbols plus all extra family symbols.
    IncludeAllFamily,
}

fn append_family_deltas(
    baseline: &ElfFootprint,
    candidate: &ElfFootprint,
    symbol_deltas: &mut Vec<SymbolDelta>,
) {
    let mut names = BTreeMap::new();
    for key in baseline.family_symbols.keys() {
        let _prev = names.insert(key.as_str(), ());
    }
    for key in candidate.family_symbols.keys() {
        let _prev = names.insert(key.as_str(), ());
    }
    for raw_name in names.keys() {
        if classify_canonical_symbol(raw_name).is_some() {
            continue;
        }
        symbol_deltas.push(compare_one_symbol(
            raw_name,
            baseline.family_symbols.get(*raw_name),
            candidate.family_symbols.get(*raw_name),
        ));
    }
}

/// Compares baseline vs. candidate footprints and hot-symbol SPI0 cache phase.
///
/// # Errors
/// Returns an error if delta calculation overflows.
pub fn compare_footprints(
    baseline: &ElfFootprint,
    candidate: &ElfFootprint,
    scope: SymbolScope,
) -> Result<ElfAuditReport, String> {
    let size_deltas = build_size_deltas(baseline, candidate)?;
    let mut symbol_deltas = Vec::with_capacity(CANONICAL_HOT_SYMBOLS.len());
    for label in CANONICAL_HOT_SYMBOLS {
        let base_sym = baseline.canonical_symbols.get(label);
        let cand_sym = candidate.canonical_symbols.get(label);
        if base_sym.is_some() || cand_sym.is_some() {
            symbol_deltas.push(compare_one_symbol(label, base_sym, cand_sym));
        }
    }
    if scope == SymbolScope::IncludeAllFamily {
        append_family_deltas(baseline, candidate, &mut symbol_deltas);
    }
    let mut total_tracked_shift_bytes = 0u64;
    let mut cache_phase_shifts = 0usize;
    for item in &symbol_deltas {
        if let Some(delta) = item.addr_delta_bytes {
            total_tracked_shift_bytes =
                total_tracked_shift_bytes.saturating_add(delta.unsigned_abs());
        }
        if item.phase_changed {
            cache_phase_shifts += 1;
        }
    }
    let ref_tx = baseline
        .canonical_symbols
        .get("StaMacCore::handle_tx_done_action")
        .map_or(FLOOR_TX_DONE_ADDR, |s| s.address);
    let ref_pt = baseline
        .canonical_symbols
        .get("StaMacCore::poll_tick")
        .map_or(FLOOR_POLL_TICK_ADDR, |s| s.address);
    let hot_symbol_shift_bytes = compute_hot_symbol_shift(candidate, ref_tx, ref_pt).unwrap_or(0);
    let floor_violations = check_wave11_bounds(candidate);
    ensure(!size_deltas.is_empty(), "Missing size deltas in report")?;

    Ok(ElfAuditReport {
        size_deltas,
        symbol_deltas,
        hot_symbol_shift_bytes,
        total_tracked_shift_bytes,
        cache_phase_shifts,
        floor_violations,
    })
}

fn check_wave11_bounds(candidate: &ElfFootprint) -> Vec<String> {
    let mut violations = Vec::new();
    if let Some(bin_sz) = candidate.packaged_bin_bytes {
        if bin_sz > WAVE11_MAX_BIN_BYTES {
            violations.push(format!(
                "packaged_bin_bytes {bin_sz} exceeds Wave 11 ceiling {WAVE11_MAX_BIN_BYTES}"
            ));
        }
    }
    if candidate.static_dram_bytes > WAVE11_MAX_STATIC_DRAM_BYTES {
        violations.push(format!(
            "static_dram_bytes {} exceeds Wave 11 ceiling {WAVE11_MAX_STATIC_DRAM_BYTES}",
            candidate.static_dram_bytes
        ));
    }
    if candidate.iram_bytes > WAVE11_MAX_IRAM_BYTES {
        violations.push(format!(
            "iram_bytes {} exceeds Wave 11 ceiling {WAVE11_MAX_IRAM_BYTES}",
            candidate.iram_bytes
        ));
    }
    violations
}

fn write_symbol_row(out: &mut String, sym: &SymbolDelta) -> Result<(), String> {
    ensure(!sym.label.is_empty(), "Empty symbol label")?;
    let base_col = match (sym.baseline_addr, sym.baseline_mod32) {
        (Some(a), Some(m)) => format!("`0x{a:08x}` (`{m}`)"),
        _ => "`MISSING`".to_string(),
    };
    let cand_col = match (sym.candidate_addr, sym.candidate_mod32) {
        (Some(a), Some(m)) => format!("`0x{a:08x}` (`{m}`)"),
        _ => "`MISSING`".to_string(),
    };
    let ad = sym
        .addr_delta_bytes
        .map_or_else(|| "N/A".to_string(), |d| format!("{d:+} B"));
    let sd = sym
        .size_delta_bytes
        .map_or_else(|| "N/A".to_string(), |d| format!("{d:+} B"));
    let phase = match (sym.baseline_mod32, sym.candidate_mod32) {
        (None, Some(_)) => "CAND_ONLY",
        _ if sym.phase_changed => "SHIFT",
        _ => "MATCH",
    };
    writeln!(
        out,
        "| `{}` | {base_col} | {cand_col} | {ad} | {sd} | {phase} |",
        sym.label
    )
    .map_err(|e| format!("Format error: {e}"))?;
    ensure(!out.is_empty(), "Formatted symbol row is empty")?;
    Ok(())
}

/// Renders an [`ElfAuditReport`] as a Markdown table report.
///
/// # Errors
/// Returns an error if string formatting fails.
pub fn render_markdown(report: &ElfAuditReport) -> Result<String, String> {
    ensure(!report.size_deltas.is_empty(), "Empty size delta report")?;
    let mut out = String::new();
    writeln!(out, "## ELF Footprint & SPI0 Cache-Line Audit\n")
        .map_err(|e| format!("Format error: {e}"))?;
    writeln!(
        out,
        "| Metric | Baseline (B) | Candidate (B) | Delta (B) |\n|---|---:|---:|---:|"
    )
    .map_err(|e| format!("Format error: {e}"))?;
    for sd in &report.size_deltas {
        writeln!(
            out,
            "| `{}` | {} | {} | {:+} |",
            sd.metric, sd.baseline_bytes, sd.candidate_bytes, sd.delta_bytes
        )
        .map_err(|e| format!("Format error: {e}"))?;
    }
    writeln!(
        out,
        "\n| Symbol | Base Addr (m32) | Cand Addr (m32) | Addr Delta | Size Delta | Phase |\n\
         |---|---:|---:|---:|---:|---|"
    )
    .map_err(|e| format!("Format error: {e}"))?;
    for sym in &report.symbol_deltas {
        write_symbol_row(&mut out, sym)?;
    }
    writeln!(
        out,
        "\n- **hot_symbol_shift_bytes**: `{}`\n\
         - **total_tracked_shift_bytes**: `{}`\n\
         - **cache_phase_shifts**: `{}`\n\
         - **wave11_floor_violations**: `{}`",
        report.hot_symbol_shift_bytes,
        report.total_tracked_shift_bytes,
        report.cache_phase_shifts,
        report.floor_violations.len()
    )
    .map_err(|e| format!("Format error: {e}"))?;
    ensure(!out.is_empty(), "Rendered Markdown is empty")?;
    Ok(out)
}

/// Converts an [`ElfAuditReport`] into a structured [`JsonValue`].
///
/// # Errors
/// Returns an error if any byte count cannot be represented as `i64`.
pub fn report_to_json(report: &ElfAuditReport) -> Result<JsonValue, String> {
    ensure(!report.size_deltas.is_empty(), "Empty size deltas")?;
    let mut size_arr = Vec::with_capacity(report.size_deltas.len());
    for sd in &report.size_deltas {
        let mut obj = BTreeMap::new();
        let _p1 = obj.insert("metric".to_string(), JsonValue::String(sd.metric.clone()));
        let _p2 = obj.insert(
            "baseline_bytes".to_string(),
            JsonValue::Int(i64::try_from(sd.baseline_bytes).map_err(|_| "u64 overflow")?),
        );
        let _p3 = obj.insert(
            "candidate_bytes".to_string(),
            JsonValue::Int(i64::try_from(sd.candidate_bytes).map_err(|_| "u64 overflow")?),
        );
        let _p4 = obj.insert("delta_bytes".to_string(), JsonValue::Int(sd.delta_bytes));
        size_arr.push(JsonValue::Object(obj));
    }
    let mut sym_arr = Vec::with_capacity(report.symbol_deltas.len());
    for sym in &report.symbol_deltas {
        sym_arr.push(symbol_delta_to_json(sym));
    }
    let mut viol_arr = Vec::with_capacity(report.floor_violations.len());
    for v in &report.floor_violations {
        viol_arr.push(JsonValue::String(v.clone()));
    }
    let mut root = BTreeMap::new();
    let _r1 = root.insert("size_deltas".to_string(), JsonValue::Array(size_arr));
    let _r2 = root.insert("symbol_deltas".to_string(), JsonValue::Array(sym_arr));
    let _r3 = root.insert(
        "hot_symbol_shift_bytes".to_string(),
        JsonValue::Int(i64::try_from(report.hot_symbol_shift_bytes).map_err(|_| "overflow")?),
    );
    let _r4 = root.insert(
        "total_tracked_shift_bytes".to_string(),
        JsonValue::Int(i64::try_from(report.total_tracked_shift_bytes).map_err(|_| "overflow")?),
    );
    let _r5 = root.insert(
        "cache_phase_shifts".to_string(),
        JsonValue::Int(i64::try_from(report.cache_phase_shifts).map_err(|_| "overflow")?),
    );
    let _r6 = root.insert("floor_violations".to_string(), JsonValue::Array(viol_arr));
    ensure(!root.is_empty(), "Empty ELF audit JSON")?;
    Ok(JsonValue::Object(root))
}

fn symbol_delta_to_json(sym: &SymbolDelta) -> JsonValue {
    let mut obj = BTreeMap::new();
    let _p1 = obj.insert("label".to_string(), JsonValue::String(sym.label.clone()));
    let _p2 = obj.insert(
        "baseline_addr".to_string(),
        sym.baseline_addr
            .map_or(JsonValue::Null, |a| JsonValue::String(format!("0x{a:08x}"))),
    );
    let _p3 = obj.insert(
        "candidate_addr".to_string(),
        sym.candidate_addr
            .map_or(JsonValue::Null, |a| JsonValue::String(format!("0x{a:08x}"))),
    );
    let _p4 = obj.insert(
        "baseline_mod32".to_string(),
        sym.baseline_mod32
            .map_or(JsonValue::Null, |m| JsonValue::Int(i64::from(m))),
    );
    let _p5 = obj.insert(
        "candidate_mod32".to_string(),
        sym.candidate_mod32
            .map_or(JsonValue::Null, |m| JsonValue::Int(i64::from(m))),
    );
    let _p6 = obj.insert(
        "addr_delta_bytes".to_string(),
        sym.addr_delta_bytes.map_or(JsonValue::Null, JsonValue::Int),
    );
    let _p7 = obj.insert(
        "size_delta_bytes".to_string(),
        sym.size_delta_bytes.map_or(JsonValue::Null, JsonValue::Int),
    );
    let _p8 = obj.insert(
        "phase_changed".to_string(),
        JsonValue::Bool(sym.phase_changed),
    );
    JsonValue::Object(obj)
}

#[derive(Debug, Default)]
struct ElfAuditCli {
    baseline_elf: Option<PathBuf>,
    baseline_bin: Option<PathBuf>,
    candidate_elf: Option<PathBuf>,
    candidate_bin: Option<PathBuf>,
    floor_json: Option<PathBuf>,
    json_output: bool,
    all_family_symbols: bool,
    assert_zero_shift: bool,
    assert_floor_bounds: bool,
    show_help: bool,
}

fn parse_cli(args: &[String]) -> Result<ElfAuditCli, String> {
    ensure(args.len() <= MAX_CLI_ARGS, "Too many CLI arguments")?;
    let mut cli = ElfAuditCli::default();
    let mut idx = 0usize;
    for _ in 0..MAX_CLI_ARGS {
        if idx >= args.len() {
            break;
        }
        let arg = args
            .get(idx)
            .ok_or_else(|| "CLI arg index OOB".to_string())?;
        match arg.as_str() {
            "-h" | "--help" => cli.show_help = true,
            "--json" => cli.json_output = true,
            "--markdown" => cli.json_output = false,
            "--all-family-symbols" => cli.all_family_symbols = true,
            "--assert-zero-shift" => cli.assert_zero_shift = true,
            "--assert-floor-bounds" => cli.assert_floor_bounds = true,
            "--baseline-elf" | "--baseline" => {
                idx += 1;
                cli.baseline_elf = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--baseline-bin" => {
                idx += 1;
                cli.baseline_bin = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--candidate-elf" | "--candidate" => {
                idx += 1;
                cli.candidate_elf = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--candidate-bin" => {
                idx += 1;
                cli.candidate_bin = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--floor-json" => {
                idx += 1;
                cli.floor_json = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            other => return Err(format!("Unknown elf-audit option '{other}'")),
        }
        idx += 1;
    }
    ensure(idx == args.len(), "CLI parser did not consume all args")?;
    Ok(cli)
}

fn next_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    ensure(!flag.is_empty(), "Empty CLI flag")?;
    let val = args
        .get(idx)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    ensure(!val.is_empty(), "Empty value for CLI option")?;
    Ok(val.as_str())
}

fn print_help() {
    println!(
        "Usage: cargo xtask elf-audit [OPTIONS]\n\n\
         Compare ESP32 baseline vs. candidate ELF32/.bin sizes and hot-symbol SPI0\n\
         mod-32 cache-line phase.\n\n\
         Options:\n\
           --baseline-elf <PATH>   Baseline firmware ELF32 file\n\
           --baseline-bin <PATH>   Optional baseline packaged .bin file\n\
           --floor-json <PATH>     Compare candidate against floor JSON metadata\n\
           --candidate-elf <PATH>  Candidate firmware ELF32 file (required)\n\
           --candidate-bin <PATH>  Optional candidate packaged .bin file\n\
           --all-family-symbols    Include all LmacHal/poll_net_*/StaMacCore/Aes128Key2x\n\
           --markdown              Render Markdown table output (default)\n\
           --json                  Render JSON output\n\
           --assert-zero-shift     Exit non-zero if any tracked symbol moved or shifted mod32\n\
           --assert-floor-bounds   Exit non-zero if candidate exceeds Wave 11 size ceilings\n\
           -h, --help              Print help"
    );
}

/// Runs the `elf-audit` CLI subcommand and returns the process exit code.
///
/// # Errors
/// Returns an error if arguments are invalid or ELF parsing fails.
pub fn run_with_exit_code(args: &[String]) -> Result<i32, String> {
    let cli = parse_cli(args)?;
    if cli.show_help {
        print_help();
        return Ok(0);
    }
    let cand_elf = cli
        .candidate_elf
        .as_deref()
        .ok_or_else(|| "Missing required --candidate-elf <PATH>".to_string())?;
    let candidate = inspect_elf_file(cand_elf, cli.candidate_bin.as_deref())?;
    let baseline = if let Some(base_elf) = cli.baseline_elf.as_deref() {
        inspect_elf_file(base_elf, cli.baseline_bin.as_deref())?
    } else if let Some(floor_path) = cli.floor_json.as_deref() {
        load_footprint_from_floor_json(floor_path)?
    } else {
        return Err("Provide either --baseline-elf <PATH> or --floor-json <PATH>".to_string());
    };
    let scope = if cli.all_family_symbols {
        SymbolScope::IncludeAllFamily
    } else {
        SymbolScope::CanonicalOnly
    };
    let report = compare_footprints(&baseline, &candidate, scope)?;
    if cli.json_output {
        let json_val = report_to_json(&report)?;
        print!("{}", to_json_pretty(&json_val)?);
    } else {
        print!("{}", render_markdown(&report)?);
    }
    let shift_fail = cli.assert_zero_shift
        && (report.total_tracked_shift_bytes > 0 || report.cache_phase_shifts > 0);
    let floor_fail = cli.assert_floor_bounds && !report.floor_violations.is_empty();
    ensure(
        report.size_deltas.len() >= 5,
        "Expected at least 5 size metrics",
    )?;
    if shift_fail || floor_fail {
        return Ok(2);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid ELF32 little-endian binary with specified
    /// section sizes and `STT_FUNC` symbols.
    fn build_synthetic_elf32(
        sections: &[(&str, u32, u32)],
        symbols: &[(&str, u32, u32)],
    ) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let mut sh_name_offs = Vec::new();
        for &(name, _, _) in sections {
            sh_name_offs.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        let symtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".symtab\0");
        let strtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".strtab\0");
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 16]; // STN_UNDEF
        for &(name, addr, size) in symbols {
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            symtab.extend_from_slice(&name_off.to_le_bytes());
            symtab.extend_from_slice(&addr.to_le_bytes());
            symtab.extend_from_slice(&size.to_le_bytes());
            symtab.push((1 << 4) | STT_FUNC); // STB_GLOBAL | STT_FUNC
            symtab.push(0);
            symtab.extend_from_slice(&1u16.to_le_bytes()); // shndx = 1
        }

        let mut blob = vec![0u8; ELF_EHDR_LEN];
        let symtab_off = blob.len() as u32;
        blob.extend_from_slice(&symtab);
        let strtab_off = blob.len() as u32;
        blob.extend_from_slice(&strtab);
        let shstrtab_off = blob.len() as u32;
        blob.extend_from_slice(&shstrtab);
        while !blob.len().is_multiple_of(4) {
            blob.push(0);
        }
        let shoff = blob.len() as u32;

        // Sections: [0]=NULL, [1..=N]=user, [N+1..N+3]=sym/str/shstrtab.
        let shnum = (1 + sections.len() + 3) as u16;
        let symtab_idx = 1 + sections.len();
        let strtab_idx = symtab_idx + 1;
        let shstrtab_idx = strtab_idx + 1;

        let push_shdr = |buf: &mut Vec<u8>,
                         name: u32,
                         sh_type: u32,
                         off: u32,
                         size: u32,
                         link: u32,
                         entsize: u32| {
            buf.extend_from_slice(&name.to_le_bytes());
            buf.extend_from_slice(&sh_type.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // flags
            buf.extend_from_slice(&0u32.to_le_bytes()); // addr
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&link.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // info
            buf.extend_from_slice(&4u32.to_le_bytes()); // align
            buf.extend_from_slice(&entsize.to_le_bytes());
        };

        push_shdr(&mut blob, 0, 0, 0, 0, 0, 0);
        for (idx, &(_, sh_type, size)) in sections.iter().enumerate() {
            push_shdr(&mut blob, sh_name_offs[idx], sh_type, 0, size, 0, 0);
        }
        push_shdr(
            &mut blob,
            symtab_name_off,
            SHT_SYMTAB,
            symtab_off,
            symtab.len() as u32,
            strtab_idx as u32,
            16,
        );
        push_shdr(
            &mut blob,
            strtab_name_off,
            SHT_STRTAB,
            strtab_off,
            strtab.len() as u32,
            0,
            0,
        );
        push_shdr(
            &mut blob,
            shstrtab_name_off,
            SHT_STRTAB,
            shstrtab_off,
            shstrtab.len() as u32,
            0,
            0,
        );

        blob[0..4].copy_from_slice(b"\x7fELF");
        blob[4] = ELFCLASS32;
        blob[5] = ELFDATA2LSB;
        blob[6] = EV_CURRENT;
        blob[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        blob[18..20].copy_from_slice(&94u16.to_le_bytes()); // EM_XTENSA
        blob[20..24].copy_from_slice(&1u32.to_le_bytes());
        blob[32..36].copy_from_slice(&shoff.to_le_bytes());
        blob[46..48].copy_from_slice(&(ELF_SHDR_LEN as u16).to_le_bytes());
        blob[48..50].copy_from_slice(&shnum.to_le_bytes());
        blob[50..52].copy_from_slice(&(shstrtab_idx as u16).to_le_bytes());
        blob
    }

    fn wave11_sections() -> Vec<(&'static str, u32, u32)> {
        vec![
            (".vectors", 1, 0x400),
            (".rwtext.checked", 1, 0x8f4),
            (".rwtext", 1, 0x5bf0),
            (".rwtext.wifi", 1, 0x5dc4),
            (".data", 1, 0x2ca8),
            (".bss", 8, 0x2769c),
            (".stack", 8, 0x5cb4),
            (".dram2_uninit", 8, 0x10000),
            (".flash.appdesc", 1, 0x100),
            (".rodata", 1, 0x13e34),
            (".text", 1, 0xfc6c0),
        ]
    }

    fn wave11_symbols() -> Vec<(&'static str, u32, u32)> {
        vec![
            (
                "_RINvMs5_NtCs_18esp32_cam_wifi_mac9lmac_mmioNtB6_7LmacHal18reload_rx_dma_ring",
                0x400e_1d90,
                713,
            ),
            ("_RNvCs_14klipper_cam_fw14poll_net_burst", 0x400f_e1ec, 1926),
            (
                "_RNvCs_14klipper_cam_fw15poll_net_device",
                0x400f_e974,
                11463,
            ),
            (
                "_RNvMsa_NtCs_18esp32_cam_wifi_mac7sta_fsmNtB5_10StaMacCore21handle_tx_done_action",
                0x4015_5930,
                13945,
            ),
            (
                "_RNvMsa_NtCs_18esp32_cam_wifi_mac7sta_fsmNtB5_10StaMacCore9poll_tick",
                0x4015_da28,
                7908,
            ),
            (
                "_RNvMs_NtNtCs_14esp32_cam_wpa26crypto3aesNtB4_11Aes128Key2x14encrypt_rounds",
                0x4019_a0e8,
                3066,
            ),
            ("esp_hal_start_app_core", 0x401a_33f4, 453),
            ("bb_init", 0x401c_09e4, 184),
            ("register_chipv7_phy_init_param", 0x401c_0aac, 533),
            ("register_chipv7_phy", 0x401c_174c, 655),
            ("ram_rfcal_pwrctrl", 0x401c_3300, 542),
        ]
    }

    #[test]
    fn parses_wave11_sections_and_all_ten_canonical_symbols() {
        let elf = build_synthetic_elf32(&wave11_sections(), &wave11_symbols());
        let fp = inspect_elf_bytes(&elf, Some(WAVE11_MAX_BIN_BYTES)).expect("inspect elf");
        assert_eq!(fp.packaged_bin_bytes, Some(1_178_032));
        assert_eq!(fp.static_dram_bytes, 262_136);
        assert_eq!(fp.iram_bytes, 50_856);
        assert_eq!(fp.flash_text_bytes, 1_033_920);
        assert_eq!(fp.flash_rodata_bytes, 81_460);
        assert_eq!(fp.flash_drom_bytes, 81_716);
        assert_eq!(fp.canonical_symbols.len(), 10);
        assert_eq!(fp.canonical_symbols["bb_init"].mod32, 4);
        assert_eq!(
            fp.canonical_symbols["register_chipv7_phy"].address,
            0x401c_174c
        );
        assert_eq!(fp.canonical_symbols["register_chipv7_phy"].mod32, 12);
        assert_eq!(fp.canonical_symbols["ram_rfcal_pwrctrl"].mod32, 0);
        assert_eq!(fp.canonical_symbols["StaMacCore::poll_tick"].mod32, 8);
    }

    #[test]
    fn detects_symbol_address_shift_and_mod32_phase_drift() {
        let base_elf = build_synthetic_elf32(&wave11_sections(), &wave11_symbols());
        let mut shifted_syms = wave11_symbols();
        shifted_syms[4].1 += 12; // StaMacCore::poll_tick shifts +12 B (mod32 8 -> 20)
        shifted_syms[7].1 += 32; // bb_init shifts +32 B (mod32 stays 4 -> 4)
        let cand_elf = build_synthetic_elf32(&wave11_sections(), &shifted_syms);

        let base_fp = inspect_elf_bytes(&base_elf, Some(1_178_032)).expect("base");
        let cand_fp = inspect_elf_bytes(&cand_elf, Some(1_178_064)).expect("cand");
        let report =
            compare_footprints(&base_fp, &cand_fp, SymbolScope::CanonicalOnly).expect("compare");
        assert_eq!(report.hot_symbol_shift_bytes, 12);
        assert_eq!(report.total_tracked_shift_bytes, 44);
        assert_eq!(report.cache_phase_shifts, 1);
        assert_eq!(report.floor_violations.len(), 1);
        assert!(report.floor_violations[0].contains("packaged_bin_bytes"));

        let md = render_markdown(&report).expect("md");
        assert!(md.contains("StaMacCore::poll_tick"));
        assert!(md.contains("SHIFT"));
    }

    #[test]
    fn loads_real_wave11_floor_json_hot_symbols() {
        let floor_path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json");
        let floor_fp = load_footprint_from_floor_json(&floor_path).expect("load floor");
        assert_eq!(floor_fp.packaged_bin_bytes, Some(1_178_032));
        assert_eq!(floor_fp.static_dram_bytes, 262_136);
        assert_eq!(floor_fp.iram_bytes, 50_856);
        assert_eq!(floor_fp.canonical_symbols["bb_init"].address, 0x401c_09e4);
        assert_eq!(
            floor_fp.canonical_symbols["StaMacCore::handle_tx_done_action"].mod32,
            16
        );
    }

    #[test]
    fn rejects_invalid_elf_header() {
        assert!(inspect_elf_bytes(b"not an elf", None).is_err());
    }
}
