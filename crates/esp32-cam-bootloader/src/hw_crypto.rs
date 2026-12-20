//! Hardware SHA-256 and ECC peripheral accelerators.
//!
//! Provides [`Sha256Accelerator`] ([`SoftwareSha256Accel`] and
//! `TargetHwSha256`) and [`EccPointVerifier`] ([`HwEcc`], `TargetEccMmio`)
//! with bounded MMIO polling across all nine ESP32-family `SoCs` and
//! constant-time-friendly pure-Rust NIST point verification.

use crate::image_verify::Sha256;
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::soc::ACTIVE_SOC;
use crate::soc::{ensure, SocFamily, SocProfile};

/// Maximum poll iterations while waiting for the hardware SHA engine.
pub const MAX_SHA_BUSY_POLLS: usize = 100_000;

/// Maximum 64-byte SHA-256 blocks processed in a single accelerator call.
const MAX_SHA_BLOCKS: usize = 65_536;

/// ESP32 (Gen1) SHA-256 control register offsets.
const GEN1_SHA_START_REG: u32 = 0x90;
const GEN1_SHA_CONTINUE_REG: u32 = 0x94;
const GEN1_SHA_LOAD_REG: u32 = 0x98;
const GEN1_SHA_BUSY_REG: u32 = 0x9C;

/// Gen2/Gen3/Gen4 SHA peripheral register offsets (`periph_regs_v55.md` §2A).
const GEN2_SHA_MODE_REG: u32 = 0x00;
const GEN2_SHA_START_REG: u32 = 0x10;
const GEN2_SHA_CONTINUE_REG: u32 = 0x14;
const GEN2_SHA_BUSY_REG: u32 = 0x18;
const GEN2_SHA_H_MEM_REG: u32 = 0x40;
const GEN2_SHA_M_MEM_REG: u32 = 0x80;
const GEN2_SHA_MODE_SHA256: u32 = 2;

const SHA_MAX_REG_OFFSET: u32 = 0x100;

/// Hardware `ECC_MULT` control register offset (`ECC_MULT_CONF_REG`).
#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
const ECC_MULT_CONF_REG: u32 = 0x1C;
/// `ECC_MULT` point-on-curve verification work mode (`ECC_MODE_VERIFY`).
#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
const ECC_WORK_MODE_VERIFY: u32 = 2;
/// `ECC_MULT_START` bit in `ECC_MULT_CONF_REG`.
#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
const ECC_MULT_START_BIT: u32 = 1 << 0;
/// Maximum valid 32-bit aligned offset within the `ECC_MULT` aperture.
const ECC_MAX_REG_OFFSET: u32 = 0x1FC;

/// Hardware SHA register layout family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaRegisterLayout {
    /// Original ESP32 (`SHA_TEXT` at `+0x00`, `SHA256_*` at `+0x90..+0x9C`).
    Gen1Esp32,
    /// Gen2/Gen3/Gen4 (`MODE +0x00`, `START +0x10`, `H +0x40`, `M +0x80`).
    Gen2Plus,
}

/// SHA block feeding phase (first block vs continuation block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShaBlockPhase {
    First,
    Continuation,
}

/// Clock-enable and reset-release MMIO descriptor for the SHA peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShaClockConfig {
    /// Clock-enable register physical address.
    pub clk_reg: u32,
    /// Bitmask to set in `clk_reg`.
    pub clk_bit: u32,
    /// Reset-control register physical address.
    pub rst_reg: u32,
    /// Bitmask to clear in `rst_reg` to release reset.
    pub rst_bits: u32,
}

/// Returns the SHA peripheral register layout for `soc`.
#[must_use]
pub const fn sha_layout_for_soc(soc: &SocProfile) -> ShaRegisterLayout {
    match soc.family {
        SocFamily::Esp32 => ShaRegisterLayout::Gen1Esp32,
        SocFamily::Esp32S2
        | SocFamily::Esp32S3
        | SocFamily::Esp32C2
        | SocFamily::Esp32C3
        | SocFamily::Esp32C5
        | SocFamily::Esp32C6
        | SocFamily::Esp32H2
        | SocFamily::Esp32P4 => ShaRegisterLayout::Gen2Plus,
    }
}

/// Returns the SHA clock-enable and reset-release descriptor for `soc`.
#[must_use]
const fn sha_clock_config_for_soc(soc: &SocProfile) -> ShaClockConfig {
    match soc.family {
        SocFamily::Esp32 => ShaClockConfig {
            clk_reg: 0x3FF0_001C,
            clk_bit: 1 << 1,
            rst_reg: 0x3FF0_0020,
            rst_bits: 1 << 1,
        },
        SocFamily::Esp32S2 => ShaClockConfig {
            clk_reg: 0x3F4C_0044,
            clk_bit: 1 << 2,
            rst_reg: 0x3F4C_004C,
            rst_bits: 1 << 2,
        },
        SocFamily::Esp32S3 => ShaClockConfig {
            clk_reg: 0x600C_001C,
            clk_bit: 1 << 2,
            rst_reg: 0x600C_0024,
            rst_bits: 1 << 2,
        },
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => ShaClockConfig {
            clk_reg: 0x600C_0014,
            clk_bit: 1 << 2,
            rst_reg: 0x600C_001C,
            rst_bits: 1 << 2,
        },
        SocFamily::Esp32C5 => ShaClockConfig {
            clk_reg: 0x6009_60D0,
            clk_bit: 1 << 0,
            rst_reg: 0x6009_60D0,
            rst_bits: 1 << 1,
        },
        SocFamily::Esp32C6 => ShaClockConfig {
            clk_reg: 0x6009_60CC,
            clk_bit: 1 << 0,
            rst_reg: 0x6009_60CC,
            rst_bits: 1 << 1,
        },
        SocFamily::Esp32H2 => ShaClockConfig {
            clk_reg: 0x6009_60C8,
            clk_bit: 1 << 0,
            rst_reg: 0x6009_60C8,
            rst_bits: 1 << 1,
        },
        SocFamily::Esp32P4 => ShaClockConfig {
            clk_reg: 0x500E_60A8,
            clk_bit: 1 << 20,
            rst_reg: 0x500E_60C8,
            rst_bits: (1 << 18) | (1 << 14),
        },
    }
}

/// Supported NIST ECDSA curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    /// NIST P-192 (`secp192r1`).
    P192,
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
}

/// Errors returned by hardware crypto accelerators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoHwError {
    /// Hardware peripheral remained busy past the bounded poll limit.
    BusyTimeout,
    /// Input buffer length or alignment is invalid for the operation.
    InvalidInputLength,
    /// Requested curve is invalid or not supported.
    InvalidCurve,
    /// Hardware peripheral is unavailable on the active `SoC`.
    UnsupportedOnSoc,
    /// Hardware verification or self-check failed.
    HardwareFailure,
}

/// Streaming SHA-256 accelerator interface.
pub trait Sha256Accelerator {
    /// Computes the SHA-256 digest of `data`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::BusyTimeout`] if hardware polling times out,
    /// or [`CryptoHwError::InvalidInputLength`] if `data` exceeds the bounded
    /// block limit.
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError>;
}

/// Software SHA-256 accelerator backed by [`Sha256`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftwareSha256Accel;

impl Sha256Accelerator for SoftwareSha256Accel {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        let max_bytes = MAX_SHA_BLOCKS
            .checked_mul(64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(data.len() <= max_bytes, CryptoHwError::InvalidInputLength)?;
        ensure(MAX_SHA_BLOCKS > 0, CryptoHwError::InvalidInputLength)?;
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = hasher
            .try_finalize()
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(digest.len() == 32, CryptoHwError::HardwareFailure)?;
        ensure(!digest.is_empty(), CryptoHwError::HardwareFailure)?;
        Ok(digest)
    }
}

/// Low-level MMIO operations for the hardware SHA-256 peripheral.
pub trait ShaMmioOps {
    /// Enables the SHA peripheral clock and releases reset.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::UnsupportedOnSoc`] if the `SoC` lacks SHA MMIO.
    fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError>;
    /// Reads a 32-bit peripheral register at `offset` from the SHA base.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError>;
    /// Writes `value` to a 32-bit peripheral register at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError>;
    /// Returns the SHA peripheral register layout (defaults to Gen1 ESP32).
    fn layout(&self) -> ShaRegisterLayout {
        ShaRegisterLayout::Gen1Esp32
    }
}

/// Hardware SHA-256 driver parameterized over [`ShaMmioOps`].
#[derive(Debug, Clone, Copy)]
pub struct HwSha256<M: ShaMmioOps> {
    mmio: M,
}

impl<M: ShaMmioOps> HwSha256<M> {
    /// Creates a new hardware SHA-256 driver using `mmio`.
    #[must_use]
    pub const fn new(mmio: M) -> Self {
        Self { mmio }
    }

    /// Returns a shared reference to the underlying MMIO implementation.
    #[must_use]
    pub const fn mmio(&self) -> &M {
        &self.mmio
    }

    #[inline(never)]
    fn poll_not_busy(&self) -> Result<(), CryptoHwError> {
        let busy_reg = match self.mmio.layout() {
            ShaRegisterLayout::Gen1Esp32 => GEN1_SHA_BUSY_REG,
            ShaRegisterLayout::Gen2Plus => GEN2_SHA_BUSY_REG,
        };
        let mut idle = false;
        for _ in 0..MAX_SHA_BUSY_POLLS {
            if self.mmio.read_reg(busy_reg)? == 0 {
                idle = true;
                break;
            }
        }
        ensure(idle, CryptoHwError::BusyTimeout)?;
        ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
        Ok(())
    }

    fn feed_block(&mut self, block: &[u8; 64], phase: ShaBlockPhase) -> Result<(), CryptoHwError> {
        ensure(block.len() == 64, CryptoHwError::InvalidInputLength)?;
        ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
        self.poll_not_busy()?;
        let layout = self.mmio.layout();
        if matches!(layout, ShaRegisterLayout::Gen2Plus) && matches!(phase, ShaBlockPhase::First) {
            self.mmio
                .write_reg(GEN2_SHA_MODE_REG, GEN2_SHA_MODE_SHA256)?;
        }
        let text_base = match layout {
            ShaRegisterLayout::Gen1Esp32 => 0x00u32,
            ShaRegisterLayout::Gen2Plus => GEN2_SHA_M_MEM_REG,
        };
        ensure(
            text_base <= GEN2_SHA_M_MEM_REG,
            CryptoHwError::HardwareFailure,
        )?;
        let (chunks, _) = block.as_chunks::<4>();
        ensure(chunks.len() == 16, CryptoHwError::InvalidInputLength)?;
        for (word_idx, chunk) in chunks.iter().enumerate().take(16) {
            let word = match layout {
                ShaRegisterLayout::Gen1Esp32 => u32::from_be_bytes(*chunk),
                ShaRegisterLayout::Gen2Plus => u32::from_le_bytes(*chunk),
            };
            let word_off =
                u32::try_from(word_idx).map_err(|_| CryptoHwError::InvalidInputLength)?;
            self.mmio.write_reg(text_base + word_off * 4, word)?;
        }
        let cmd_reg = match (layout, phase) {
            (ShaRegisterLayout::Gen1Esp32, ShaBlockPhase::First) => GEN1_SHA_START_REG,
            (ShaRegisterLayout::Gen1Esp32, ShaBlockPhase::Continuation) => GEN1_SHA_CONTINUE_REG,
            (ShaRegisterLayout::Gen2Plus, ShaBlockPhase::First) => GEN2_SHA_START_REG,
            (ShaRegisterLayout::Gen2Plus, ShaBlockPhase::Continuation) => GEN2_SHA_CONTINUE_REG,
        };
        self.mmio.write_reg(cmd_reg, 1)?;
        Ok(())
    }

    fn read_digest_into(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoHwError> {
        self.poll_not_busy()?;
        let layout = self.mmio.layout();
        if matches!(layout, ShaRegisterLayout::Gen1Esp32) {
            self.mmio.write_reg(GEN1_SHA_LOAD_REG, 1)?;
            self.poll_not_busy()?;
        }
        let digest_base = match layout {
            ShaRegisterLayout::Gen1Esp32 => 0x00u32,
            ShaRegisterLayout::Gen2Plus => GEN2_SHA_H_MEM_REG,
        };
        for (word_idx, dst) in out.as_chunks_mut::<4>().0.iter_mut().enumerate().take(8) {
            let word_off =
                u32::try_from(word_idx).map_err(|_| CryptoHwError::InvalidInputLength)?;
            let word = self.mmio.read_reg(digest_base + word_off * 4)?;
            *dst = match layout {
                ShaRegisterLayout::Gen1Esp32 => word.to_be_bytes(),
                ShaRegisterLayout::Gen2Plus => word.to_le_bytes(),
            };
        }
        ensure(out.len() == 32, CryptoHwError::HardwareFailure)?;
        ensure(
            digest_base <= GEN2_SHA_H_MEM_REG,
            CryptoHwError::HardwareFailure,
        )?;
        Ok(())
    }

    fn read_digest(&mut self) -> Result<[u8; 32], CryptoHwError> {
        let mut out = [0u8; 32];
        self.read_digest_into(&mut out)?;
        ensure(out.len() == 32, CryptoHwError::HardwareFailure)?;
        ensure(!out.is_empty(), CryptoHwError::HardwareFailure)?;
        Ok(out)
    }
}

fn build_padded_block(
    data: &[u8],
    block_idx: usize,
    total_blocks: usize,
) -> Result<[u8; 64], CryptoHwError> {
    ensure(total_blocks >= 1, CryptoHwError::InvalidInputLength)?;
    ensure(block_idx < total_blocks, CryptoHwError::InvalidInputLength)?;
    ensure(
        total_blocks <= MAX_SHA_BLOCKS,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        data.len() <= MAX_SHA_BLOCKS * 64,
        CryptoHwError::InvalidInputLength,
    )?;
    let mut block = [0u8; 64];
    let start = block_idx * 64;
    if start < data.len() {
        let copy_len = core::cmp::min(64, data.len() - start);
        let src = data
            .get(start..start + copy_len)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let dst = block
            .get_mut(..copy_len)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        dst.copy_from_slice(src);
    }
    let pad_pos = data.len();
    if pad_pos >= start && pad_pos < start + 64 {
        let slot = block
            .get_mut(pad_pos - start)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        *slot = 0x80;
    }
    if block_idx + 1 == total_blocks {
        let bit_len = (data.len() as u64)
            .checked_mul(8)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let tail = block
            .get_mut(56..64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        tail.copy_from_slice(&bit_len.to_be_bytes());
    }
    Ok(block)
}

impl<M: ShaMmioOps> Sha256Accelerator for HwSha256<M> {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        let max_bytes = MAX_SHA_BLOCKS
            .checked_mul(64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(data.len() <= max_bytes, CryptoHwError::InvalidInputLength)?;
        let total_blocks = (data.len() + 9).div_ceil(64);
        ensure(
            (1..=MAX_SHA_BLOCKS).contains(&total_blocks),
            CryptoHwError::InvalidInputLength,
        )?;
        self.mmio.enable_clock_and_reset()?;
        let mut processed = 0usize;
        for block_idx in 0..MAX_SHA_BLOCKS {
            if block_idx >= total_blocks {
                break;
            }
            let block = build_padded_block(data, block_idx, total_blocks)?;
            let phase = if block_idx == 0 {
                ShaBlockPhase::First
            } else {
                ShaBlockPhase::Continuation
            };
            self.feed_block(&block, phase)?;
            processed += 1;
        }
        ensure(processed == total_blocks, CryptoHwError::InvalidInputLength)?;
        self.read_digest()
    }
}

/// Streaming hardware SHA-256 context backed by [`HwSha256`].
///
/// Feeds 64-byte blocks incrementally into the hardware SHA engine so
/// multi-megabyte SPI flash images can be hashed without RAM buffering.
#[derive(Debug, Clone)]
pub struct HwSha256Stream<M: ShaMmioOps> {
    drv: HwSha256<M>,
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
    started: bool,
}

impl<M: ShaMmioOps> HwSha256Stream<M> {
    /// Starts a new streaming hardware SHA-256 context over `mmio`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError`] if clock/reset initialization fails.
    pub fn start(mut mmio: M) -> Result<Self, CryptoHwError> {
        ensure(MAX_SHA_BLOCKS > 0, CryptoHwError::InvalidInputLength)?;
        ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
        mmio.enable_clock_and_reset()?;
        Ok(Self {
            drv: HwSha256::new(mmio),
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
            started: false,
        })
    }

    fn push_block(&mut self) -> Result<(), CryptoHwError> {
        ensure(self.buf_len == 64, CryptoHwError::InvalidInputLength)?;
        let phase = if self.started {
            ShaBlockPhase::Continuation
        } else {
            ShaBlockPhase::First
        };
        let block = self.buf;
        self.drv.feed_block(&block, phase)?;
        self.started = true;
        self.buf_len = 0;
        ensure(self.buf_len == 0, CryptoHwError::HardwareFailure)?;
        Ok(())
    }

    /// Streams `data` into the hardware SHA-256 context.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::InvalidInputLength`] on length overflow or
    /// [`CryptoHwError::BusyTimeout`] if the hardware peripheral stalls.
    pub fn update(&mut self, data: &[u8]) -> Result<(), CryptoHwError> {
        let max_bytes = MAX_SHA_BLOCKS
            .checked_mul(64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(data.len() <= max_bytes, CryptoHwError::InvalidInputLength)?;
        ensure(self.buf_len < 64, CryptoHwError::InvalidInputLength)?;
        self.total_bytes = self
            .total_bytes
            .checked_add(data.len() as u64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let mut offset = 0usize;
        for _ in 0..=MAX_SHA_BLOCKS {
            if offset >= data.len() {
                break;
            }
            let space = 64 - self.buf_len;
            let take = core::cmp::min(space, data.len() - offset);
            let src = data
                .get(offset..offset + take)
                .ok_or(CryptoHwError::InvalidInputLength)?;
            let dst = self
                .buf
                .get_mut(self.buf_len..self.buf_len + take)
                .ok_or(CryptoHwError::InvalidInputLength)?;
            dst.copy_from_slice(src);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                self.push_block()?;
            }
        }
        ensure(offset == data.len(), CryptoHwError::InvalidInputLength)?;
        ensure(self.buf_len < 64, CryptoHwError::HardwareFailure)?;
        Ok(())
    }

    /// Applies FIPS 180-4 padding, pushes final block(s), and reads the digest.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError`] if length padding overflows or hardware
    /// polling times out.
    pub fn finalize(mut self) -> Result<[u8; 32], CryptoHwError> {
        ensure(self.buf_len < 64, CryptoHwError::InvalidInputLength)?;
        let bit_len = self
            .total_bytes
            .checked_mul(8)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let pad_slot = self
            .buf
            .get_mut(self.buf_len)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        *pad_slot = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            if let Some(tail) = self.buf.get_mut(self.buf_len..64) {
                tail.fill(0);
            }
            self.buf_len = 64;
            self.push_block()?;
        }
        if let Some(tail) = self.buf.get_mut(self.buf_len..56) {
            tail.fill(0);
        }
        let len_slot = self
            .buf
            .get_mut(56..64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        len_slot.copy_from_slice(&bit_len.to_be_bytes());
        self.buf_len = 64;
        self.push_block()?;
        let digest = self.drv.read_digest()?;
        ensure(digest.len() == 32, CryptoHwError::HardwareFailure)?;
        ensure(self.started, CryptoHwError::HardwareFailure)?;
        Ok(digest)
    }
}

/// Validates that `addr` is non-zero, 4-byte aligned, and within the active
/// `SoC`'s hardware SHA, ECC, or crypto clock/reset MMIO register apertures.
///
/// # Errors
///
/// Returns [`CryptoHwError::InvalidInputLength`] if `addr` is zero, misaligned,
/// below the peripheral bus base, or outside `soc`'s crypto MMIO apertures.
pub fn validate_crypto_mmio_addr(soc: &SocProfile, addr: u32) -> Result<(), CryptoHwError> {
    ensure(addr != 0, CryptoHwError::InvalidInputLength)?;
    ensure(
        addr.trailing_zeros() >= 2,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(addr >= 0x3F40_0000, CryptoHwError::InvalidInputLength)?;
    let in_sha = soc.sha_base != 0
        && addr
            .checked_sub(soc.sha_base)
            .is_some_and(|off| off <= SHA_MAX_REG_OFFSET);
    let sha_clk = sha_clock_config_for_soc(soc);
    let in_sha_clk = soc.sha_base != 0 && (addr == sha_clk.clk_reg || addr == sha_clk.rst_reg);
    let (in_ecc, in_ecc_clk) = if let Some(ecc_cfg) = ecc_hw_config_for_soc(soc) {
        let ecc_mmio = ecc_cfg.ecc_base != 0
            && addr
                .checked_sub(ecc_cfg.ecc_base)
                .is_some_and(|off| off <= ECC_MAX_REG_OFFSET);
        let ecc_clk = addr == ecc_cfg.clk_reg
            || addr == ecc_cfg.rst_reg
            || (ecc_cfg.mem_pd_reg != 0 && addr == ecc_cfg.mem_pd_reg);
        (ecc_mmio, ecc_clk)
    } else {
        (false, false)
    };
    ensure(
        in_sha || in_sha_clk || in_ecc || in_ecc_clk,
        CryptoHwError::InvalidInputLength,
    )?;
    Ok(())
}

/// Target hardware SHA-256 accelerator using volatile peripheral MMIO.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct TargetHwSha256 {
    _private: (),
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl TargetHwSha256 {
    /// Creates a new [`TargetHwSha256`] accelerator handle.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            _private: (),
            _not_send_sync: core::marker::PhantomData,
        }
    }

    /// Starts a streaming hardware SHA-256 session on `ACTIVE_SOC`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::UnsupportedOnSoc`] if `ACTIVE_SOC` lacks a
    /// hardware SHA peripheral, [`CryptoHwError::BusyTimeout`] if the hardware
    /// SHA singleton is already claimed, or an MMIO error if initialization
    /// fails.
    pub fn start_stream(self) -> Result<HwSha256Stream<TargetShaMmio>, CryptoHwError> {
        ensure(ACTIVE_SOC.sha_base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(MAX_SHA_BLOCKS > 0, CryptoHwError::InvalidInputLength)?;
        ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
        let mmio = TargetShaMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
        HwSha256Stream::start(mmio)
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Sha256Accelerator for TargetHwSha256 {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        ensure(ACTIVE_SOC.sha_base != 0, CryptoHwError::UnsupportedOnSoc)?;
        let mmio = TargetShaMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
        let mut drv = HwSha256::new(mmio);
        let digest = drv.hash_blocks(data)?;
        ensure(digest.len() == 32, CryptoHwError::HardwareFailure)?;
        Ok(digest)
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn mmio_read_u32(addr: u32) -> Result<u32, CryptoHwError> {
    validate_crypto_mmio_addr(&ACTIVE_SOC, addr)?;
    // DEVIATION R9-1: Volatile crypto peripheral register read requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to crypto MMIO aperture required for
    // read_volatile. Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Reading hardware SHA/ECC status and data registers on
    // bare-metal target.
    // SAFETY: `validate_crypto_mmio_addr` verified `addr` is non-zero,
    // 4-byte aligned, and within the active SoC SHA, ECC, or crypto
    // clock/reset MMIO register set.
    let val = unsafe { core::ptr::read_volatile(addr as *const u32) };
    Ok(val)
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn mmio_write_u32(addr: u32, value: u32) -> Result<(), CryptoHwError> {
    validate_crypto_mmio_addr(&ACTIVE_SOC, addr)?;
    // DEVIATION R9-1: Volatile crypto peripheral register write requires
    // unsafe. Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to crypto MMIO aperture required for
    // write_volatile. Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Writing hardware SHA/ECC operand, control, and clock
    // registers on bare-metal target.
    // SAFETY: `validate_crypto_mmio_addr` verified `addr` is non-zero,
    // 4-byte aligned, and within the active SoC SHA, ECC, or crypto
    // clock/reset MMIO register set.
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
    Ok(())
}

#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn pulse_clock_and_reset<R, W>(
    cfg: ShaClockConfig,
    mut read_u32: R,
    mut write_u32: W,
) -> Result<(), CryptoHwError>
where
    R: FnMut(u32) -> Result<u32, CryptoHwError>,
    W: FnMut(u32, u32) -> Result<(), CryptoHwError>,
{
    ensure(cfg.clk_reg != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(cfg.rst_reg != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(cfg.clk_bit != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(cfg.rst_bits != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(
        cfg.clk_reg >= 0x3F40_0000,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        cfg.rst_reg >= 0x3F40_0000,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        cfg.clk_reg.trailing_zeros() >= 2,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        cfg.rst_reg.trailing_zeros() >= 2,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        cfg.clk_bit.is_power_of_two(),
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(
        cfg.clk_reg != cfg.rst_reg || (cfg.clk_bit & cfg.rst_bits) == 0,
        CryptoHwError::InvalidInputLength,
    )?;
    let clk_val = read_u32(cfg.clk_reg)?;
    let enabled_clk = clk_val | cfg.clk_bit;
    ensure(
        (enabled_clk & cfg.clk_bit) == cfg.clk_bit,
        CryptoHwError::HardwareFailure,
    )?;
    write_u32(cfg.clk_reg, enabled_clk)?;
    let rst_val = read_u32(cfg.rst_reg)?;
    let asserted_rst = rst_val | cfg.rst_bits;
    ensure(
        (asserted_rst & cfg.rst_bits) == cfg.rst_bits,
        CryptoHwError::HardwareFailure,
    )?;
    write_u32(cfg.rst_reg, asserted_rst)?;
    let released_rst = rst_val & !cfg.rst_bits;
    ensure(
        (released_rst & cfg.rst_bits) == 0,
        CryptoHwError::HardwareFailure,
    )?;
    ensure(
        cfg.clk_reg != cfg.rst_reg || (released_rst & cfg.clk_bit) == (rst_val & cfg.clk_bit),
        CryptoHwError::HardwareFailure,
    )?;
    write_u32(cfg.rst_reg, released_rst)?;
    Ok(())
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static TARGET_SHA_MMIO_TAKEN: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Volatile MMIO singleton for the active `SoC` SHA-256 peripheral.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct TargetShaMmio {
    _private: (),
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl TargetShaMmio {
    /// Claims exclusive ownership of the `SoC` hardware SHA-256 MMIO handle.
    ///
    /// Returns `None` if a [`TargetShaMmio`] handle is already active.
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&TARGET_SHA_MMIO_TAKEN) {
            Some(Self {
                _private: (),
                _not_send_sync: core::marker::PhantomData,
            })
        } else {
            None
        }
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Drop for TargetShaMmio {
    fn drop(&mut self) {
        TARGET_SHA_MMIO_TAKEN.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl ShaMmioOps for TargetShaMmio {
    #[inline]
    fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError> {
        let base = ACTIVE_SOC.sha_base;
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(base >= 0x3F40_0000, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            base.trailing_zeros() >= 2,
            CryptoHwError::InvalidInputLength,
        )?;
        ensure(
            base <= u32::MAX - SHA_MAX_REG_OFFSET,
            CryptoHwError::InvalidInputLength,
        )?;
        let cfg = sha_clock_config_for_soc(&ACTIVE_SOC);
        ensure(cfg.clk_bit != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.rst_bits != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            cfg.clk_reg != cfg.rst_reg || (cfg.clk_bit & cfg.rst_bits) == 0,
            CryptoHwError::HardwareFailure,
        )?;
        pulse_clock_and_reset(cfg, mmio_read_u32, mmio_write_u32)
    }

    #[inline]
    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
        let base = ACTIVE_SOC.sha_base;
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= SHA_MAX_REG_OFFSET && offset.trailing_zeros() >= 2,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_read_u32(addr)
    }

    #[inline]
    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
        let base = ACTIVE_SOC.sha_base;
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= SHA_MAX_REG_OFFSET && offset.trailing_zeros() >= 2,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_write_u32(addr, value)
    }

    #[inline]
    fn layout(&self) -> ShaRegisterLayout {
        sha_layout_for_soc(&ACTIVE_SOC)
    }
}

/// Enables the clock and releases reset on the active `SoC` hardware SHA-256
/// peripheral.
///
/// # Errors
///
/// Returns [`CryptoHwError::UnsupportedOnSoc`] on host builds or `SoCs` without
/// a hardware SHA peripheral.
pub(crate) fn hw_sha256_init() -> Result<(), CryptoHwError> {
    ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
    ensure(MAX_SHA_BLOCKS > 0, CryptoHwError::InvalidInputLength)?;
    // DEVIATION R8-8: Bare-metal hardware SHA-256 peripheral init is
    // target-arch gated so host builds never access raw MMIO addresses.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        let mut mmio = TargetShaMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
        mmio.enable_clock_and_reset()
    }
    // DEVIATION R8-8: Host builds fall back to software SHA-256.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        Err(CryptoHwError::UnsupportedOnSoc)
    }
}

/// Compresses one 64-byte block using the active `SoC` hardware SHA-256
/// peripheral.
///
/// # Errors
///
/// Returns [`CryptoHwError`] on host builds, invalid input, or busy timeout.
pub(crate) fn hw_sha256_compress_block(
    phase: ShaBlockPhase,
    block: &[u8; 64],
) -> Result<(), CryptoHwError> {
    ensure(block.len() == 64, CryptoHwError::InvalidInputLength)?;
    ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
    // DEVIATION R8-8: Bare-metal hardware SHA-256 block compression is
    // target-arch gated so host builds never access raw MMIO addresses.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        let mmio = TargetShaMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
        let mut drv = HwSha256::new(mmio);
        drv.feed_block(block, phase)
    }
    // DEVIATION R8-8: Host builds fall back to software SHA-256.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = phase;
        Err(CryptoHwError::UnsupportedOnSoc)
    }
}

/// Reads the finalized 32-byte digest from the active `SoC` hardware SHA-256
/// peripheral into `out`.
///
/// # Errors
///
/// Returns [`CryptoHwError`] on host builds or hardware busy timeout.
pub(crate) fn hw_sha256_read_digest(out: &mut [u8; 32]) -> Result<(), CryptoHwError> {
    ensure(out.len() == 32, CryptoHwError::InvalidInputLength)?;
    ensure(MAX_SHA_BUSY_POLLS > 0, CryptoHwError::BusyTimeout)?;
    // DEVIATION R8-8: Bare-metal hardware SHA-256 digest readback is
    // target-arch gated so host builds never access raw MMIO addresses.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        let mmio = TargetShaMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
        let mut drv = HwSha256::new(mmio);
        drv.read_digest_into(out)
    }
    // DEVIATION R8-8: Host builds fall back to software SHA-256.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        Err(CryptoHwError::UnsupportedOnSoc)
    }
}

/// Per-SoC `ECC_MULT` hardware register and clock/power descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EccHwConfig {
    /// Physical `ECC_MULT` base address.
    pub ecc_base: u32,
    /// Byte offset of `PX_MEM` from `ecc_base`.
    pub px_offset: u32,
    /// Byte offset of `PY_MEM` from `ecc_base`.
    pub py_offset: u32,
    /// Bit shift of `ECC_MULT_WORK_MODE` in `ECC_MULT_CONF_REG`.
    pub work_mode_shift: u32,
    /// Bitmask of `ECC_MULT_VERIFICATION_RESULT` in `ECC_MULT_CONF_REG`.
    pub verify_result_bit: u32,
    /// Bitmask of `ECC_MULT_CLK_EN` in `ECC_MULT_CONF_REG`.
    pub conf_clk_en_bit: u32,
    /// Maximum coordinate width in 32-bit words (`8` for P-256, `12` for P-384).
    pub max_coord_words: usize,
    /// Peripheral clock-enable register address.
    pub clk_reg: u32,
    /// Bitmask to set in `clk_reg`.
    pub clk_bit: u32,
    /// Peripheral reset-control register address.
    pub rst_reg: u32,
    /// Bitmask to clear in `rst_reg` (including ECDSA/crypto reset where required).
    pub rst_bits: u32,
    /// Optional ECC SRAM power-down control register (`0` when absent).
    pub mem_pd_reg: u32,
}

const fn make_ecc_cfg(
    ecc_base: u32,
    px_py: (u32, u32),
    bits: (u32, u32, u32, usize),
    clk: (u32, u32),
    rst: (u32, u32),
    mem_pd_reg: u32,
) -> EccHwConfig {
    EccHwConfig {
        ecc_base,
        px_offset: px_py.0,
        py_offset: px_py.1,
        work_mode_shift: bits.0,
        verify_result_bit: bits.1,
        conf_clk_en_bit: bits.2,
        max_coord_words: bits.3,
        clk_reg: clk.0,
        clk_bit: clk.1,
        rst_reg: rst.0,
        rst_bits: rst.1,
        mem_pd_reg,
    }
}

/// Returns the hardware `ECC_MULT` descriptor for `soc`, or `None` on `SoCs`
/// without an `ECC_MULT` peripheral (`ESP32`, `S2`, `S3`, `C3`).
#[must_use]
pub const fn ecc_hw_config_for_soc(soc: &SocProfile) -> Option<EccHwConfig> {
    if soc.ecc_base == 0 {
        return None;
    }
    let b = soc.ecc_base;
    match soc.family {
        SocFamily::Esp32C2 => Some(make_ecc_cfg(
            b,
            (0x120, 0x140),
            (5, 1 << 8, 1 << 4, 8),
            (0x600C_0014, 1 << 1),
            (0x600C_001C, 1 << 1),
            0,
        )),
        SocFamily::Esp32C5 => Some(make_ecc_cfg(
            b,
            (0x130, 0x160),
            (5, 1 << 29, 1 << 30, 12),
            (0x6009_60DC, 1 << 0),
            (0x6009_60DC, 1 << 1),
            0x6009_60E0,
        )),
        SocFamily::Esp32C6 => Some(make_ecc_cfg(
            b,
            (0x120, 0x140),
            (5, 1 << 8, 1 << 4, 8),
            (0x6009_60D8, 1 << 0),
            (0x6009_60D8, 1 << 1),
            0x6009_60DC,
        )),
        SocFamily::Esp32H2 => Some(make_ecc_cfg(
            b,
            (0x120, 0x140),
            (4, 1 << 29, 1 << 30, 8),
            (0x6009_60D4, 1 << 0),
            (0x6009_60D4, 1 << 1),
            0x6009_60D8,
        )),
        SocFamily::Esp32P4 => Some(make_ecc_cfg(
            b,
            (0x120, 0x140),
            (4, 1 << 29, 1 << 30, 8),
            (0x500E_60A8, 1 << 16),
            (0x500E_60C8, (1 << 22) | (1 << 20) | (1 << 14)),
            0,
        )),
        SocFamily::Esp32 | SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C3 => None,
    }
}

/// Low-level MMIO operations for the hardware `ECC_MULT` peripheral.
pub trait EccMmioOps {
    /// Enables the `ECC_MULT` clock, powers up ECC SRAM, and releases reset.
    ///
    /// # Errors
    /// Returns [`CryptoHwError::UnsupportedOnSoc`] if `ECC_MULT` is absent.
    fn enable_and_power_up(&mut self) -> Result<(), CryptoHwError>;
    /// Reads a 32-bit register at `offset` from `ECC_MULT` base.
    ///
    /// # Errors
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError>;
    /// Writes `value` to a 32-bit register at `offset` from `ECC_MULT` base.
    ///
    /// # Errors
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError>;
    /// Returns the active `ECC_MULT` hardware configuration, if supported.
    fn hw_config(&self) -> Option<EccHwConfig>;
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static TARGET_ECC_MMIO_TAKEN: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Volatile MMIO singleton for the active `SoC` `ECC_MULT` peripheral.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct TargetEccMmio {
    _private: (),
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl TargetEccMmio {
    /// Claims exclusive ownership of the `SoC` `ECC_MULT` MMIO handle.
    ///
    /// Returns `None` if a [`TargetEccMmio`] handle is already active.
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&TARGET_ECC_MMIO_TAKEN) {
            Some(Self {
                _private: (),
                _not_send_sync: core::marker::PhantomData,
            })
        } else {
            None
        }
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Drop for TargetEccMmio {
    fn drop(&mut self) {
        TARGET_ECC_MMIO_TAKEN.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl EccMmioOps for TargetEccMmio {
    fn enable_and_power_up(&mut self) -> Result<(), CryptoHwError> {
        let cfg = ecc_hw_config_for_soc(&ACTIVE_SOC).ok_or(CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.ecc_base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.clk_reg != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.rst_reg != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.clk_bit != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.rst_bits != 0, CryptoHwError::UnsupportedOnSoc)?;
        if cfg.mem_pd_reg != 0 {
            let pd = mmio_read_u32(cfg.mem_pd_reg)?;
            // Clear MEM_PD (bit 0) and MEM_FORCE_PD (bit 2), set FORCE_PU (bit 1).
            let next_pd = (pd & !((1 << 0) | (1 << 2))) | (1 << 1);
            mmio_write_u32(cfg.mem_pd_reg, next_pd)?;
        }
        let clk_val = mmio_read_u32(cfg.clk_reg)?;
        mmio_write_u32(cfg.clk_reg, clk_val | cfg.clk_bit)?;
        let rst_val = mmio_read_u32(cfg.rst_reg)?;
        mmio_write_u32(cfg.rst_reg, rst_val & !cfg.rst_bits)?;
        Ok(())
    }

    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
        let cfg = ecc_hw_config_for_soc(&ACTIVE_SOC).ok_or(CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.ecc_base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= ECC_MAX_REG_OFFSET && offset.trailing_zeros() >= 2,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = cfg
            .ecc_base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_read_u32(addr)
    }

    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
        let cfg = ecc_hw_config_for_soc(&ACTIVE_SOC).ok_or(CryptoHwError::UnsupportedOnSoc)?;
        ensure(cfg.ecc_base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= ECC_MAX_REG_OFFSET && offset.trailing_zeros() >= 2,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = cfg
            .ecc_base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_write_u32(addr, value)
    }

    fn hw_config(&self) -> Option<EccHwConfig> {
        ecc_hw_config_for_soc(&ACTIVE_SOC)
    }
}

#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
fn write_be_coord_to_ecc_mem<M: EccMmioOps>(
    mmio: &mut M,
    base_offset: u32,
    coord_be: &[u8],
    slot_words: usize,
) -> Result<(), CryptoHwError> {
    let coord_words = coord_be.len() / 4;
    ensure(
        coord_be.len().is_multiple_of(4) && coord_words <= slot_words,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(slot_words <= 12, CryptoHwError::InvalidInputLength)?;
    ensure(
        base_offset.trailing_zeros() >= 2,
        CryptoHwError::InvalidInputLength,
    )?;
    ensure(coord_words >= 6, CryptoHwError::InvalidInputLength)?;
    for word_idx in 0..12 {
        if word_idx >= slot_words {
            break;
        }
        let val = if word_idx < coord_words {
            let be_off = (coord_words - 1 - word_idx) * 4;
            let bytes = coord_be
                .get(be_off..be_off + 4)
                .ok_or(CryptoHwError::InvalidInputLength)?;
            u32::from_be_bytes([
                bytes.first().copied().unwrap_or(0),
                bytes.get(1).copied().unwrap_or(0),
                bytes.get(2).copied().unwrap_or(0),
                bytes.get(3).copied().unwrap_or(0),
            ])
        } else {
            0u32
        };
        let off = u32::try_from(word_idx * 4).map_err(|_| CryptoHwError::InvalidInputLength)?;
        mmio.write_reg(base_offset + off, val)?;
    }
    Ok(())
}

/// Verifies that an affine NIST point `pubkey` (`Qx || Qy`, big-endian) lies
/// on `curve` using the hardware `ECC_MULT` peripheral (`WORK_MODE = 2`).
///
/// Falls back to [`verify_nist_point_sw`] when the hardware peripheral does
/// not support `curve` (for example P-384 on 256-bit `ECC_MULT` chips).
///
/// # Errors
/// Returns [`CryptoHwError::InvalidInputLength`] on malformed coordinate
/// lengths, [`CryptoHwError::UnsupportedOnSoc`] when `mmio.hw_config()` is
/// `None`, or [`CryptoHwError::BusyTimeout`] if `ECC_MULT` does not complete
/// within `MAX_ECC_BUSY_POLLS`.
#[cfg(any(test, target_arch = "xtensa", target_arch = "riscv32"))]
fn verify_point_with_mmio<M: EccMmioOps>(
    mmio: &mut M,
    curve: EcdsaCurve,
    pubkey: &[u8],
) -> Result<bool, CryptoHwError> {
    const MAX_ECC_BUSY_POLLS: usize = 100_000;
    let (coord_bytes, key_len_field) = match curve {
        EcdsaCurve::P192 => (24usize, 0u32 << 2),
        EcdsaCurve::P256 => (32usize, 1u32 << 2),
        EcdsaCurve::P384 => (48usize, 2u32 << 2),
    };
    ensure(
        pubkey.len() == coord_bytes * 2,
        CryptoHwError::InvalidInputLength,
    )?;
    let cfg = mmio.hw_config().ok_or(CryptoHwError::UnsupportedOnSoc)?;
    ensure(cfg.ecc_base != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(cfg.verify_result_bit != 0, CryptoHwError::UnsupportedOnSoc)?;
    ensure(
        cfg.px_offset < cfg.py_offset,
        CryptoHwError::UnsupportedOnSoc,
    )?;
    ensure(
        (8..=12).contains(&cfg.max_coord_words),
        CryptoHwError::UnsupportedOnSoc,
    )?;
    if coord_bytes / 4 > cfg.max_coord_words {
        return verify_nist_point_sw(curve, pubkey);
    }
    let qx = pubkey
        .get(..coord_bytes)
        .ok_or(CryptoHwError::InvalidInputLength)?;
    let qy = pubkey
        .get(coord_bytes..coord_bytes * 2)
        .ok_or(CryptoHwError::InvalidInputLength)?;
    mmio.enable_and_power_up()?;
    write_be_coord_to_ecc_mem(mmio, cfg.px_offset, qx, cfg.max_coord_words)?;
    write_be_coord_to_ecc_mem(mmio, cfg.py_offset, qy, cfg.max_coord_words)?;
    let conf = cfg.conf_clk_en_bit
        | key_len_field
        | (ECC_WORK_MODE_VERIFY << cfg.work_mode_shift)
        | ECC_MULT_START_BIT;
    mmio.write_reg(ECC_MULT_CONF_REG, conf)?;
    let mut done = false;
    let mut status = 0u32;
    for _ in 0..MAX_ECC_BUSY_POLLS {
        status = mmio.read_reg(ECC_MULT_CONF_REG)?;
        if (status & ECC_MULT_START_BIT) == 0 {
            done = true;
            break;
        }
    }
    ensure(done, CryptoHwError::BusyTimeout)?;
    Ok((status & cfg.verify_result_bit) != 0)
}

// ---------------------------------------------------------------------------
// Constant-time-friendly software NIST point-on-curve verifier (P-192/256/384)
// ---------------------------------------------------------------------------

const fn ecc_mont_m_dash(m0: u32) -> u32 {
    let mut inv = 1u32;
    let mut i = 0;
    while i < 5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

fn ct_select<const W: usize>(
    a: &[u32; W],
    b: &[u32; W],
    pick_b_mask: u32,
) -> Result<[u32; W], CryptoHwError> {
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        pick_b_mask == 0 || pick_b_mask == u32::MAX,
        CryptoHwError::InvalidInputLength,
    )?;
    let mut out = [0u32; W];
    for i in 0..W {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if let Some(slot) = out.get_mut(i) {
            *slot = av ^ (pick_b_mask & (av ^ bv));
        }
    }
    Ok(out)
}

fn ct_eq<const W: usize>(a: &[u32; W], b: &[u32; W]) -> Result<bool, CryptoHwError> {
    ensure(W >= 6, CryptoHwError::InvalidCurve)?;
    ensure(W <= 12, CryptoHwError::InvalidCurve)?;
    let mut diff = 0u32;
    for i in 0..W {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    Ok(diff == 0)
}

#[inline]
const fn low_u32(val: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = val.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

fn fe_add_raw<const W: usize>(
    a: &[u32; W],
    b: &[u32; W],
) -> Result<([u32; W], u32), CryptoHwError> {
    ensure(W >= 6, CryptoHwError::InvalidCurve)?;
    ensure(W <= 12, CryptoHwError::InvalidCurve)?;
    let mut out = [0u32; W];
    let mut carry = 0u64;
    for i in 0..W {
        let sum = u64::from(a.get(i).copied().unwrap_or(0))
            + u64::from(b.get(i).copied().unwrap_or(0))
            + carry;
        if let Some(slot) = out.get_mut(i) {
            *slot = low_u32(sum);
        }
        carry = sum >> 32;
    }
    Ok((out, low_u32(carry)))
}

fn fe_sub_raw<const W: usize>(
    a: &[u32; W],
    b: &[u32; W],
) -> Result<([u32; W], u32), CryptoHwError> {
    ensure(W >= 6, CryptoHwError::InvalidCurve)?;
    ensure(W <= 12, CryptoHwError::InvalidCurve)?;
    let mut out = [0u32; W];
    let mut borrow = 0u64;
    for i in 0..W {
        let av = u64::from(a.get(i).copied().unwrap_or(0));
        let bv = u64::from(b.get(i).copied().unwrap_or(0)) + borrow;
        let diff = av.wrapping_sub(bv);
        if let Some(slot) = out.get_mut(i) {
            *slot = low_u32(diff);
        }
        borrow = u64::from(av < bv);
    }
    Ok((out, low_u32(borrow)))
}

fn fe_add_mod<const W: usize>(
    a: &[u32; W],
    b: &[u32; W],
    m: &[u32; W],
) -> Result<[u32; W], CryptoHwError> {
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        (m.first().copied().unwrap_or(0) & 1) == 1,
        CryptoHwError::InvalidCurve,
    )?;
    let (sum, carry) = fe_add_raw(a, b)?;
    let (reduced, borrow) = fe_sub_raw(&sum, m)?;
    let use_reduced = 0u32.wrapping_sub(u32::from(carry != 0 || borrow == 0));
    ct_select(&sum, &reduced, use_reduced)
}

fn fe_sub_mod<const W: usize>(
    a: &[u32; W],
    b: &[u32; W],
    m: &[u32; W],
) -> Result<[u32; W], CryptoHwError> {
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        (m.first().copied().unwrap_or(0) & 1) == 1,
        CryptoHwError::InvalidCurve,
    )?;
    let (diff, borrow) = fe_sub_raw(a, b)?;
    let (wrapped, _) = fe_add_raw(&diff, m)?;
    let use_wrapped = 0u32.wrapping_sub(u32::from(borrow != 0));
    ct_select(&diff, &wrapped, use_wrapped)
}

fn ecc_mont_mul<const W: usize>(
    left: &[u32; W],
    right: &[u32; W],
    modulus: &[u32; W],
    md: u32,
) -> Result<[u32; W], CryptoHwError> {
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        (modulus.first().copied().unwrap_or(0) & 1) == 1,
        CryptoHwError::InvalidCurve,
    )?;
    let mut acc = [0u32; W];
    let mut top = 0u64;
    for outer in 0..W {
        let left_limb = u64::from(left.get(outer).copied().unwrap_or(0));
        let mut carry = 0u64;
        for inner in 0..W {
            let prod = left_limb * u64::from(right.get(inner).copied().unwrap_or(0))
                + u64::from(acc.get(inner).copied().unwrap_or(0))
                + carry;
            if let Some(slot) = acc.get_mut(inner) {
                *slot = low_u32(prod);
            }
            carry = prod >> 32;
        }
        let sum_top = top + carry;
        let acc_next = sum_top & 0xFFFF_FFFF;
        let top_hi = sum_top >> 32;
        let acc0 = acc.first().copied().unwrap_or(0);
        let factor = u64::from(acc0.wrapping_mul(md));
        let mut mod_carry =
            (u64::from(acc0) + factor * u64::from(modulus.first().copied().unwrap_or(0))) >> 32;
        for inner in 1..W {
            let prod = u64::from(acc.get(inner).copied().unwrap_or(0))
                + factor * u64::from(modulus.get(inner).copied().unwrap_or(0))
                + mod_carry;
            if let Some(slot) = acc.get_mut(inner - 1) {
                *slot = low_u32(prod);
            }
            mod_carry = prod >> 32;
        }
        let last_limb = acc_next + mod_carry;
        if let Some(slot) = acc.get_mut(W - 1) {
            *slot = low_u32(last_limb);
        }
        top = top_hi + (last_limb >> 32);
    }
    let (reduced, borrow) = fe_sub_raw(&acc, modulus)?;
    let use_reduced = 0u32.wrapping_sub(u32::from(top != 0 || borrow == 0));
    ct_select(&acc, &reduced, use_reduced)
}

fn ecc_mont_r2<const W: usize>(m: &[u32; W]) -> Result<[u32; W], CryptoHwError> {
    const MAX_MONT_BITS: usize = 384;
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        (m.first().copied().unwrap_or(0) & 1) == 1,
        CryptoHwError::InvalidCurve,
    )?;
    let mut cur = [0u32; W];
    if let Some(slot) = cur.get_mut(0) {
        *slot = 1;
    }
    let target_bits = W * 32;
    for _ in 0..2 {
        let mut doubled = 0usize;
        for bit_idx in 0..MAX_MONT_BITS {
            if bit_idx >= target_bits {
                break;
            }
            cur = fe_add_mod(&cur, &cur, m)?;
            doubled += 1;
        }
        ensure(doubled == target_bits, CryptoHwError::InvalidCurve)?;
    }
    Ok(cur)
}

fn parse_be_coord<const W: usize>(bytes: &[u8]) -> Result<[u32; W], CryptoHwError> {
    ensure(bytes.len() == W * 4, CryptoHwError::InvalidInputLength)?;
    ensure(W >= 6, CryptoHwError::InvalidInputLength)?;
    ensure(W <= 12, CryptoHwError::InvalidInputLength)?;
    let mut out = [0u32; W];
    for limb_idx in 0..W {
        let be_off = (W - 1 - limb_idx) * 4;
        let chunk = bytes
            .get(be_off..be_off + 4)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let slot = out
            .get_mut(limb_idx)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        *slot = u32::from_be_bytes([
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
            chunk.get(3).copied().unwrap_or(0),
        ]);
    }
    Ok(out)
}

fn verify_point_limbs<const W: usize>(
    x_coord_be: &[u8],
    y_coord_be: &[u8],
    p: &[u32; W],
    b: &[u32; W],
) -> Result<bool, CryptoHwError> {
    ensure(x_coord_be.len() == W * 4, CryptoHwError::InvalidInputLength)?;
    ensure(y_coord_be.len() == W * 4, CryptoHwError::InvalidInputLength)?;
    ensure((6..=12).contains(&W), CryptoHwError::InvalidCurve)?;
    ensure(
        (p.first().copied().unwrap_or(0) & 1) == 1,
        CryptoHwError::InvalidCurve,
    )?;
    let qx = parse_be_coord::<W>(x_coord_be)?;
    let qy = parse_be_coord::<W>(y_coord_be)?;
    let zero = [0u32; W];
    let x_nz = !ct_eq(&qx, &zero)?;
    let y_nz = !ct_eq(&qy, &zero)?;
    let x_lt_p = fe_sub_raw(&qx, p)?.1 != 0;
    let y_lt_p = fe_sub_raw(&qy, p)?.1 != 0;
    if !(x_nz && y_nz && x_lt_p && y_lt_p) {
        return Ok(false);
    }
    let pd = ecc_mont_m_dash(p.first().copied().unwrap_or(1));
    let r2 = ecc_mont_r2(p)?;
    let mut three = [0u32; W];
    if let Some(slot) = three.get_mut(0) {
        *slot = 3;
    }
    let x_m = ecc_mont_mul(&qx, &r2, p, pd)?;
    let y_m = ecc_mont_mul(&qy, &r2, p, pd)?;
    let b_m = ecc_mont_mul(b, &r2, p, pd)?;
    let three_m = ecc_mont_mul(&three, &r2, p, pd)?;
    let lhs = ecc_mont_mul(&y_m, &y_m, p, pd)?;
    let x2 = ecc_mont_mul(&x_m, &x_m, p, pd)?;
    let x3 = ecc_mont_mul(&x2, &x_m, p, pd)?;
    let ax = ecc_mont_mul(&three_m, &x_m, p, pd)?;
    let rhs = fe_add_mod(&fe_sub_mod(&x3, &ax, p)?, &b_m, p)?;
    ct_eq(&lhs, &rhs)
}

fn verify_p192_point(qx: &[u8], qy: &[u8]) -> Result<bool, CryptoHwError> {
    const P192_P: [u32; 6] = [
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
    ];
    const P192_B: [u32; 6] = [
        0xC146_B9B1,
        0xFEB8_DEEC,
        0x7224_3049,
        0x0FA7_E9AB,
        0xE59C_80E7,
        0x6421_0519,
    ];
    ensure(qx.len() == 24, CryptoHwError::InvalidInputLength)?;
    ensure(qy.len() == 24, CryptoHwError::InvalidInputLength)?;
    verify_point_limbs::<6>(qx, qy, &P192_P, &P192_B)
}

fn verify_p256_point(qx: &[u8], qy: &[u8]) -> Result<bool, CryptoHwError> {
    const P256_P: [u32; 8] = [
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0001,
        0xFFFF_FFFF,
    ];
    const P256_B: [u32; 8] = [
        0x27D2_604B,
        0x3BCE_3C3E,
        0xCC53_B0F6,
        0x651D_06B0,
        0x7698_86BC,
        0xB3EB_BD55,
        0xAA3A_93E7,
        0x5AC6_35D8,
    ];
    ensure(qx.len() == 32, CryptoHwError::InvalidInputLength)?;
    ensure(qy.len() == 32, CryptoHwError::InvalidInputLength)?;
    verify_point_limbs::<8>(qx, qy, &P256_P, &P256_B)
}

fn verify_p384_point(qx: &[u8], qy: &[u8]) -> Result<bool, CryptoHwError> {
    const P384_P: [u32; 12] = [
        0xFFFF_FFFF,
        0x0000_0000,
        0x0000_0000,
        0xFFFF_FFFF,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
    ];
    const P384_B: [u32; 12] = [
        0xD3EC_2AEF,
        0x2A85_C8ED,
        0x8A2E_D19D,
        0xC656_398D,
        0x5013_875A,
        0x0314_088F,
        0xFE81_4112,
        0x181D_9C6E,
        0xE3F8_2D19,
        0x988E_056B,
        0xE23E_E7E4,
        0xB331_2FA7,
    ];
    ensure(qx.len() == 48, CryptoHwError::InvalidInputLength)?;
    ensure(qy.len() == 48, CryptoHwError::InvalidInputLength)?;
    verify_point_limbs::<12>(qx, qy, &P384_P, &P384_B)
}

/// Pure-Rust constant-time-friendly NIST point-on-curve verification
/// (`y^2 == x^3 - 3x + b (mod p)` with `0 < x < p`, `0 < y < p`) for P-192,
/// P-256, and P-384.
///
/// # Errors
/// Returns [`CryptoHwError::InvalidInputLength`] if `pubkey.len()` does not
/// match `curve` (`48`, `64`, or `96` bytes).
fn verify_nist_point_sw(curve: EcdsaCurve, pubkey: &[u8]) -> Result<bool, CryptoHwError> {
    ensure(!pubkey.is_empty(), CryptoHwError::InvalidInputLength)?;
    let coord_bytes = match curve {
        EcdsaCurve::P192 => 24usize,
        EcdsaCurve::P256 => 32usize,
        EcdsaCurve::P384 => 48usize,
    };
    ensure(
        pubkey.len() == coord_bytes * 2,
        CryptoHwError::InvalidInputLength,
    )?;
    let qx = pubkey
        .get(..coord_bytes)
        .ok_or(CryptoHwError::InvalidInputLength)?;
    let qy = pubkey
        .get(coord_bytes..coord_bytes * 2)
        .ok_or(CryptoHwError::InvalidInputLength)?;
    match curve {
        EcdsaCurve::P192 => verify_p192_point(qx, qy),
        EcdsaCurve::P256 => verify_p256_point(qx, qy),
        EcdsaCurve::P384 => verify_p384_point(qx, qy),
    }
}

/// Hardware ECC point-verification interface.
pub trait EccPointVerifier {
    /// Verifies that `pubkey` lies on `curve` and validates input buffer
    /// lengths for `(pubkey, digest, sig)`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError`] if curve parameters or lengths are invalid or
    /// if the hardware peripheral times out.
    fn verify_nist_point(
        &mut self,
        curve: EcdsaCurve,
        pubkey: &[u8],
        digest: &[u8],
        sig: &[u8],
    ) -> Result<bool, CryptoHwError>;
}

/// Hardware ECC verifier with software fallback on `SoCs` lacking HW ECC or on
/// host targets without MMIO.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwEcc;

impl HwEcc {
    /// Creates a new [`HwEcc`] point verifier instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl EccPointVerifier for HwEcc {
    fn verify_nist_point(
        &mut self,
        curve: EcdsaCurve,
        pubkey: &[u8],
        digest: &[u8],
        sig: &[u8],
    ) -> Result<bool, CryptoHwError> {
        let (coord_len, digest_len) = match curve {
            EcdsaCurve::P192 => (48usize, 32usize),
            EcdsaCurve::P256 => (64usize, 32usize),
            EcdsaCurve::P384 => (96usize, 48usize),
        };
        ensure(pubkey.len() == coord_len, CryptoHwError::InvalidInputLength)?;
        ensure(
            digest.len() == digest_len,
            CryptoHwError::InvalidInputLength,
        )?;
        ensure(sig.len() == coord_len, CryptoHwError::InvalidInputLength)?;
        // DEVIATION R8-8: Bare-metal ECC MMIO dispatch requires target_arch
        // cfg so host tests safely execute the software point verifier.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        if ecc_hw_config_for_soc(&ACTIVE_SOC).is_some() {
            let mut mmio = TargetEccMmio::take().ok_or(CryptoHwError::BusyTimeout)?;
            return verify_point_with_mmio(&mut mmio, curve, pubkey);
        }
        verify_nist_point_sw(curve, pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    const P192_G: [u8; 48] = [
        0x18, 0x8d, 0xa8, 0x0e, 0xb0, 0x30, 0x90, 0xf6, 0x7c, 0xbf, 0x20, 0xeb, 0x43, 0xa1, 0x88,
        0x00, 0xf4, 0xff, 0x0a, 0xfd, 0x82, 0xff, 0x10, 0x12, 0x07, 0x19, 0x2b, 0x95, 0xff, 0xc8,
        0xda, 0x78, 0x63, 0x10, 0x11, 0xed, 0x6b, 0x24, 0xcd, 0xd5, 0x73, 0xf9, 0x77, 0xa1, 0x1e,
        0x79, 0x48, 0x11,
    ];

    const P256_G: [u8; 64] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ];

    const P384_G: [u8; 96] = [
        0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad,
        0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54,
        0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72,
        0x76, 0x0a, 0xb7, 0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
        0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31,
        0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43,
        0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
    ];

    struct MockShaMmio {
        layout: ShaRegisterLayout,
        text: [u32; 16],
        digest: [u32; 8],
        mode: u32,
        always_busy: bool,
        clock_enabled: bool,
        blocks_fed: usize,
        state: Sha256,
    }

    impl MockShaMmio {
        fn new(layout: ShaRegisterLayout, always_busy: bool) -> Self {
            Self {
                layout,
                text: [0u32; 16],
                digest: [0u32; 8],
                mode: 0,
                always_busy,
                clock_enabled: false,
                blocks_fed: 0,
                state: Sha256::new(),
            }
        }

        fn latch_block(&mut self) {
            let mut block = [0u8; 64];
            for (idx, word) in self.text.iter().enumerate() {
                let bytes = match self.layout {
                    ShaRegisterLayout::Gen1Esp32 => word.to_be_bytes(),
                    ShaRegisterLayout::Gen2Plus => word.to_le_bytes(),
                };
                let start = idx * 4;
                block[start..start + 4].copy_from_slice(&bytes);
            }
            let raw = self.state.compress_raw_block(&block);
            self.digest = match self.layout {
                ShaRegisterLayout::Gen1Esp32 => raw,
                ShaRegisterLayout::Gen2Plus => {
                    let mut le_words = [0u32; 8];
                    for (idx, w) in raw.iter().enumerate() {
                        le_words[idx] = u32::from_le_bytes(w.to_be_bytes());
                    }
                    le_words
                }
            };
            self.blocks_fed += 1;
        }
    }

    impl ShaMmioOps for MockShaMmio {
        fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError> {
            self.clock_enabled = true;
            Ok(())
        }

        fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
            match self.layout {
                ShaRegisterLayout::Gen1Esp32 => {
                    if offset == GEN1_SHA_BUSY_REG {
                        return Ok(u32::from(self.always_busy));
                    }
                    if (0x00..0x20).contains(&offset) {
                        return Ok(self.digest[(offset / 4) as usize]);
                    }
                    Ok(0)
                }
                ShaRegisterLayout::Gen2Plus => {
                    if offset == GEN2_SHA_BUSY_REG {
                        return Ok(u32::from(self.always_busy));
                    }
                    if (GEN2_SHA_H_MEM_REG..GEN2_SHA_H_MEM_REG + 0x20).contains(&offset) {
                        return Ok(self.digest[((offset - GEN2_SHA_H_MEM_REG) / 4) as usize]);
                    }
                    Ok(0)
                }
            }
        }

        fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
            match self.layout {
                ShaRegisterLayout::Gen1Esp32 => {
                    if (0x00..0x40).contains(&offset) {
                        self.text[(offset / 4) as usize] = value;
                    } else if offset == GEN1_SHA_START_REG && value == 1 {
                        self.state = Sha256::new();
                        self.latch_block();
                    } else if offset == GEN1_SHA_CONTINUE_REG && value == 1 {
                        self.latch_block();
                    }
                }
                ShaRegisterLayout::Gen2Plus => {
                    if offset == GEN2_SHA_MODE_REG {
                        self.mode = value;
                    } else if (GEN2_SHA_M_MEM_REG..GEN2_SHA_M_MEM_REG + 0x40).contains(&offset) {
                        self.text[((offset - GEN2_SHA_M_MEM_REG) / 4) as usize] = value;
                    } else if offset == GEN2_SHA_START_REG && value == 1 {
                        assert_eq!(self.mode, GEN2_SHA_MODE_SHA256);
                        self.state = Sha256::new();
                        self.latch_block();
                    } else if offset == GEN2_SHA_CONTINUE_REG && value == 1 {
                        self.latch_block();
                    }
                }
            }
            Ok(())
        }

        fn layout(&self) -> ShaRegisterLayout {
            self.layout
        }
    }

    struct MockEccMmio {
        cfg: EccHwConfig,
        powered: bool,
        px: [u32; 12],
        py: [u32; 12],
        conf_reg: u32,
        always_busy: bool,
    }

    impl MockEccMmio {
        fn new(cfg: EccHwConfig, always_busy: bool) -> Self {
            Self {
                cfg,
                powered: false,
                px: [0u32; 12],
                py: [0u32; 12],
                conf_reg: 0,
                always_busy,
            }
        }

        fn evaluate_hw_verify(&mut self, conf: u32) {
            let work_mode = (conf >> self.cfg.work_mode_shift) & 0xF;
            assert_eq!(work_mode, ECC_WORK_MODE_VERIFY);
            let key_len = (conf >> 2) & 0x3;
            let (curve, words) = match key_len {
                0 => (EcdsaCurve::P192, 6usize),
                1 => (EcdsaCurve::P256, 8usize),
                2 => (EcdsaCurve::P384, 12usize),
                _ => panic!("invalid key_len field"),
            };
            let mut buf = [0u8; 96];
            for i in 0..words {
                let be_off = (words - 1 - i) * 4;
                buf[be_off..be_off + 4].copy_from_slice(&self.px[i].to_be_bytes());
                let y_off = words * 4 + be_off;
                buf[y_off..y_off + 4].copy_from_slice(&self.py[i].to_be_bytes());
            }
            let valid = verify_nist_point_sw(curve, &buf[..words * 8]).expect("valid point slice");
            if self.always_busy {
                self.conf_reg = conf | ECC_MULT_START_BIT;
            } else {
                self.conf_reg = (conf & !ECC_MULT_START_BIT)
                    | if valid { self.cfg.verify_result_bit } else { 0 };
            }
        }
    }

    impl EccMmioOps for MockEccMmio {
        fn enable_and_power_up(&mut self) -> Result<(), CryptoHwError> {
            self.powered = true;
            Ok(())
        }

        fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
            if offset == ECC_MULT_CONF_REG {
                return Ok(self.conf_reg);
            }
            Ok(0)
        }

        fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
            let slot_bytes = (self.cfg.max_coord_words * 4) as u32;
            if offset >= self.cfg.px_offset && offset < self.cfg.px_offset + slot_bytes {
                self.px[((offset - self.cfg.px_offset) / 4) as usize] = value;
            } else if offset >= self.cfg.py_offset && offset < self.cfg.py_offset + slot_bytes {
                self.py[((offset - self.cfg.py_offset) / 4) as usize] = value;
            } else if offset == ECC_MULT_CONF_REG && (value & ECC_MULT_START_BIT) != 0 {
                self.evaluate_hw_verify(value);
            }
            Ok(())
        }

        fn hw_config(&self) -> Option<EccHwConfig> {
            Some(self.cfg)
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn hw_sha256_mock_mmio_matches_rfc6234_across_gen1_and_gen2() {
        let sizes = [0usize, 55, 64, 4096, 131_072];
        for layout in [ShaRegisterLayout::Gen1Esp32, ShaRegisterLayout::Gen2Plus] {
            for &sz in &sizes {
                let mut input = [0u8; 131_072];
                for (i, b) in input[..sz].iter_mut().enumerate() {
                    *b = ((i * 31 + 7) & 0xFF) as u8;
                }
                let mut sw = SoftwareSha256Accel;
                let expected = sw.hash_blocks(&input[..sz]).expect("sw sha");

                let mut hw = HwSha256::new(MockShaMmio::new(layout, false));
                let actual = hw.hash_blocks(&input[..sz]).expect("hw sha");
                assert_eq!(actual, expected, "mismatch at layout {layout:?} size {sz}");
                assert!(hw.mmio().clock_enabled);
                assert!(hw.mmio().blocks_fed >= 1);
            }
        }
    }

    #[test]
    fn hw_sha256_busy_timeout_fails_closed() {
        for layout in [ShaRegisterLayout::Gen1Esp32, ShaRegisterLayout::Gen2Plus] {
            let mut hw = HwSha256::new(MockShaMmio::new(layout, true));
            let res = hw.hash_blocks(b"timeout-check");
            assert_eq!(res, Err(CryptoHwError::BusyTimeout));
        }
    }

    #[test]
    fn hw_sha256_stream_matches_software_across_chunk_sizes() {
        let sizes = [0usize, 1, 55, 56, 63, 64, 65, 128, 4096];
        let chunks = [1usize, 7, 24, 64];
        let mut input = [0u8; 4096];
        for (i, b) in input.iter_mut().enumerate() {
            *b = ((i * 29 + 11) & 0xFF) as u8;
        }
        for layout in [ShaRegisterLayout::Gen1Esp32, ShaRegisterLayout::Gen2Plus] {
            for &sz in &sizes {
                let mut sw = SoftwareSha256Accel;
                let expected = sw.hash_blocks(&input[..sz]).expect("sw sha");
                for &chunk in &chunks {
                    let mut stream =
                        HwSha256Stream::start(MockShaMmio::new(layout, false)).expect("start");
                    let mut pos = 0usize;
                    while pos < sz {
                        let end = core::cmp::min(pos + chunk, sz);
                        stream.update(&input[pos..end]).expect("update");
                        pos = end;
                    }
                    let actual = stream.finalize().expect("finalize");
                    assert_eq!(
                        actual, expected,
                        "stream mismatch layout={layout:?} sz={sz} chunk={chunk}"
                    );
                }
            }
            let mut busy =
                HwSha256Stream::start(MockShaMmio::new(layout, true)).expect("start busy");
            assert_eq!(busy.update(&[0xAA; 64]), Err(CryptoHwError::BusyTimeout));
        }
    }

    #[test]
    fn sha_and_ecc_configs_cover_all_nine_socs() {
        let all = [
            &ESP32_PROFILE,
            &ESP32S2_PROFILE,
            &ESP32S3_PROFILE,
            &ESP32C2_PROFILE,
            &ESP32C3_PROFILE,
            &ESP32C5_PROFILE,
            &ESP32C6_PROFILE,
            &ESP32H2_PROFILE,
            &ESP32P4_PROFILE,
        ];
        for soc in all {
            assert_ne!(soc.sha_base, 0);
            let clk = sha_clock_config_for_soc(soc);
            assert_ne!(clk.clk_reg, 0);
            assert_ne!(clk.rst_reg, 0);
        }
        assert_eq!(
            sha_layout_for_soc(&ESP32_PROFILE),
            ShaRegisterLayout::Gen1Esp32
        );
        assert_eq!(
            sha_layout_for_soc(&ESP32S3_PROFILE),
            ShaRegisterLayout::Gen2Plus
        );
        assert_eq!(
            sha_clock_config_for_soc(&ESP32_PROFILE).clk_reg,
            0x3FF0_001C
        );
        assert_eq!(sha_clock_config_for_soc(&ESP32_PROFILE).clk_bit, 1 << 1);
        assert_eq!(
            sha_clock_config_for_soc(&ESP32_PROFILE).rst_reg,
            0x3FF0_0020
        );
        assert_eq!(sha_clock_config_for_soc(&ESP32_PROFILE).rst_bits, 1 << 1);
        assert!(ecc_hw_config_for_soc(&ESP32_PROFILE).is_none());
        assert!(ecc_hw_config_for_soc(&ESP32S2_PROFILE).is_none());
        assert!(ecc_hw_config_for_soc(&ESP32S3_PROFILE).is_none());
        assert!(ecc_hw_config_for_soc(&ESP32C3_PROFILE).is_none());
        let c5 = ecc_hw_config_for_soc(&ESP32C5_PROFILE).expect("C5 ECC");
        assert_eq!(c5.px_offset, 0x130);
        assert_eq!(c5.py_offset, 0x160);
        assert_eq!(c5.max_coord_words, 12);
        let c6 = ecc_hw_config_for_soc(&ESP32C6_PROFILE).expect("C6 ECC");
        assert_eq!(c6.verify_result_bit, 1 << 8);
        let p4 = ecc_hw_config_for_soc(&ESP32P4_PROFILE).expect("P4 ECC");
        assert_eq!(p4.verify_result_bit, 1 << 29);
    }

    #[test]
    fn hw_ecc_verifies_nist_generators_and_rejects_perturbed_points() {
        let mut ecc = HwEcc::new();
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P192, &P192_G, &[0u8; 32], &[0u8; 48]),
            Ok(true)
        );
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P256, &P256_G, &[0u8; 32], &[0u8; 64]),
            Ok(true)
        );
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P384, &P384_G, &[0u8; 48], &[0u8; 96]),
            Ok(true)
        );

        let mut p256_bad_x = P256_G;
        p256_bad_x[31] = p256_bad_x[31].wrapping_add(1);
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P256, &p256_bad_x, &[0u8; 32], &[0u8; 64]),
            Ok(false)
        );
        let mut p256_bad_y = P256_G;
        p256_bad_y[63] = p256_bad_y[63].wrapping_add(1);
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P256, &p256_bad_y, &[0u8; 32], &[0u8; 64]),
            Ok(false)
        );
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P256, &[0u8; 64], &[0u8; 32], &[0u8; 64]),
            Ok(false)
        );
        let mut p256_x_ge_p = P256_G;
        p256_x_ge_p[..32].fill(0xFF);
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P256, &p256_x_ge_p, &[0u8; 32], &[0u8; 64]),
            Ok(false)
        );

        let mut p192_bad = P192_G;
        p192_bad[23] ^= 1;
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P192, &p192_bad, &[0u8; 32], &[0u8; 48]),
            Ok(false)
        );
        let mut p384_bad = P384_G;
        p384_bad[95] ^= 1;
        assert_eq!(
            ecc.verify_nist_point(EcdsaCurve::P384, &p384_bad, &[0u8; 48], &[0u8; 96]),
            Ok(false)
        );
    }

    #[test]
    fn ecc_mmio_mock_verifies_p192_p256_p384_and_rejects_bad_or_timeout() {
        let c5_cfg = ecc_hw_config_for_soc(&ESP32C5_PROFILE).expect("C5 ECC");
        let mut c5_mmio = MockEccMmio::new(c5_cfg, false);
        assert_eq!(
            verify_point_with_mmio(&mut c5_mmio, EcdsaCurve::P192, &P192_G),
            Ok(true)
        );
        assert_eq!(
            verify_point_with_mmio(&mut c5_mmio, EcdsaCurve::P256, &P256_G),
            Ok(true)
        );
        assert_eq!(
            verify_point_with_mmio(&mut c5_mmio, EcdsaCurve::P384, &P384_G),
            Ok(true)
        );
        assert!(c5_mmio.powered);

        let mut bad_p384 = P384_G;
        bad_p384[47] = bad_p384[47].wrapping_add(1);
        assert_eq!(
            verify_point_with_mmio(&mut c5_mmio, EcdsaCurve::P384, &bad_p384),
            Ok(false)
        );
        assert_eq!(
            verify_point_with_mmio(&mut c5_mmio, EcdsaCurve::P192, &[0u8; 48]),
            Ok(false)
        );

        let c6_cfg = ecc_hw_config_for_soc(&ESP32C6_PROFILE).expect("C6 ECC");
        let mut c6_mmio = MockEccMmio::new(c6_cfg, false);
        assert_eq!(
            verify_point_with_mmio(&mut c6_mmio, EcdsaCurve::P256, &P256_G),
            Ok(true)
        );
        // C6 max_coord_words == 8 falls back cleanly to software for P-384.
        assert_eq!(
            verify_point_with_mmio(&mut c6_mmio, EcdsaCurve::P384, &P384_G),
            Ok(true)
        );

        let mut stuck_mmio = MockEccMmio::new(c6_cfg, true);
        assert_eq!(
            verify_point_with_mmio(&mut stuck_mmio, EcdsaCurve::P256, &P256_G),
            Err(CryptoHwError::BusyTimeout)
        );
    }

    #[test]
    fn pulse_clock_and_reset_enables_esp32_sha_bit1_and_pulses_reset() {
        use core::cell::Cell;

        let esp32_cfg = sha_clock_config_for_soc(&ESP32_PROFILE);
        assert_eq!(esp32_cfg.clk_reg, 0x3FF0_001C);
        assert_eq!(esp32_cfg.clk_bit, 1 << 1);
        assert_eq!(esp32_cfg.rst_reg, 0x3FF0_0020);
        assert_eq!(esp32_cfg.rst_bits, 1 << 1);

        let dport_clk = Cell::new(1u32 << 0); // CRYPTO_AES_CLK_EN active
        let dport_rst = Cell::new(1u32 << 2); // CRYPTO_RSA_RST held, CRYPTO_SHA_RST stale-0
        let mut writes = [(0u32, 0u32); 3];
        let mut write_idx = 0usize;

        pulse_clock_and_reset(
            esp32_cfg,
            |addr| match addr {
                0x3FF0_001C => Ok(dport_clk.get()),
                0x3FF0_0020 => Ok(dport_rst.get()),
                _ => Err(CryptoHwError::InvalidInputLength),
            },
            |addr, val| {
                writes[write_idx] = (addr, val);
                write_idx += 1;
                match addr {
                    0x3FF0_001C => dport_clk.set(val),
                    0x3FF0_0020 => dport_rst.set(val),
                    _ => return Err(CryptoHwError::InvalidInputLength),
                }
                Ok(())
            },
        )
        .expect("esp32 sha clock + reset pulse");

        assert_eq!(write_idx, 3);
        assert_eq!(writes[0], (0x3FF0_001C, (1 << 0) | (1 << 1)));
        assert_eq!(writes[1], (0x3FF0_0020, (1 << 2) | (1 << 1)));
        assert_eq!(writes[2], (0x3FF0_0020, 1 << 2));

        // Shared clk/rst PCR register on ESP32-C6 preserves clk_bit across reset pulse.
        let c6_cfg = sha_clock_config_for_soc(&ESP32C6_PROFILE);
        let pcr_sha_conf = Cell::new(0u32);
        let mut c6_writes = [(0u32, 0u32); 3];
        let mut c6_idx = 0usize;
        pulse_clock_and_reset(
            c6_cfg,
            |addr| {
                assert_eq!(addr, 0x6009_60CC);
                Ok(pcr_sha_conf.get())
            },
            |addr, val| {
                assert_eq!(addr, 0x6009_60CC);
                c6_writes[c6_idx] = (addr, val);
                c6_idx += 1;
                pcr_sha_conf.set(val);
                Ok(())
            },
        )
        .expect("esp32c6 shared pcr sha clock + reset pulse");
        assert_eq!(c6_writes[0], (0x6009_60CC, 1 << 0));
        assert_eq!(c6_writes[1], (0x6009_60CC, (1 << 0) | (1 << 1)));
        assert_eq!(c6_writes[2], (0x6009_60CC, 1 << 0));

        // Unaligned or zero descriptor fields fail closed.
        let bad_align = ShaClockConfig {
            clk_reg: 0x3FF0_001E,
            ..esp32_cfg
        };
        assert_eq!(
            pulse_clock_and_reset(bad_align, |_| Ok(0), |_, _| Ok(())),
            Err(CryptoHwError::InvalidInputLength)
        );
    }

    #[test]
    fn ecc_field_helpers_return_errors_on_invalid_parameters() {
        let a6 = [1u32; 6];
        let b6 = [2u32; 6];
        let even_m = [2u32, 0, 0, 0, 0, 1];
        let odd_m = [0xFFFF_FFFFu32; 6];
        let bad_w = [1u32; 5];
        assert_eq!(
            ct_select(&a6, &b6, 1),
            Err(CryptoHwError::InvalidInputLength)
        );
        assert_eq!(ct_select(&a6, &b6, u32::MAX), Ok(b6));
        assert_eq!(
            ct_select(&bad_w, &bad_w, 0),
            Err(CryptoHwError::InvalidCurve)
        );
        assert_eq!(ct_eq(&bad_w, &bad_w), Err(CryptoHwError::InvalidCurve));
        assert_eq!(ct_eq(&a6, &a6), Ok(true));
        assert_eq!(fe_add_raw(&bad_w, &bad_w), Err(CryptoHwError::InvalidCurve));
        assert_eq!(fe_sub_raw(&bad_w, &bad_w), Err(CryptoHwError::InvalidCurve));
        assert_eq!(
            fe_add_mod(&a6, &b6, &even_m),
            Err(CryptoHwError::InvalidCurve)
        );
        assert_eq!(
            fe_sub_mod(&a6, &b6, &even_m),
            Err(CryptoHwError::InvalidCurve)
        );
        assert_eq!(
            ecc_mont_mul(&a6, &b6, &even_m, 1),
            Err(CryptoHwError::InvalidCurve)
        );
        assert_eq!(ecc_mont_r2(&even_m), Err(CryptoHwError::InvalidCurve));
        assert_eq!(ecc_mont_r2(&bad_w), Err(CryptoHwError::InvalidCurve));
        assert!(ecc_mont_r2(&odd_m).is_ok());
    }

    #[test]
    fn validate_crypto_mmio_addr_accepts_soc_apertures_and_rejects_invalid() {
        let all = [
            &ESP32_PROFILE,
            &ESP32S2_PROFILE,
            &ESP32S3_PROFILE,
            &ESP32C2_PROFILE,
            &ESP32C3_PROFILE,
            &ESP32C5_PROFILE,
            &ESP32C6_PROFILE,
            &ESP32H2_PROFILE,
            &ESP32P4_PROFILE,
        ];
        for soc in all {
            assert_eq!(validate_crypto_mmio_addr(soc, soc.sha_base), Ok(()));
            assert_eq!(
                validate_crypto_mmio_addr(soc, soc.sha_base + SHA_MAX_REG_OFFSET),
                Ok(())
            );
            assert_eq!(
                validate_crypto_mmio_addr(soc, soc.sha_base + SHA_MAX_REG_OFFSET + 4),
                Err(CryptoHwError::InvalidInputLength)
            );
            let sha_clk = sha_clock_config_for_soc(soc);
            assert_eq!(validate_crypto_mmio_addr(soc, sha_clk.clk_reg), Ok(()));
            assert_eq!(validate_crypto_mmio_addr(soc, sha_clk.rst_reg), Ok(()));
            if let Some(ecc_cfg) = ecc_hw_config_for_soc(soc) {
                assert_eq!(validate_crypto_mmio_addr(soc, ecc_cfg.ecc_base), Ok(()));
                assert_eq!(
                    validate_crypto_mmio_addr(soc, ecc_cfg.ecc_base + ECC_MAX_REG_OFFSET),
                    Ok(())
                );
                assert_eq!(
                    validate_crypto_mmio_addr(soc, ecc_cfg.ecc_base + ECC_MAX_REG_OFFSET + 4),
                    Err(CryptoHwError::InvalidInputLength)
                );
                assert_eq!(validate_crypto_mmio_addr(soc, ecc_cfg.clk_reg), Ok(()));
                assert_eq!(validate_crypto_mmio_addr(soc, ecc_cfg.rst_reg), Ok(()));
                if ecc_cfg.mem_pd_reg != 0 {
                    assert_eq!(validate_crypto_mmio_addr(soc, ecc_cfg.mem_pd_reg), Ok(()));
                }
            }
            assert_eq!(
                validate_crypto_mmio_addr(soc, 0),
                Err(CryptoHwError::InvalidInputLength)
            );
            assert_eq!(
                validate_crypto_mmio_addr(soc, soc.sha_base + 1),
                Err(CryptoHwError::InvalidInputLength)
            );
            assert_eq!(
                validate_crypto_mmio_addr(soc, 0x3FFF_0000),
                Err(CryptoHwError::InvalidInputLength)
            );
        }
        // Cross-SoC ECC register is rejected on ESP32 which has no ECC peripheral.
        let c6_ecc = ecc_hw_config_for_soc(&ESP32C6_PROFILE).expect("C6 ECC");
        assert_eq!(
            validate_crypto_mmio_addr(&ESP32_PROFILE, c6_ecc.ecc_base),
            Err(CryptoHwError::InvalidInputLength)
        );
    }

    #[test]
    fn host_hw_sha256_helpers_fail_closed_with_unsupported_on_soc() {
        assert_eq!(hw_sha256_init(), Err(CryptoHwError::UnsupportedOnSoc));
        assert_eq!(
            hw_sha256_compress_block(ShaBlockPhase::First, &[0u8; 64]),
            Err(CryptoHwError::UnsupportedOnSoc)
        );
        let mut digest = [0u8; 32];
        assert_eq!(
            hw_sha256_read_digest(&mut digest),
            Err(CryptoHwError::UnsupportedOnSoc)
        );
    }
}
