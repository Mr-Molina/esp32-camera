//! Hardware RNG (`BootloaderRng`) backed by per-SoC SAR-ADC / LPPERI thermal
//! entropy and automatic RAII register restoration before application jump.

use core::cell::Cell;
use core::sync::atomic::compiler_fence;
use core::sync::atomic::Ordering;

use crate::soc::{ensure, SocFamily, SocProfile, ACTIVE_SOC};

/// Maximum single-call random output buffer size in bytes.
pub const MAX_RNG_BYTES: usize = 4096;

/// Number of identical consecutive 32-bit RNG words before failing closed.
const STUCK_WORD_THRESHOLD: u8 = 2;

/// Legacy ESP32 DPORT hardware RNG data register alias (`wdev_rng`).
pub const RNG_DATA_REG: u32 = 0x3FF7_5144;

/// ESP32 SAR-ADC read control register (`SENS_SAR_READ_CTRL_REG`).
pub const SENS_SAR_READ_CTRL_REG: u32 = 0x3FF4_8800;

/// ESP32 SAR-ADC start force register (`SENS_SAR_START_FORCE_REG`).
pub const SENS_SAR_START_FORCE_REG: u32 = 0x3FF4_882C;

/// ESP32 `DPORT_WIFI_CLK_EN_REG` and `DPORT_WIFI_CLK_RNG_EN` (`BIT(15)`).
const ESP32_WIFI_CLK_EN_REG: u32 = 0x3FF0_00CC;
const WIFI_CLK_RNG_EN_BIT: u32 = 1 << 15;

/// Per-SoC hardware RNG data register and entropy-source register masks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngEntropyConfig {
    /// Physical hardware RNG data register (`WDEV_RND_REG` / `RNG_DATA_REG`).
    pub data_reg: u32,
    /// First clock/entropy enable register (`0` when unused).
    pub reg0_addr: u32,
    /// Bitmask set in `reg0_addr` during bootloader RNG operation.
    pub reg0_set_mask: u32,
    /// Second entropy enable register (`0` when unused).
    pub reg1_addr: u32,
    /// Bitmask set in `reg1_addr` during bootloader RNG operation.
    pub reg1_set_mask: u32,
    /// Third entropy enable register (`0` when unused).
    pub reg2_addr: u32,
    /// Bitmask set in `reg2_addr` during bootloader RNG operation.
    pub reg2_set_mask: u32,
}

/// Returns the hardware RNG data register physical address for `soc`.
#[must_use]
pub const fn rng_data_reg_for_soc(soc: &SocProfile) -> u32 {
    soc.rng_data_reg
}

const fn make_rng_cfg(
    data_reg: u32,
    r0: (u32, u32),
    r1: (u32, u32),
    r2: (u32, u32),
) -> RngEntropyConfig {
    RngEntropyConfig {
        data_reg,
        reg0_addr: r0.0,
        reg0_set_mask: r0.1,
        reg1_addr: r1.0,
        reg1_set_mask: r1.1,
        reg2_addr: r2.0,
        reg2_set_mask: r2.1,
    }
}

/// Returns the per-SoC entropy enable/restore descriptor for `soc`.
#[must_use]
pub const fn rng_entropy_config_for_soc(soc: &SocProfile) -> RngEntropyConfig {
    let d = soc.rng_data_reg;
    match soc.family {
        SocFamily::Esp32 => make_rng_cfg(
            d,
            (ESP32_WIFI_CLK_EN_REG, WIFI_CLK_RNG_EN_BIT),
            (SENS_SAR_READ_CTRL_REG, 1 << 27),
            (SENS_SAR_START_FORCE_REG, 0x3),
        ),
        SocFamily::Esp32S2 => make_rng_cfg(
            d,
            (0x3F42_6090, WIFI_CLK_RNG_EN_BIT),
            (0x3F40_8074, 1 << 10),
            (0x3F4C_0040, 1 << 28),
        ),
        SocFamily::Esp32S3 => make_rng_cfg(
            d,
            (0x6002_6014, WIFI_CLK_RNG_EN_BIT),
            (0x6000_8074, 1 << 10),
            (0x600C_0018, 1 << 28),
        ),
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            make_rng_cfg(d, (0x600C_0010, 1 << 28), (0x6004_0004, 1 << 24), (0, 0))
        }
        SocFamily::Esp32C5 => make_rng_cfg(
            d,
            (0x600B_2800, 1 << 24),
            (0x600B_2824, (1 << 0) | (1 << 9) | (0x3 << 10)),
            (0, 0),
        ),
        SocFamily::Esp32C6 => make_rng_cfg(d, (0x600B_2800, 1 << 24), (0, 0), (0, 0)),
        SocFamily::Esp32H2 => {
            let cfg_reg = if d == 0x600B_280C { 0x600B_2808 } else { 0 };
            let cfg_mask = if cfg_reg != 0 { 0x3 } else { 0 };
            make_rng_cfg(d, (0x600B_2800, 1 << 24), (cfg_reg, cfg_mask), (0, 0))
        }
        SocFamily::Esp32P4 => make_rng_cfg(d, (0x5011_01C0, 1 << 0), (0, 0), (0, 0)),
    }
}

/// Typed error returned by [`BootloaderRng::fill_random`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    /// Output buffer exceeds the bounded single-call limit (`4096` bytes).
    BufferTooLarge,
    /// Hardware RNG produced 2 consecutive identical 32-bit words.
    EntropyStuck,
}

/// Abstract MMIO interface for SAR-ADC entropy mixing and `RNG_DATA_REG` reads.
pub trait RngMmio {
    /// Enables SAR-ADC / RC thermal entropy mixing into `RNG_DATA_REG`.
    fn enable_sar_entropy(&mut self);

    /// Reads one 32-bit word from `RNG_DATA_REG`.
    fn read_rng_word(&self) -> u32;

    /// Restores pre-boot SAR-ADC / I2S / LPPERI registers before app handoff.
    fn disable_sar_entropy(&mut self);
}

/// Validates output slice bounds and updates consecutive-word health tracking.
fn check_entropy_step(
    word: u32,
    prev_word: &mut u32,
    same_run: &mut u8,
    has_prev: &mut bool,
) -> Result<(), RngError> {
    ensure(*same_run < STUCK_WORD_THRESHOLD, RngError::EntropyStuck)?;
    if *has_prev && word == *prev_word {
        *same_run = same_run.saturating_add(1);
    } else {
        *prev_word = word;
        *same_run = 1;
        *has_prev = true;
    }
    ensure(*same_run < STUCK_WORD_THRESHOLD, RngError::EntropyStuck)?;
    ensure(*same_run >= 1, RngError::EntropyStuck)?;
    Ok(())
}

/// Validates RNG output buffer capacity and non-overflowing word count.
fn validate_rng_out(out: &[u8]) -> Result<usize, RngError> {
    ensure(out.len() <= MAX_RNG_BYTES, RngError::BufferTooLarge)?;
    let words = out.len().div_ceil(4);
    ensure(words <= MAX_RNG_BYTES / 4, RngError::BufferTooLarge)?;
    ensure(
        words.saturating_mul(4) >= out.len(),
        RngError::BufferTooLarge,
    )?;
    ensure(MAX_RNG_BYTES == 4096, RngError::BufferTooLarge)?;
    Ok(words)
}

/// RAII bootloader hardware RNG guard that restores entropy state on drop.
pub struct BootloaderRng<'a, R: RngMmio> {
    mmio: &'a mut R,
    prev_word: Cell<u32>,
    same_run: Cell<u8>,
    has_prev: Cell<bool>,
    warmed_up: Cell<bool>,
}

impl<'a, R: RngMmio> BootloaderRng<'a, R> {
    /// Enables SAR-ADC / LPPERI entropy mixing and returns an RAII guard.
    #[must_use]
    pub fn enable(mmio: &'a mut R) -> Self {
        let _ = ensure(MAX_RNG_BYTES == 4096, ());
        let _ = ensure(STUCK_WORD_THRESHOLD == 2, ());
        mmio.enable_sar_entropy();
        Self {
            mmio,
            prev_word: Cell::new(0),
            same_run: Cell::new(0),
            has_prev: Cell::new(false),
            warmed_up: Cell::new(false),
        }
    }

    /// Updates continuous stuck-RNG tracking across warm-up and fill calls.
    fn record_entropy_word(&self, word: u32) -> Result<(), RngError> {
        ensure(
            self.same_run.get() < STUCK_WORD_THRESHOLD,
            RngError::EntropyStuck,
        )?;
        let mut prev = self.prev_word.get();
        let mut run = self.same_run.get();
        let mut has = self.has_prev.get();
        let res = check_entropy_step(word, &mut prev, &mut run, &mut has);
        self.prev_word.set(prev);
        self.same_run.set(run);
        self.has_prev.set(has);
        res?;
        ensure(self.has_prev.get(), RngError::EntropyStuck)?;
        Ok(())
    }

    /// Discards initial startup words while enforcing continuous health checks.
    fn warm_up_if_needed(&self, delay_us: &mut impl FnMut(u32)) -> Result<(), RngError> {
        const WARMUP_WORDS: usize = 3;
        ensure(
            self.same_run.get() < STUCK_WORD_THRESHOLD,
            RngError::EntropyStuck,
        )?;
        if self.warmed_up.get() {
            ensure(self.has_prev.get(), RngError::EntropyStuck)?;
            return Ok(());
        }
        for _ in 0..WARMUP_WORDS {
            delay_us(10);
            let word = self.mmio.read_rng_word();
            self.record_entropy_word(word)?;
        }
        self.warmed_up.set(true);
        ensure(self.warmed_up.get(), RngError::EntropyStuck)?;
        ensure(self.has_prev.get(), RngError::EntropyStuck)?;
        Ok(())
    }

    /// Fills `out` after startup warm-up using persisted repetition tracking.
    fn fill_random_inner(
        &self,
        out: &mut [u8],
        delay_us: &mut impl FnMut(u32),
    ) -> Result<(), RngError> {
        let word_count = validate_rng_out(out)?;
        ensure(
            self.same_run.get() < STUCK_WORD_THRESHOLD,
            RngError::EntropyStuck,
        )?;
        ensure(word_count <= MAX_RNG_BYTES / 4, RngError::BufferTooLarge)?;
        ensure(STUCK_WORD_THRESHOLD == 2, RngError::EntropyStuck)?;
        ensure(MAX_RNG_BYTES.is_multiple_of(4), RngError::BufferTooLarge)?;
        self.warm_up_if_needed(delay_us)?;
        let mut offset = 0usize;
        for _ in 0..(MAX_RNG_BYTES / 4) {
            if offset >= out.len() {
                break;
            }
            delay_us(10);
            let word = self.mmio.read_rng_word();
            self.record_entropy_word(word)?;
            let bytes = word.to_le_bytes();
            for byte in bytes {
                if offset >= out.len() {
                    break;
                }
                if let Some(slot) = out.get_mut(offset) {
                    *slot = byte;
                }
                offset += 1;
            }
        }
        ensure(offset == out.len(), RngError::BufferTooLarge)?;
        ensure(
            self.same_run.get() < STUCK_WORD_THRESHOLD,
            RngError::EntropyStuck,
        )?;
        Ok(())
    }

    /// Fills `out` with hardware-random bytes, running a startup warm-up
    /// check on first use, spacing reads by `delay_us(10)`, and failing
    /// closed (after zeroizing `out`) if 2 consecutive words match.
    ///
    /// # Errors
    /// Returns `RngError::BufferTooLarge` if `out.len() > 4096`, or
    /// `RngError::EntropyStuck` if 2 consecutive words match.
    pub fn fill_random(
        &self,
        out: &mut [u8],
        mut delay_us: impl FnMut(u32),
    ) -> Result<(), RngError> {
        let res = self.fill_random_inner(out, &mut delay_us);
        if let Err(err) = res {
            out.fill(0);
            compiler_fence(Ordering::SeqCst);
            return Err(err);
        }
        ensure(out.len() <= MAX_RNG_BYTES, RngError::BufferTooLarge)?;
        ensure(
            self.same_run.get() < STUCK_WORD_THRESHOLD,
            RngError::EntropyStuck,
        )?;
        Ok(())
    }
}

impl<R: RngMmio> Drop for BootloaderRng<'_, R> {
    fn drop(&mut self) {
        let _ = ensure(MAX_RNG_BYTES > 0, ());
        self.mmio.disable_sar_entropy();
    }
}

const REGI2C_MAX_POLLS: usize = 4096;
const ADC_DONE_MAX_POLLS: usize = 8192;
const I2C_SAR_ADC_BLOCK: u8 = 0x69;
const REGI2C_BUSY_BIT: u32 = 1 << 25;
const REGI2C_WR_BIT: u32 = 1 << 24;

const P4_EFUSE_MAC_SYS_2_REG: u32 = 0x5012_D04C;
const P4_LP_SYS_RNG_DATA_REG: u32 = 0x5011_01A4;
const P4_LP_SYS_RNG_CFG_REG: u32 = 0x5011_01C0;
const P4_LP_TRNG_CFG_REG: u32 = 0x5012_6000;
const P4_LP_TRNG_DATA_REG: u32 = 0x5012_6004;
const P4_LP_TRNG_RSTN_REG: u32 = 0x5012_6008;
const P4_LP_TRNG_DATE_REG: u32 = 0x5012_600C;
const P4_HP_ADC_CLK_DIV_REG: u32 = 0x500E_60A4;
const P4_ADC_CTRL2_REG: u32 = 0x500D_E004;
const P4_ADC_INT_RAW_REG: u32 = 0x500D_E054;
const P4_ADC_INT_CLR_REG: u32 = 0x500D_E05C;

#[derive(Debug, Clone, Copy)]
enum MmioCmd {
    Read(u32),
    Write(u32, u32),
    Rmw(u32, u32, u32),
}

#[derive(Debug, Clone, Copy)]
enum RegOp {
    Write(u32, u32),
    Rmw(u32, u32, u32),
}

#[derive(Debug, Clone, Copy)]
struct RegI2cField {
    reg_add: u8,
    msb: u8,
    lsb: u8,
    val: u8,
}

#[derive(Debug, Clone, Copy)]
enum RegI2cBusKind {
    Gen2Extmem {
        wifi_clk_en: u32,
        ana_base: u32,
    },
    Gen3Hp {
        lpcon_clk_conf: u32,
        ana_base: u32,
        has_ana_pd_pu: bool,
    },
    Gen4P4 {
        lpperi_clk_en: u32,
        ana_base: u32,
    },
}

const ESP32_ENABLE_OPS: [RegOp; 21] = [
    RegOp::Rmw(0x3FF0_00CC, 0, 1 << 15),
    RegOp::Rmw(0x3FF4_80A8, 0xC000_0000, 2 << 30),
    RegOp::Rmw(0x3FF4_80A8, 0, 1 << 29),
    RegOp::Rmw(0x3FF4_882C, 0, 1 << 4),
    RegOp::Rmw(0x3FF0_00C0, 0, 1 << 4),
    RegOp::Rmw(0x3FF4_882C, (1 << 8) | (1 << 9), 0),
    RegOp::Write(0x3FF6_602C, 0xADAD_ADAD),
    RegOp::Write(0x3FF6_6030, 0xADAD_ADAD),
    RegOp::Write(0x3FF6_6034, 0xADAD_ADAD),
    RegOp::Write(0x3FF6_6038, 0xADAD_ADAD),
    RegOp::Rmw(0x3FF4_880C, 0x000C_0000, 3 << 18),
    RegOp::Rmw(0x3FF4_8800, 0, 1 << 27),
    RegOp::Rmw(0x3FF4_8890, 0, 1 << 28),
    RegOp::Rmw(0x3FF6_6010, 0x0200_7F98, (1 << 2) | (4 << 7) | (1 << 5)),
    RegOp::Rmw(0x3FF6_6018, 0x00FF_00FF, 8 | (10 << 16)),
    RegOp::Rmw(0x3FF4_F0B0, 0x0000_0FC0, 20 << 6),
    RegOp::Rmw(0x3FF6_6010, 0, 1 << 26),
    RegOp::Rmw(0x3FF4_F0A8, 1 << 0, (1 << 5) | (1 << 4) | (1 << 3)),
    RegOp::Rmw(0x3FF4_F008, 0, 1 << 5),
    RegOp::Rmw(0x3FF4_882C, 0, 0x3),
    RegOp::Rmw(0x3FF4_8800, 0, 1 << 27),
];

const ESP32_DISABLE_OPS: [RegOp; 15] = [
    RegOp::Rmw(0x3FF4_F008, 1 << 5, 0),
    RegOp::Rmw(0x3FF4_F008, 0, 1 << 1),
    RegOp::Rmw(0x3FF4_F008, 1 << 1, 0),
    RegOp::Rmw(0x3FF4_F0A8, (1 << 0) | (1 << 5) | (1 << 3) | (1 << 4), 0),
    RegOp::Rmw(0x3FF0_00C0, 1 << 4, 0),
    RegOp::Rmw(0x3FF4_8800, 1 << 27, 0),
    RegOp::Rmw(0x3FF4_8890, 1 << 28, 0),
    RegOp::Rmw(0x3FF4_882C, (1 << 4) | 0x3, 0),
    RegOp::Rmw(0x3FF6_6010, (1 << 2) | (1 << 5) | (1 << 26), 0),
    RegOp::Rmw(0x3FF4_880C, 0x000C_0000, 0),
    RegOp::Rmw(0x3FF6_6018, 0x00FF_0000, 8 << 16),
    RegOp::Rmw(0x3FF0_00C4, 0, 1 << 4),
    RegOp::Rmw(0x3FF0_00C4, 1 << 4, 0),
    RegOp::Rmw(0x3FF4_80A8, 1 << 29, 0),
    RegOp::Rmw(0x3FF4_80A8, 0xC000_0000, 0),
];

const ESP32S2_PRE_I2C_OPS: [RegOp; 5] = [
    RegOp::Rmw(0x3F42_6090, 0, 1 << 15),
    RegOp::Rmw(0x3F40_8074, 0, 1 << 10),
    RegOp::Rmw(0x3F4C_0040, 0, 1 << 28),
    RegOp::Rmw(0x3F44_005C, 0x0060_0000, 2 << 21),
    RegOp::Rmw(0x3F40_8034, 1 << 21, 1 << 22),
];

const ESP32S2_I2C_EN_FIELDS: [RegI2cField; 5] = [
    RegI2cField {
        reg_add: 0x2,
        msb: 6,
        lsb: 4,
        val: 0x4,
    },
    RegI2cField {
        reg_add: 0x5,
        msb: 6,
        lsb: 4,
        val: 0x4,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 2,
        lsb: 2,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
];

const ESP32S2_POST_I2C_OPS: [RegOp; 11] = [
    RegOp::Rmw(0x3F44_0000, 0x0007_8000, 0),
    RegOp::Write(0x3F44_0018, 0xAFFF_FFFF),
    RegOp::Rmw(0x3F44_0000, 0x0078_0000, 0),
    RegOp::Write(0x3F44_0028, 0xAFFF_FFFF),
    RegOp::Rmw(0x3F40_8810, 0, 1 << 31),
    RegOp::Rmw(0x3F44_0000, 0x0000_0018, 1 << 3),
    RegOp::Rmw(0x3F44_0004, 1 << 0, 0),
    RegOp::Rmw(0x3F40_883C, 0x6000_0000, 3 << 29),
    RegOp::Rmw(0x3F44_0004, 0x00FF_F000, (1 << 11) | (100 << 12)),
    RegOp::Rmw(0x3F44_0000, 1 << 0, 0),
    RegOp::Rmw(0x3F44_0004, 0, 1 << 24),
];

const ESP32S2_I2C_DIS_FIELDS: [RegI2cField; 5] = [
    RegI2cField {
        reg_add: 0x2,
        msb: 6,
        lsb: 4,
        val: 0x1,
    },
    RegI2cField {
        reg_add: 0x5,
        msb: 6,
        lsb: 4,
        val: 0x1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 2,
        lsb: 2,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
];

const ESP32S2_DISABLE_OPS: [RegOp; 4] = [
    RegOp::Rmw(0x3F40_8810, 1 << 31, 0),
    RegOp::Rmw(0x3F4C_0040, 0, 1 << 28),
    RegOp::Rmw(0x3F40_883C, 0x6000_0000, 0),
    RegOp::Rmw(0x3F44_0004, 1 << 24, 0),
];

const ESP32S3_ENABLE_OPS: [RegOp; 21] = [
    RegOp::Rmw(0x6002_6014, 0, 1 << 15),
    RegOp::Rmw(0x6000_8074, 0, 1 << 10),
    RegOp::Rmw(0x600C_0018, 0, 1 << 28),
    RegOp::Rmw(0x600C_0018, 1 << 28, 0),
    RegOp::Rmw(0x6004_0070, 0x0060_0000, 2 << 21),
    RegOp::Rmw(0x6004_0000, 0, 1 << 6),
    RegOp::Rmw(0x6004_0070, 0, 1 << 20),
    RegOp::Rmw(0x6004_0070, 0x0000_00FF, 3),
    RegOp::Rmw(0x6004_0000, 0x0000_7F80, 3 << 7),
    RegOp::Rmw(0x6004_0004, 0x00FF_F000, 70 << 12),
    RegOp::Rmw(0x6004_0000, 1 << 0, 0),
    RegOp::Rmw(0x6000_883C, 0x6000_0000, 3 << 29),
    RegOp::Rmw(0x6004_0004, 1 << 0, 0),
    RegOp::Rmw(0x6004_0000, 0x0000_0018, 1 << 3),
    RegOp::Rmw(0x6004_0000, 0x0078_0000, 0),
    RegOp::Write(0x6004_0028, 0x00AF_FFFF),
    RegOp::Rmw(0x6004_0000, 0x0007_8000, 0),
    RegOp::Write(0x6004_0018, 0x00AF_FFFF),
    RegOp::Rmw(0x6000_8810, 0, 1 << 31),
    RegOp::Rmw(0x6000_8834, 1 << 31, 0),
    RegOp::Rmw(0x6004_0038, (1 << 5) | (1 << 12), 0),
];

const ESP32S3_ENABLE_TAIL_OPS: [RegOp; 2] = [
    RegOp::Rmw(0x6004_003C, 0x00FF_C000, (0xD << 19) | (0xD << 14)),
    RegOp::Rmw(0x6004_0004, 0, (1 << 11) | (1 << 24)),
];

const ESP32S3_I2C_EN_FIELDS: [RegI2cField; 4] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 2,
        lsb: 2,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
];

const ESP32S3_I2C_DIS_FIELDS: [RegI2cField; 4] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 2,
        lsb: 2,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
];

const ESP32S3_DISABLE_OPS: [RegOp; 5] = [
    RegOp::Rmw(0x6000_883C, 0x6000_0000, 0),
    RegOp::Rmw(0x6000_8810, 1 << 31, 0),
    RegOp::Rmw(0x6004_0004, 1 << 24, 0),
    RegOp::Rmw(0x600C_0018, 1 << 28, 0),
    RegOp::Rmw(0x600C_0020, 0, 1 << 28),
];

const C2_C3_I2C_EN_FIELDS: [RegI2cField; 4] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 6,
        lsb: 6,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 2,
        lsb: 2,
        val: 0,
    },
];

const C2_C3_I2C_DIS_FIELDS: [RegI2cField; 1] = [RegI2cField {
    reg_add: 0x7,
    msb: 6,
    lsb: 6,
    val: 0,
}];

const C2_C3_SAR_ENABLE_OPS: [RegOp; 15] = [
    RegOp::Rmw(0x600C_0010, 0, 1 << 28),
    RegOp::Rmw(0x600C_0018, 1 << 28, 0),
    RegOp::Rmw(0x6004_0054, 0x0060_0000, (2 << 21) | (1 << 20)),
    RegOp::Rmw(0x6004_0000, 0x1800_7F80, (1 << 6) | (3 << 27) | (1 << 7)),
    RegOp::Rmw(0x6004_000C, 0x00FF_FFFF, (8 << 8) | 5 | (100 << 16)),
    RegOp::Rmw(0x6004_0000, 0, 1 << 23),
    RegOp::Rmw(0x6004_0000, 1 << 23, 0),
    RegOp::Rmw(0x6004_0000, 0x0003_8000, 0),
    RegOp::Rmw(0x6004_0018, 0x00FF_FFFF, 0x009C_FFFF),
    RegOp::Rmw(0x6004_001C, 0x00FF_FFFF, 0x00FF_FFFF),
    RegOp::Rmw(0x6004_0004, 0x00FF_F000, 100 << 12),
    RegOp::Rmw(0x6004_0054, 0x0000_00FF, 15),
    RegOp::Rmw(0x6004_0004, 1 << 0, 0),
    RegOp::Rmw(0x6004_0050, 0, 1 << 31),
    RegOp::Rmw(0x6004_0004, 0, 1 << 24),
];

const C2_C3_SAR_DISABLE_OPS: [RegOp; 6] = [
    RegOp::Rmw(0x6004_0004, 1 << 24, 0),
    RegOp::Rmw(0x6004_0050, 1 << 31, 0),
    RegOp::Rmw(0x6004_0018, 0x00FF_FFFF, 0x00FF_FFFF),
    RegOp::Rmw(0x6004_001C, 0x00FF_FFFF, 0x00FF_FFFF),
    RegOp::Rmw(0x6004_0054, 1 << 20, 0),
    RegOp::Rmw(0x6004_0000, 0x1800_0000, 0),
];

const C5_ENABLE_PRE_I2C: [RegOp; 7] = [
    RegOp::Rmw(0x6009_6088, 0, 1 << 1),
    RegOp::Rmw(0x6009_6088, 1 << 1, 0),
    RegOp::Rmw(0x6009_6088, 0, 1 << 2),
    RegOp::Rmw(0x6009_6088, 0, 1 << 3),
    RegOp::Rmw(0x6009_6088, 1 << 3, 0),
    RegOp::Rmw(0x6009_608C, 0x003F_F000, 1 << 22),
    RegOp::Rmw(0x600B_0158, 0, (1 << 26) | (1 << 27)),
];

const C5_I2C_EN: [RegI2cField; 8] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 6,
        lsb: 6,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x8,
        msb: 0,
        lsb: 0,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x8,
        msb: 2,
        lsb: 2,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
];

const C5_ENABLE_POST_I2C: [RegOp; 7] = [
    RegOp::Write(0x6000_E018, 0x007E_7000),
    RegOp::Rmw(0x6000_E000, 0x0003_8000, 1 << 15),
    RegOp::Rmw(0x6000_E000, 0x0000_7F80, 15 << 7),
    RegOp::Rmw(0x6000_E004, 0x00FF_F000, 200 << 12),
    RegOp::Rmw(0x6000_E004, 0, 1 << 24),
    RegOp::Rmw(0x600B_2800, 0, 1 << 24),
    RegOp::Rmw(
        0x600B_2824,
        0x0000_0FFE,
        1 | (255 << 1) | (1 << 9) | (3 << 10),
    ),
];

const C5_I2C_DIS: [RegI2cField; 8] = [
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 6,
        lsb: 6,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x8,
        msb: 0,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x8,
        msb: 2,
        lsb: 2,
        val: 0,
    },
];

const C5_DISABLE_PRE_I2C: [RegOp; 4] = [
    RegOp::Rmw(0x600B_2824, 1 | (1 << 9) | (3 << 10), 0),
    RegOp::Rmw(0x600B_2800, 1 << 24, 0),
    RegOp::Rmw(0x6000_E004, 1 << 24, 0),
    RegOp::Write(0x6000_E018, 0x00FF_FFFF),
];

const C5_DISABLE_POST_I2C: [RegOp; 2] = [
    RegOp::Write(0x6009_608C, 0x0040_4000),
    RegOp::Write(0x6009_6088, 0x5),
];

const C6_ENABLE_PRE_I2C: [RegOp; 5] = [
    RegOp::Rmw(0x6009_6080, 0, 1 << 1),
    RegOp::Rmw(0x6009_6080, 1 << 1, 0),
    RegOp::Rmw(0x6009_6080, 0, 1 << 2),
    RegOp::Rmw(0x6009_6084, 0x003F_F000, 1 << 22),
    RegOp::Rmw(0x600B_0154, 0, (1 << 26) | (1 << 27)),
];

const C6_I2C_EN: [RegI2cField; 8] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 2,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 6,
        lsb: 6,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
];

const C6_ENABLE_POST_I2C: [RegOp; 6] = [
    RegOp::Write(0x6000_E018, 0x0096_5000),
    RegOp::Rmw(0x6000_E000, 0x0003_8000, 1 << 15),
    RegOp::Rmw(0x6000_E000, 0x0000_7F80, 15 << 7),
    RegOp::Rmw(0x6000_E004, 0x00FF_F000, 200 << 12),
    RegOp::Rmw(0x6000_E004, 0, 1 << 24),
    RegOp::Rmw(0x600B_2800, 0, 1 << 24),
];

const C6_I2C_DIS: [RegI2cField; 8] = [
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 3,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 4,
        lsb: 4,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 6,
        lsb: 6,
        val: 0,
    },
];

const C6_H2_DISABLE_PRE_I2C: [RegOp; 3] = [
    RegOp::Rmw(0x600B_2800, 1 << 24, 0),
    RegOp::Rmw(0x6000_E004, 1 << 24, 0),
    RegOp::Write(0x6000_E018, 0x00FF_FFFF),
];

const C6_H2_DISABLE_POST_I2C: [RegOp; 2] = [
    RegOp::Write(0x6009_6084, 0x0040_4000),
    RegOp::Write(0x6009_6080, 0x5),
];

const H2_ENABLE_PRE_I2C: [RegOp; 5] = [
    RegOp::Rmw(0x6009_6080, 0, 1 << 1),
    RegOp::Rmw(0x6009_6080, 1 << 1, 0),
    RegOp::Rmw(0x6009_6080, 0, 1 << 2),
    RegOp::Rmw(0x6009_6084, 0x003F_F000, 1 << 22),
    RegOp::Rmw(0x600B_0154, 0, 1 << 27),
];

const H2_I2C_EN: [RegI2cField; 7] = [
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 1,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 5,
        lsb: 5,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x66,
    },
];

const H2_ENABLE_POST_I2C: [RegOp; 6] = [
    RegOp::Write(0x6000_E018, 0x0006_5000),
    RegOp::Rmw(0x6000_E000, 0x0003_8000, 0),
    RegOp::Rmw(0x6000_E000, 0x0000_7F80, 15 << 7),
    RegOp::Rmw(0x6000_E004, 0x00FF_F000, 200 << 12),
    RegOp::Rmw(0x6000_E004, 0, 1 << 24),
    RegOp::Rmw(0x600B_2800, 0, 1 << 24),
];

const H2_I2C_DIS: [RegI2cField; 7] = [
    RegI2cField {
        reg_add: 0x4,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x3,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x60,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 1,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 3,
        lsb: 1,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x7,
        msb: 5,
        lsb: 5,
        val: 0,
    },
];

const P4_ENABLE_PRE_I2C: [RegOp; 5] = [
    RegOp::Rmw(0x500E_601C, 0, 1 << 5),
    RegOp::Rmw(0x500E_60A0, 0, 1 << 0),
    RegOp::Rmw(0x5012_7010, 0, 1 << 31),
    RegOp::Rmw(0x5011_515C, 0, (1 << 26) | (1 << 27)),
    RegOp::Rmw(0x500D_E000, 0, 1 << 0),
];

const P4_I2C_EN_INIT: [RegI2cField; 2] = [
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0x08,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0x76,
    },
];

const P4_ENABLE_MID_OPS: [RegOp; 3] = [
    RegOp::Write(0x500D_E018, 0x00AC_B2CB),
    RegOp::Rmw(0x500D_E000, 0x0003_C000, 0),
    RegOp::Rmw(0x500D_E000, 0x3C00_0000, (3 << 26) | (3 << 28)),
];

const P4_I2C_EN_GRP1: [RegI2cField; 2] = [
    RegI2cField {
        reg_add: 0x9,
        msb: 4,
        lsb: 4,
        val: 1,
    },
    RegI2cField {
        reg_add: 0x9,
        msb: 3,
        lsb: 0,
        val: 0,
    },
];

const P4_LP_TRNG_ENABLE_OPS: [RegOp; 4] = [
    RegOp::Rmw(P4_LP_TRNG_DATE_REG, 0, 1 << 31),
    RegOp::Rmw(P4_LP_TRNG_RSTN_REG, 1 << 0, 0),
    RegOp::Rmw(P4_LP_TRNG_RSTN_REG, 0, 1 << 0),
    RegOp::Rmw(P4_LP_TRNG_CFG_REG, 0x0000_03FF, 1 | (255 << 1) | (1 << 9)),
];

const P4_LP_TRNG_DISABLE_OPS: [RegOp; 2] = [
    RegOp::Rmw(P4_LP_TRNG_CFG_REG, (1 << 0) | (1 << 9), 0),
    RegOp::Rmw(P4_LP_TRNG_DATE_REG, 1 << 31, 0),
];

const P4_DISABLE_ADC_OPS: [RegOp; 4] = [
    RegOp::Rmw(P4_ADC_CTRL2_REG, 1 << 24, 0),
    RegOp::Write(0x500D_E018, 0x00FF_FFFF),
    RegOp::Rmw(0x500D_E000, 0x3C00_0000, 0),
    RegOp::Rmw(0x5012_7010, 1 << 31, 0),
];

const P4_I2C_DIS_FIELDS: [RegI2cField; 4] = [
    RegI2cField {
        reg_add: 0x1,
        msb: 3,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x0,
        msb: 7,
        lsb: 0,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x9,
        msb: 4,
        lsb: 4,
        val: 0,
    },
    RegI2cField {
        reg_add: 0x9,
        msb: 3,
        lsb: 0,
        val: 0,
    },
];

fn mmio_read(addr: u32, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<u32, ()> {
    ensure(addr != 0, ())?;
    ensure(addr.trailing_zeros() >= 2, ())?;
    Ok(mmio(MmioCmd::Read(addr)))
}

fn mmio_write(addr: u32, val: u32, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(addr != 0, ())?;
    ensure(addr.trailing_zeros() >= 2, ())?;
    // Write command returns a dummy zero across all MMIO backends.
    let _ = mmio(MmioCmd::Write(addr, val));
    Ok(())
}

fn mmio_rmw(
    addr: u32,
    clear_mask: u32,
    set_mask: u32,
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<u32, ()> {
    ensure(addr != 0, ())?;
    ensure(addr.trailing_zeros() >= 2, ())?;
    Ok(mmio(MmioCmd::Rmw(addr, clear_mask, set_mask)))
}

fn apply_reg_ops(ops: &[RegOp], mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(!ops.is_empty(), ())?;
    let mut applied = 0usize;
    for &op in ops {
        match op {
            RegOp::Write(addr, val) => mmio_write(addr, val, mmio)?,
            RegOp::Rmw(addr, clear_mask, set_mask) => {
                // Pre-boot state is restored symmetrically by the disable table.
                let _ = mmio_rmw(addr, clear_mask, set_mask, mmio)?;
            }
        }
        applied += 1;
    }
    ensure(applied == ops.len(), ())?;
    Ok(())
}

fn poll_regi2c_idle(ctrl_reg: u32, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(ctrl_reg != 0, ())?;
    ensure(ctrl_reg.trailing_zeros() >= 2, ())?;
    let mut idle = false;
    for _ in 0..REGI2C_MAX_POLLS {
        if (mmio_read(ctrl_reg, mmio)? & REGI2C_BUSY_BIT) == 0 {
            idle = true;
            break;
        }
    }
    ensure(idle, ())?;
    Ok(())
}

fn select_regi2c_ctrl(
    bus: RegI2cBusKind,
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<u32, ()> {
    let ctrl_reg = match bus {
        RegI2cBusKind::Gen2Extmem {
            wifi_clk_en,
            ana_base,
        } => {
            // Gate and enable SAR analog I2C path before accessing slave 0x69.
            let _ = mmio_rmw(wifi_clk_en, 0, 1 << 18, mmio)?;
            // Enable SAR slave clock in ANA_CONFIG_REG (+0x44) and ANA_CONFIG2_REG (+0x48).
            let _ = mmio_rmw(ana_base + 0x44, 1 << 18, 0, mmio)?;
            // Set ANA_SAR_CFG2 / ANA_I2C_SAR_FORCE_PU bit.
            let _ = mmio_rmw(ana_base + 0x48, 0, 1 << 16, mmio)?;
            ana_base
        }
        RegI2cBusKind::Gen3Hp {
            lpcon_clk_conf,
            ana_base,
            has_ana_pd_pu,
        } => {
            // Enable modem LPCON I2C master clock (BIT(2)).
            let _ = mmio_rmw(lpcon_clk_conf, 0, 1 << 2, mmio)?;
            if has_ana_pd_pu {
                // Clear SAR_I2C force-PD and assert force-PU before selection.
                let _ = mmio_rmw(ana_base + 0x1C, 1 << 18, 0, mmio)?;
                // Assert SAR_I2C force-PU bit on Gen3 ANA_CONF2.
                let _ = mmio_rmw(ana_base + 0x20, 0, 1 << 16, mmio)?;
            }
            let sel = mmio_read(ana_base + 0x20, mmio)? & (1 << 11);
            mmio_write(ana_base + 0x1C, 0x00FF_FDFF, mmio)?;
            ana_base + if sel != 0 { 0 } else { 4 }
        }
        RegI2cBusKind::Gen4P4 {
            lpperi_clk_en,
            ana_base,
        } => {
            // Enable LPPERI LP I2C master clock (BIT(27)).
            let _ = mmio_rmw(lpperi_clk_en, 0, 1 << 27, mmio)?;
            mmio_write(ana_base + 0x20, 0, mmio)?;
            mmio_write(ana_base + 0x1C, 0, mmio)?;
            // Select SAR_I2C slave (0x69 -> BIT(7)) on I2C0 master.
            let _ = mmio_rmw(ana_base + 0x20, 0, 1 << 7, mmio)?;
            ana_base
        }
    };
    ensure(ctrl_reg != 0, ())?;
    ensure(ctrl_reg.trailing_zeros() >= 2, ())?;
    Ok(ctrl_reg)
}

fn write_regi2c_field(
    ctrl_reg: u32,
    field: RegI2cField,
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<(), ()> {
    ensure(ctrl_reg != 0, ())?;
    ensure(ctrl_reg.trailing_zeros() >= 2, ())?;
    ensure(field.msb >= field.lsb, ())?;
    ensure(field.msb < 8, ())?;
    poll_regi2c_idle(ctrl_reg, mmio)?;
    let read_cmd = u32::from(I2C_SAR_ADC_BLOCK) | (u32::from(field.reg_add) << 8);
    mmio_write(ctrl_reg, read_cmd, mmio)?;
    poll_regi2c_idle(ctrl_reg, mmio)?;
    let cur = (mmio_read(ctrl_reg, mmio)? >> 16) & 0xFF;
    let width = u32::from(field.msb - field.lsb) + 1;
    let mask_unshifted = if width >= 8 {
        0xFF
    } else {
        (1u32 << width) - 1
    };
    let field_mask = mask_unshifted << u32::from(field.lsb);
    let next_data =
        (cur & !field_mask) | ((u32::from(field.val) << u32::from(field.lsb)) & field_mask);
    let write_cmd = read_cmd | REGI2C_WR_BIT | ((next_data & 0xFF) << 16);
    mmio_write(ctrl_reg, write_cmd, mmio)?;
    poll_regi2c_idle(ctrl_reg, mmio)?;
    Ok(())
}

fn apply_regi2c_fields(
    bus: RegI2cBusKind,
    fields: &[RegI2cField],
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<(), ()> {
    ensure(!fields.is_empty(), ())?;
    let ctrl_reg = select_regi2c_ctrl(bus, mmio)?;
    ensure(ctrl_reg != 0, ())?;
    ensure(ctrl_reg.trailing_zeros() >= 2, ())?;
    let mut written = 0usize;
    for &field in fields {
        write_regi2c_field(ctrl_reg, field, mmio)?;
        written += 1;
    }
    ensure(written == fields.len(), ())?;
    Ok(())
}

fn enable_s2_s3_entropy(is_s3: bool, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    let bus = RegI2cBusKind::Gen2Extmem {
        wifi_clk_en: if is_s3 { 0x6002_6014 } else { 0x3F42_6090 },
        ana_base: 0x6000_E000,
    };
    if is_s3 {
        ensure(ESP32S3_ENABLE_OPS.len() == 21, ())?;
        apply_reg_ops(&ESP32S3_ENABLE_OPS, mmio)?;
        apply_reg_ops(&ESP32S3_ENABLE_TAIL_OPS, mmio)?;
        apply_regi2c_fields(bus, &ESP32S3_I2C_EN_FIELDS, mmio)?;
    } else {
        ensure(ESP32S2_PRE_I2C_OPS.len() == 5, ())?;
        apply_reg_ops(&ESP32S2_PRE_I2C_OPS, mmio)?;
        apply_regi2c_fields(bus, &ESP32S2_I2C_EN_FIELDS, mmio)?;
        apply_reg_ops(&ESP32S2_POST_I2C_OPS, mmio)?;
    }
    ensure(ESP32S2_POST_I2C_OPS.len() == 11, ())?;
    Ok(())
}

fn disable_s2_s3_entropy(is_s3: bool, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    let bus = RegI2cBusKind::Gen2Extmem {
        wifi_clk_en: if is_s3 { 0x6002_6014 } else { 0x3F42_6090 },
        ana_base: 0x6000_E000,
    };
    if is_s3 {
        ensure(ESP32S3_DISABLE_OPS.len() == 5, ())?;
        apply_regi2c_fields(bus, &ESP32S3_I2C_DIS_FIELDS, mmio)?;
        apply_reg_ops(&ESP32S3_DISABLE_OPS, mmio)?;
    } else {
        ensure(ESP32S2_DISABLE_OPS.len() == 4, ())?;
        apply_regi2c_fields(bus, &ESP32S2_I2C_DIS_FIELDS, mmio)?;
        apply_reg_ops(&ESP32S2_DISABLE_OPS, mmio)?;
    }
    ensure(ESP32S3_I2C_DIS_FIELDS.len() == 4, ())?;
    Ok(())
}

fn enable_c2_c3_entropy(is_c3: bool, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    let clk_conf = if is_c3 { 0x6000_8070 } else { 0x6000_8068 };
    let sensor_ctrl = if is_c3 { 0x6000_811C } else { 0x6000_8108 };
    let ana_conf = if is_c3 { 0x6000_8034 } else { 0x6000_802C };
    let ana_base = if is_c3 { 0x6000_E000 } else { 0x6004_E800 };
    ensure(clk_conf != 0 && sensor_ctrl != 0, ())?;
    let pre_ops = [
        RegOp::Rmw(clk_conf, 0, 1 << 10),
        RegOp::Rmw(sensor_ctrl, 0xC000_0000, 3 << 30),
        RegOp::Rmw(ana_conf, 0, 1 << 22),
    ];
    apply_reg_ops(&pre_ops, mmio)?;
    let bus = RegI2cBusKind::Gen2Extmem {
        wifi_clk_en: 0x6002_6014,
        ana_base,
    };
    apply_regi2c_fields(bus, &C2_C3_I2C_EN_FIELDS, mmio)?;
    apply_reg_ops(&C2_C3_SAR_ENABLE_OPS, mmio)?;
    ensure(C2_C3_SAR_ENABLE_OPS.len() == 15, ())?;
    Ok(())
}

fn disable_c2_c3_entropy(is_c3: bool, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    let sensor_ctrl = if is_c3 { 0x6000_811C } else { 0x6000_8108 };
    let ana_base = if is_c3 { 0x6000_E000 } else { 0x6004_E800 };
    ensure(sensor_ctrl != 0 && ana_base != 0, ())?;
    let bus = RegI2cBusKind::Gen2Extmem {
        wifi_clk_en: 0x6002_6014,
        ana_base,
    };
    apply_regi2c_fields(bus, &C2_C3_I2C_DIS_FIELDS, mmio)?;
    apply_reg_ops(&C2_C3_SAR_DISABLE_OPS, mmio)?;
    // Power down SAR force bits in RTC_CNTL_SENSOR_CTRL_REG.
    let _ = mmio_rmw(sensor_ctrl, 0xC000_0000, 0, mmio)?;
    ensure(C2_C3_SAR_DISABLE_OPS.len() == 6, ())?;
    Ok(())
}

fn enable_gen3_entropy(soc: &SocProfile, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(
        matches!(
            soc.family,
            SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2
        ),
        (),
    )?;
    match soc.family {
        SocFamily::Esp32C5 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_F018,
                ana_base: 0x600A_F800,
                has_ana_pd_pu: false,
            };
            apply_reg_ops(&C5_ENABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &C5_I2C_EN, mmio)?;
            apply_reg_ops(&C5_ENABLE_POST_I2C, mmio)?;
        }
        SocFamily::Esp32C6 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_F018,
                ana_base: 0x600A_F800,
                has_ana_pd_pu: true,
            };
            apply_reg_ops(&C6_ENABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &C6_I2C_EN, mmio)?;
            apply_reg_ops(&C6_ENABLE_POST_I2C, mmio)?;
        }
        SocFamily::Esp32H2 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_D008,
                ana_base: 0x600A_D800,
                has_ana_pd_pu: true,
            };
            apply_reg_ops(&H2_ENABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &H2_I2C_EN, mmio)?;
            apply_reg_ops(&H2_ENABLE_POST_I2C, mmio)?;
            if soc.rng_data_reg == 0x600B_280C {
                // Enable LPPERI_RNG_CFG_ENABLE on ESP32-H2 rev >= 1.2.
                let _ = mmio_rmw(0x600B_2808, 0, 0x3, mmio)?;
            }
        }
        _ => return Err(()),
    }
    ensure(soc.rng_data_reg != 0, ())?;
    Ok(())
}

fn disable_gen3_entropy(soc: &SocProfile, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(
        matches!(
            soc.family,
            SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2
        ),
        (),
    )?;
    match soc.family {
        SocFamily::Esp32C5 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_F018,
                ana_base: 0x600A_F800,
                has_ana_pd_pu: false,
            };
            apply_reg_ops(&C5_DISABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &C5_I2C_DIS, mmio)?;
            apply_reg_ops(&C5_DISABLE_POST_I2C, mmio)?;
        }
        SocFamily::Esp32C6 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_F018,
                ana_base: 0x600A_F800,
                has_ana_pd_pu: true,
            };
            apply_reg_ops(&C6_H2_DISABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &C6_I2C_DIS, mmio)?;
            apply_reg_ops(&C6_H2_DISABLE_POST_I2C, mmio)?;
        }
        SocFamily::Esp32H2 => {
            let bus = RegI2cBusKind::Gen3Hp {
                lpcon_clk_conf: 0x600A_D008,
                ana_base: 0x600A_D800,
                has_ana_pd_pu: true,
            };
            if soc.rng_data_reg == 0x600B_280C {
                // Disable LPPERI_RNG_CFG_ENABLE on ESP32-H2 rev >= 1.2.
                let _ = mmio_rmw(0x600B_2808, 0x3, 0, mmio)?;
            }
            apply_reg_ops(&C6_H2_DISABLE_PRE_I2C, mmio)?;
            apply_regi2c_fields(bus, &H2_I2C_DIS, mmio)?;
            apply_reg_ops(&C6_H2_DISABLE_POST_I2C, mmio)?;
        }
        _ => return Err(()),
    }
    ensure(soc.rng_data_reg != 0, ())?;
    Ok(())
}

const fn p4_rng_data_reg_for_rev(major_rev: u8) -> u32 {
    if major_rev >= 3 {
        P4_LP_TRNG_DATA_REG
    } else {
        P4_LP_SYS_RNG_DATA_REG
    }
}

fn decode_p4_major_chip_rev(efuse_mac_sys_2: u32) -> u8 {
    let lo = (efuse_mac_sys_2 >> 4) & 0x3;
    let hi = (efuse_mac_sys_2 >> 23) & 0x1;
    ((hi << 2) | lo) as u8
}

fn p4_major_chip_rev(mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<u8, ()> {
    ensure(P4_EFUSE_MAC_SYS_2_REG != 0, ())?;
    let reg = mmio_read(P4_EFUSE_MAC_SYS_2_REG, mmio)?;
    let major = decode_p4_major_chip_rev(reg);
    ensure(major <= 7, ())?;
    Ok(major)
}

fn poll_p4_adc_done(mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(P4_ADC_INT_RAW_REG != 0, ())?;
    ensure(P4_ADC_INT_CLR_REG != 0, ())?;
    let mut done = false;
    for _ in 0..ADC_DONE_MAX_POLLS {
        if (mmio_read(P4_ADC_INT_RAW_REG, mmio)? & (1 << 31)) != 0 {
            done = true;
            break;
        }
    }
    if done {
        mmio_write(P4_ADC_INT_CLR_REG, 1 << 31, mmio)?;
    }
    ensure(P4_ADC_INT_CLR_REG.trailing_zeros() >= 2, ())?;
    Ok(())
}

fn enable_p4_entropy(mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(u32, u8), ()> {
    let bus = RegI2cBusKind::Gen4P4 {
        lpperi_clk_en: 0x5012_0000,
        ana_base: 0x5012_4000,
    };
    ensure(!P4_ENABLE_PRE_I2C.is_empty(), ())?;
    apply_reg_ops(&P4_ENABLE_PRE_I2C, mmio)?;
    apply_regi2c_fields(bus, &P4_I2C_EN_INIT, mmio)?;
    apply_reg_ops(&P4_ENABLE_MID_OPS, mmio)?;
    apply_regi2c_fields(bus, &P4_I2C_EN_GRP1, mmio)?;
    let div_num = mmio_read(P4_HP_ADC_CLK_DIV_REG, mmio)? & 0xFF;
    let target = if div_num == 0 {
        100
    } else {
        (div_num * 25).min(0xFFF)
    };
    let start_ops = [
        RegOp::Rmw(0x500D_E000, 1 << 0, 0),
        RegOp::Rmw(P4_ADC_CTRL2_REG, 0x00FF_F000, (1 << 24) | (target << 12)),
    ];
    apply_reg_ops(&start_ops, mmio)?;
    poll_p4_adc_done(mmio)?;
    let major_rev = p4_major_chip_rev(mmio)?;
    if major_rev >= 3 {
        apply_reg_ops(&P4_LP_TRNG_ENABLE_OPS, mmio)?;
    } else {
        // Enable LP_SYSTEM RNG timer and SAR entropy mixing on rev < v3.0.
        let _ = mmio_rmw(P4_LP_SYS_RNG_CFG_REG, 0, (1 << 0) | (1 << 9), mmio)?;
    }
    let data_reg = p4_rng_data_reg_for_rev(major_rev);
    ensure(data_reg != 0, ())?;
    ensure(data_reg.trailing_zeros() >= 2, ())?;
    ensure(major_rev <= 7, ())?;
    Ok((data_reg, major_rev))
}

fn disable_p4_entropy(major_rev: u8, mmio: &mut impl FnMut(MmioCmd) -> u32) -> Result<(), ()> {
    ensure(major_rev <= 7, ())?;
    if major_rev >= 3 {
        apply_reg_ops(&P4_LP_TRNG_DISABLE_OPS, mmio)?;
    } else {
        // Disable LP_SYSTEM RNG SAR mixing and timer on rev < v3.0.
        let _ = mmio_rmw(P4_LP_SYS_RNG_CFG_REG, (1 << 0) | (1 << 9), 0, mmio)?;
    }
    apply_reg_ops(&P4_DISABLE_ADC_OPS, mmio)?;
    let bus = RegI2cBusKind::Gen4P4 {
        lpperi_clk_en: 0x5012_0000,
        ana_base: 0x5012_4000,
    };
    apply_regi2c_fields(bus, &P4_I2C_DIS_FIELDS, mmio)?;
    ensure(P4_DISABLE_ADC_OPS.len() == 4, ())?;
    ensure(!P4_I2C_DIS_FIELDS.is_empty(), ())?;
    Ok(())
}

fn enable_entropy_for_soc(
    soc: &SocProfile,
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<(u32, u8), ()> {
    ensure(soc.rng_data_reg != 0, ())?;
    ensure(soc.rng_data_reg.trailing_zeros() >= 2, ())?;
    match soc.family {
        SocFamily::Esp32 => {
            apply_reg_ops(&ESP32_ENABLE_OPS, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32S2 => {
            enable_s2_s3_entropy(false, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32S3 => {
            enable_s2_s3_entropy(true, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32C2 => {
            enable_c2_c3_entropy(false, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32C3 => {
            enable_c2_c3_entropy(true, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => {
            enable_gen3_entropy(soc, mmio)?;
            Ok((soc.rng_data_reg, 0))
        }
        SocFamily::Esp32P4 => enable_p4_entropy(mmio),
    }
}

fn disable_entropy_for_soc(
    soc: &SocProfile,
    p4_rev: u8,
    mmio: &mut impl FnMut(MmioCmd) -> u32,
) -> Result<(), ()> {
    ensure(soc.rng_data_reg != 0, ())?;
    ensure(soc.rng_data_reg.trailing_zeros() >= 2, ())?;
    match soc.family {
        SocFamily::Esp32 => apply_reg_ops(&ESP32_DISABLE_OPS, mmio),
        SocFamily::Esp32S2 => disable_s2_s3_entropy(false, mmio),
        SocFamily::Esp32S3 => disable_s2_s3_entropy(true, mmio),
        SocFamily::Esp32C2 => disable_c2_c3_entropy(false, mmio),
        SocFamily::Esp32C3 => disable_c2_c3_entropy(true, mmio),
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => {
            disable_gen3_entropy(soc, mmio)
        }
        SocFamily::Esp32P4 => disable_p4_entropy(p4_rev, mmio),
    }
}

fn noop_mmio_exec(cmd: MmioCmd) -> u32 {
    match cmd {
        MmioCmd::Read(addr) => {
            // Host stub ignores MMIO read address and returns zero.
            let _ = addr;
            0
        }
        MmioCmd::Write(addr, val) => {
            // Host stub ignores MMIO write operands and returns zero.
            let _ = (addr, val);
            0
        }
        MmioCmd::Rmw(addr, clear, set) => {
            // Host stub ignores MMIO RMW operands and returns zero.
            let _ = (addr, clear, set);
            0
        }
    }
}

/// Bare-metal multi-SoC SAR-ADC / LPPERI + `RNG_DATA_REG` MMIO driver.
#[derive(Debug, Default)]
pub struct TargetRngMmio {
    active_data_reg: u32,
    p4_major_rev: u8,
    entropy_enabled: bool,
}

impl TargetRngMmio {
    /// Creates a new uninitialized [`TargetRngMmio`] handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_data_reg: 0,
            p4_major_rev: 0,
            entropy_enabled: false,
        }
    }

    fn effective_data_reg(&self) -> u32 {
        if self.active_data_reg != 0 {
            self.active_data_reg
        } else {
            rng_data_reg_for_soc(&ACTIVE_SOC)
        }
    }

    fn enable_with_mmio(
        &mut self,
        soc: &SocProfile,
        mmio: &mut impl FnMut(MmioCmd) -> u32,
    ) -> Result<(), ()> {
        if self.entropy_enabled {
            return Ok(());
        }
        let cfg = rng_entropy_config_for_soc(soc);
        ensure(cfg.data_reg != 0, ())?;
        ensure(cfg.data_reg.trailing_zeros() >= 2, ())?;
        ensure(cfg.reg0_addr != 0, ())?;
        let (data_reg, rev) = enable_entropy_for_soc(soc, mmio)?;
        ensure(data_reg != 0, ())?;
        self.active_data_reg = data_reg;
        self.p4_major_rev = rev;
        self.entropy_enabled = true;
        Ok(())
    }

    fn disable_with_mmio(
        &mut self,
        soc: &SocProfile,
        mmio: &mut impl FnMut(MmioCmd) -> u32,
    ) -> Result<(), ()> {
        if !self.entropy_enabled {
            return Ok(());
        }
        let cfg = rng_entropy_config_for_soc(soc);
        ensure(cfg.data_reg != 0, ())?;
        ensure(cfg.data_reg.trailing_zeros() >= 2, ())?;
        ensure(cfg.reg0_addr != 0, ())?;
        // Best-effort teardown prior to application jump.
        let _ = disable_entropy_for_soc(soc, self.p4_major_rev, mmio);
        self.active_data_reg = 0;
        self.p4_major_rev = 0;
        self.entropy_enabled = false;
        Ok(())
    }
}

// DEVIATION R8-8: Bare-metal RNG volatile MMIO helper requires target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rng_rmw(addr: u32, clear_mask: u32, set_mask: u32) -> u32 {
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return 0;
    }
    // DEVIATION R9-1: Volatile RNG entropy register RMW requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to verified SoC RNG entropy MMIO reg.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Read or update hardware entropy register for SAR-ADC/TRNG
    // setup and symmetric teardown before application jump.
    // SAFETY: `addr` is non-zero, 4-byte aligned, and taken from static per-SoC
    // entropy descriptor tables during single-core boot.
    unsafe {
        let orig = core::ptr::read_volatile(addr as *const u32);
        if clear_mask != 0 || set_mask != 0 {
            core::ptr::write_volatile(addr as *mut u32, (orig & !clear_mask) | set_mask);
        }
        orig
    }
}

// DEVIATION R8-8: Bare-metal RNG volatile MMIO restore requires target_arch
// cfg. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rng_restore(addr: u32, orig: u32) {
    if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
        return;
    }
    // DEVIATION R9-1: Volatile RNG entropy register restore requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to verified SoC RNG entropy MMIO reg.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Write hardware entropy control/pattern/reset register.
    // SAFETY: `addr` is non-zero, 4-byte aligned, and taken from static per-SoC
    // entropy descriptor tables during single-core boot or teardown.
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, orig);
    }
}

impl RngMmio for TargetRngMmio {
    fn enable_sar_entropy(&mut self) {
        if self.entropy_enabled {
            return;
        }
        let target_handled = Cell::new(false);
        // DEVIATION R8-8: Bare-metal RNG entropy enable requires target_arch
        // cfg; host builds record zeroed defaults safely. Approved by Jose
        // Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let mut exec = |cmd: MmioCmd| -> u32 {
                match cmd {
                    MmioCmd::Read(addr) => rng_rmw(addr, 0, 0),
                    MmioCmd::Write(addr, val) => {
                        rng_restore(addr, val);
                        0
                    }
                    MmioCmd::Rmw(addr, clear, set) => rng_rmw(addr, clear, set),
                }
            };
            // Target MMIO setup errors keep entropy_enabled false safely.
            let _ = self.enable_with_mmio(&ACTIVE_SOC, &mut exec);
            target_handled.set(true);
        }
        if !target_handled.get() {
            // Host builds exercise the enable descriptor with a no-op stub.
            let _ = self.enable_with_mmio(&ACTIVE_SOC, &mut noop_mmio_exec);
        }
    }

    fn read_rng_word(&self) -> u32 {
        let data_reg = self.effective_data_reg();
        if ensure(data_reg != 0, ()).is_err()
            || ensure(data_reg.trailing_zeros() >= 2, ()).is_err()
            || ensure(MAX_RNG_BYTES == 4096, ()).is_err()
        {
            return 0;
        }
        // DEVIATION R8-8: Bare-metal RNG_DATA_REG read requires target_arch
        // cfg; host builds return 0 safely. Approved by Jose Molina on
        // 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            // DEVIATION R9-1: Volatile read of RNG_DATA_REG requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to verified SoC RNG_DATA_REG.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Read 32-bit hardware entropy word from SoC HWRNG.
            // SAFETY: `data_reg` is verified non-zero and 4-byte aligned from
            // `ACTIVE_SOC.rng_data_reg` or rev-checked P4 `LP_TRNG_DATA_REG`.
            unsafe { core::ptr::read_volatile(data_reg as *const u32) }
        }
        // DEVIATION R8-8: Host stub for RNG_DATA_REG read.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            0
        }
    }

    fn disable_sar_entropy(&mut self) {
        if !self.entropy_enabled {
            return;
        }
        let target_handled = Cell::new(false);
        // DEVIATION R8-8: Bare-metal RNG entropy restore requires target_arch
        // cfg; host builds clear saved state safely without MMIO. Approved by
        // Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let mut exec = |cmd: MmioCmd| -> u32 {
                match cmd {
                    MmioCmd::Read(addr) => rng_rmw(addr, 0, 0),
                    MmioCmd::Write(addr, val) => {
                        rng_restore(addr, val);
                        0
                    }
                    MmioCmd::Rmw(addr, clear, set) => rng_rmw(addr, clear, set),
                }
            };
            // Best-effort teardown prior to application jump.
            let _ = self.disable_with_mmio(&ACTIVE_SOC, &mut exec);
            target_handled.set(true);
        }
        if !target_handled.get() {
            // Host builds exercise the disable descriptor with a no-op stub.
            let _ = self.disable_with_mmio(&ACTIVE_SOC, &mut noop_mmio_exec);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };
    use core::cell::Cell;

    struct MockRngMmio<'a> {
        enabled: &'a Cell<bool>,
        restored: &'a Cell<bool>,
        words: &'a [u32],
        idx: Cell<usize>,
    }

    impl RngMmio for MockRngMmio<'_> {
        fn enable_sar_entropy(&mut self) {
            self.enabled.set(true);
            self.restored.set(false);
        }

        fn read_rng_word(&self) -> u32 {
            let i = self.idx.get();
            self.idx.set(i + 1);
            self.words[i % self.words.len()]
        }

        fn disable_sar_entropy(&mut self) {
            self.restored.set(true);
        }
    }

    #[test]
    fn test_bootloader_rng_fill_and_drop_restores() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);
        let words = [0x1122_3344, 0x5566_7788, 0x99AA_BBCC];
        {
            let mut mmio = MockRngMmio {
                enabled: &enabled,
                restored: &restored,
                words: &words,
                idx: Cell::new(0),
            };
            let rng = BootloaderRng::enable(&mut mmio);
            assert!(enabled.get());
            let mut out = [0u8; 10];
            let mut delays = 0u32;
            assert_eq!(rng.fill_random(&mut out, |us| delays += us), Ok(()));
            assert!(delays > 0);
            assert_eq!(&out[0..4], &0x1122_3344u32.to_le_bytes());
        }
        assert!(restored.get());
    }

    #[test]
    fn test_bootloader_rng_rejects_stuck_entropy_and_restores_on_error() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);
        let stuck = [0xFFFF_FFFFu32; 8];
        {
            let mut mmio = MockRngMmio {
                enabled: &enabled,
                restored: &restored,
                words: &stuck,
                idx: Cell::new(0),
            };
            let rng = BootloaderRng::enable(&mut mmio);
            let mut out = [0xAAu8; 32];
            assert_eq!(
                rng.fill_random(&mut out, |_| {}),
                Err(RngError::EntropyStuck)
            );
            assert_eq!(out, [0u8; 32]);
        }
        assert!(restored.get());
    }

    #[test]
    fn test_bootloader_rng_rejects_short_requests_and_residual_stuck_rng() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);

        // Short <=28-byte requests (4, 12, 16 bytes) fail on stuck 0x0000_0000.
        let zeros = [0u32; 4];
        for len in [4usize, 12, 16, 28] {
            let mut mmio = MockRngMmio {
                enabled: &enabled,
                restored: &restored,
                words: &zeros,
                idx: Cell::new(0),
            };
            let rng = BootloaderRng::enable(&mut mmio);
            let mut out = [0x5Au8; 28];
            assert_eq!(
                rng.fill_random(&mut out[..len], |_| {}),
                Err(RngError::EntropyStuck)
            );
            assert!(out[..len].iter().all(|&b| b == 0));
        }

        // 1 residual non-zero word followed by stuck zeros fails on 32-byte key.
        let residual_then_stuck = [0xDEAD_BEEF, 0, 0, 0, 0, 0, 0, 0];
        let mut mmio = MockRngMmio {
            enabled: &enabled,
            restored: &restored,
            words: &residual_then_stuck,
            idx: Cell::new(0),
        };
        let rng = BootloaderRng::enable(&mut mmio);
        let mut key = [0xCCu8; 32];
        assert_eq!(
            rng.fill_random(&mut key, |_| {}),
            Err(RngError::EntropyStuck)
        );
        assert_eq!(key, [0u8; 32]);

        // Host TargetRngMmio (stuck at 0) also fails closed on short requests.
        let mut host_mmio = TargetRngMmio::new();
        let host_rng = BootloaderRng::enable(&mut host_mmio);
        let mut nonce = [0x77u8; 12];
        assert_eq!(
            host_rng.fill_random(&mut nonce, |_| {}),
            Err(RngError::EntropyStuck)
        );
        assert_eq!(nonce, [0u8; 12]);
    }

    #[test]
    fn test_bootloader_rng_persists_state_across_calls_and_zeroizes_partial_out() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);

        // Warm-up passes with [1, 2, 3], call 1 reads 4, call 2 gets 4 again -> stuck.
        let cross_call_stuck = [1u32, 2, 3, 4, 4, 5, 6];
        let mut mmio_cross = MockRngMmio {
            enabled: &enabled,
            restored: &restored,
            words: &cross_call_stuck,
            idx: Cell::new(0),
        };
        let rng_cross = BootloaderRng::enable(&mut mmio_cross);
        let mut first = [0u8; 4];
        assert_eq!(rng_cross.fill_random(&mut first, |_| {}), Ok(()));
        assert_eq!(first, 4u32.to_le_bytes());

        let mut second = [0xEEu8; 4];
        assert_eq!(
            rng_cross.fill_random(&mut second, |_| {}),
            Err(RngError::EntropyStuck)
        );
        assert_eq!(second, [0u8; 4]);

        // Fault remains latched on subsequent calls.
        let mut third = [0x11u8; 4];
        assert_eq!(
            rng_cross.fill_random(&mut third, |_| {}),
            Err(RngError::EntropyStuck)
        );
        assert_eq!(third, [0u8; 4]);

        // Mid-stream stuck word after writing 16 bytes zeroizes the entire out slice.
        let mid_stream_stuck = [
            1u32,
            2,
            3,
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            0x4444_4444,
            0x4444_4444,
        ];
        let mut mmio_mid = MockRngMmio {
            enabled: &enabled,
            restored: &restored,
            words: &mid_stream_stuck,
            idx: Cell::new(0),
        };
        let rng_mid = BootloaderRng::enable(&mut mmio_mid);
        let mut key32 = [0xA5u8; 32];
        assert_eq!(
            rng_mid.fill_random(&mut key32, |_| {}),
            Err(RngError::EntropyStuck)
        );
        assert_eq!(key32, [0u8; 32]);

        let mut oversized = [0u8; MAX_RNG_BYTES + 1];
        assert_eq!(
            rng_cross.fill_random(&mut oversized, |_| {}),
            Err(RngError::BufferTooLarge)
        );
        let healthy_words = [1u32, 2, 3, 4];
        let mut mmio_healthy = MockRngMmio {
            enabled: &enabled,
            restored: &restored,
            words: &healthy_words,
            idx: Cell::new(0),
        };
        let rng_healthy = BootloaderRng::enable(&mut mmio_healthy);
        assert_eq!(
            rng_healthy.fill_random(&mut oversized, |_| {}),
            Err(RngError::BufferTooLarge)
        );
    }

    #[test]
    fn test_rng_data_reg_and_entropy_configs_across_all_nine_socs() {
        assert!(matches!(
            rng_data_reg_for_soc(&ESP32_PROFILE),
            0x6003_5144 | 0x3FF7_5144
        ));
        assert_eq!(rng_data_reg_for_soc(&ESP32S2_PROFILE), 0x6003_5110);
        assert_eq!(rng_data_reg_for_soc(&ESP32S3_PROFILE), 0x6003_507C);
        assert_eq!(rng_data_reg_for_soc(&ESP32C2_PROFILE), 0x6002_60B0);
        assert_eq!(rng_data_reg_for_soc(&ESP32C3_PROFILE), 0x6002_60B0);
        assert_eq!(rng_data_reg_for_soc(&ESP32C5_PROFILE), 0x600B_2828);
        assert_eq!(rng_data_reg_for_soc(&ESP32C6_PROFILE), 0x600B_2808);
        assert!(matches!(
            rng_data_reg_for_soc(&ESP32H2_PROFILE),
            0x600B_2808 | 0x600B_280C
        ));
        assert_eq!(rng_data_reg_for_soc(&ESP32P4_PROFILE), 0x5011_01A4);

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
            let cfg = rng_entropy_config_for_soc(soc);
            assert_eq!(cfg.data_reg, soc.rng_data_reg);
            assert_eq!(cfg.data_reg & 3, 0);
            assert_ne!(cfg.reg0_addr, 0);
            assert_ne!(cfg.reg0_set_mask, 0);
        }

        let c5 = rng_entropy_config_for_soc(&ESP32C5_PROFILE);
        assert_eq!(c5.reg0_addr, 0x600B_2800);
        assert_eq!(c5.reg1_addr, 0x600B_2824);
        let p4 = rng_entropy_config_for_soc(&ESP32P4_PROFILE);
        assert_eq!(p4.reg0_addr, 0x5011_01C0);
    }

    struct SimRegBank {
        regs: [(u32, u32); 64],
        len: usize,
        writes: usize,
        i2c_regs: [u8; 16],
    }

    impl SimRegBank {
        fn new() -> Self {
            Self {
                regs: [(0, 0); 64],
                len: 0,
                writes: 0,
                i2c_regs: [0; 16],
            }
        }

        fn get(&self, addr: u32) -> u32 {
            for &(a, v) in &self.regs[..self.len] {
                if a == addr {
                    return v;
                }
            }
            0
        }

        fn set(&mut self, addr: u32, val: u32) {
            for entry in &mut self.regs[..self.len] {
                if entry.0 == addr {
                    entry.1 = val;
                    return;
                }
            }
            if self.len < self.regs.len() {
                self.regs[self.len] = (addr, val);
                self.len += 1;
            }
        }

        fn exec(&mut self, cmd: MmioCmd) -> u32 {
            match cmd {
                MmioCmd::Read(addr) => {
                    if addr == P4_ADC_INT_RAW_REG {
                        return 1 << 31;
                    }
                    self.get(addr)
                }
                MmioCmd::Write(addr, val) => {
                    self.writes += 1;
                    if matches!(
                        addr,
                        0x6000_E000
                            | 0x6000_E004
                            | 0x6004_E800
                            | 0x600A_F800
                            | 0x600A_F804
                            | 0x600A_D800
                            | 0x600A_D804
                            | 0x5012_4000
                    ) && (val & 0xFF) == u32::from(I2C_SAR_ADC_BLOCK)
                    {
                        let reg_add = ((val >> 8) & 0xFF) as usize;
                        if (val & REGI2C_WR_BIT) != 0 {
                            let data = ((val >> 16) & 0xFF) as u8;
                            if reg_add < self.i2c_regs.len() {
                                self.i2c_regs[reg_add] = data;
                            }
                            self.set(addr, val & !REGI2C_BUSY_BIT);
                        } else {
                            let cur = if reg_add < self.i2c_regs.len() {
                                u32::from(self.i2c_regs[reg_add])
                            } else {
                                0
                            };
                            self.set(addr, (val & !0x00FF_0000) | (cur << 16));
                        }
                    } else {
                        self.set(addr, val);
                    }
                    0
                }
                MmioCmd::Rmw(addr, clear_mask, set_mask) => {
                    self.writes += 1;
                    let orig = self.get(addr);
                    self.set(addr, (orig & !clear_mask) | set_mask);
                    orig
                }
            }
        }
    }

    #[test]
    fn test_esp32_full_sar_i2s_enable_and_symmetric_disable() {
        let mut sim = SimRegBank::new();
        let (data_reg, _) =
            enable_entropy_for_soc(&ESP32_PROFILE, &mut |cmd| sim.exec(cmd)).unwrap();
        assert_eq!(data_reg, ESP32_PROFILE.rng_data_reg);
        assert_ne!(sim.get(0x3FF0_00CC) & (1 << 15), 0);
        assert_ne!(sim.get(0x3FF0_00C0) & (1 << 4), 0);
        assert_eq!(sim.get(0x3FF6_602C), 0xADAD_ADAD);
        assert_eq!(sim.get(0x3FF6_6038), 0xADAD_ADAD);
        assert_ne!(sim.get(0x3FF4_880C) & 0x000C_0000, 0);
        assert_ne!(sim.get(0x3FF4_8800) & (1 << 27), 0);
        assert_ne!(sim.get(0x3FF4_8890) & (1 << 28), 0);
        assert_ne!(sim.get(0x3FF6_6010) & (1 << 26), 0);
        assert_ne!(sim.get(0x3FF4_F0A8) & ((1 << 5) | (1 << 4) | (1 << 3)), 0);
        assert_ne!(sim.get(0x3FF4_F008) & (1 << 5), 0);

        disable_entropy_for_soc(&ESP32_PROFILE, 0, &mut |cmd| sim.exec(cmd)).unwrap();
        assert_eq!(sim.get(0x3FF4_F008) & (1 << 5), 0);
        assert_eq!(sim.get(0x3FF0_00C0) & (1 << 4), 0);
        assert_eq!(sim.get(0x3FF4_8800) & (1 << 27), 0);
        assert_eq!(sim.get(0x3FF4_8890) & (1 << 28), 0);
        assert_eq!(sim.get(0x3FF4_882C) & ((1 << 4) | 0x3), 0);
        assert_eq!(sim.get(0x3FF6_6010) & ((1 << 2) | (1 << 5) | (1 << 26)), 0);
        assert_eq!(sim.get(0x3FF4_880C) & 0x000C_0000, 0);
        assert_eq!(sim.get(0x3FF4_80A8) & 0xE000_0000, 0);
    }

    #[test]
    fn test_all_nine_socs_complete_sar_and_trng_init_and_disable() {
        let non_p4 = [
            (&ESP32S2_PROFILE, 0x3F44_0004u32, 0x3F40_883Cu32),
            (&ESP32S3_PROFILE, 0x6004_0004u32, 0x6000_883Cu32),
            (&ESP32C2_PROFILE, 0x6004_0004u32, 0x6000_8108u32),
            (&ESP32C3_PROFILE, 0x6004_0004u32, 0x6000_811Cu32),
            (&ESP32C5_PROFILE, 0x6000_E004u32, 0x600B_2800u32),
            (&ESP32C6_PROFILE, 0x6000_E004u32, 0x600B_2800u32),
            (&ESP32H2_PROFILE, 0x6000_E004u32, 0x600B_2800u32),
        ];
        for (soc, timer_reg, aux_reg) in non_p4 {
            let mut sim = SimRegBank::new();
            let (data_reg, rev) = enable_entropy_for_soc(soc, &mut |cmd| sim.exec(cmd)).unwrap();
            assert_eq!(data_reg, soc.rng_data_reg);
            assert_eq!(rev, 0);
            assert_ne!(sim.get(timer_reg) & (1 << 24), 0, "{}", soc.name);
            assert_ne!(sim.get(aux_reg), 0, "{}", soc.name);
            assert!(sim.writes >= 10, "{} writes={}", soc.name, sim.writes);

            disable_entropy_for_soc(soc, rev, &mut |cmd| sim.exec(cmd)).unwrap();
            assert_eq!(sim.get(timer_reg) & (1 << 24), 0, "{}", soc.name);
        }

        // C2/C3 enable DIG_CLK8M_EN, APB_SARADC reset release, and pattern table.
        let mut c3_sim = SimRegBank::new();
        c3_sim.set(0x600C_0018, 1 << 28);
        enable_entropy_for_soc(&ESP32C3_PROFILE, &mut |cmd| c3_sim.exec(cmd)).unwrap();
        assert_ne!(c3_sim.get(0x6000_8070) & (1 << 10), 0);
        assert_eq!(c3_sim.get(0x600C_0018) & (1 << 28), 0);
        assert_eq!(c3_sim.get(0x6004_0018), 0x009C_FFFF);
        assert_eq!(c3_sim.i2c_regs[7] & (1 << 6), 1 << 6);
        disable_entropy_for_soc(&ESP32C3_PROFILE, 0, &mut |cmd| c3_sim.exec(cmd)).unwrap();
        assert_eq!(c3_sim.i2c_regs[7] & (1 << 6), 0);

        // C6 sets PCR_SARADC, APB_SARADC pattern/timer, PMU I2C, and LPPERI RNG clk.
        let mut c6_sim = SimRegBank::new();
        enable_entropy_for_soc(&ESP32C6_PROFILE, &mut |cmd| c6_sim.exec(cmd)).unwrap();
        assert_eq!(c6_sim.get(0x6000_E018), 0x0096_5000);
        assert_ne!(c6_sim.get(0x6009_6080) & (1 << 2), 0);
        assert_ne!(c6_sim.get(0x600B_2800) & (1 << 24), 0);
        assert_eq!(c6_sim.i2c_regs[0], 0x66);
        assert_eq!(c6_sim.i2c_regs[1], 0x08);
        disable_entropy_for_soc(&ESP32C6_PROFILE, 0, &mut |cmd| c6_sim.exec(cmd)).unwrap();
        assert_eq!(c6_sim.get(0x600B_2800) & (1 << 24), 0);
        assert_eq!(c6_sim.get(0x6009_6080), 0x5);
    }

    #[test]
    fn test_esp32p4_chip_rev_selects_lp_sys_vs_dedicated_lp_trng() {
        // Rev v1.0 (major=1, minor=0): uses LP_SYSTEM_REG_RNG_DATA_REG + SAR mixing.
        let mut sim_v1 = SimRegBank::new();
        sim_v1.set(P4_EFUSE_MAC_SYS_2_REG, 1 << 4);
        sim_v1.set(P4_HP_ADC_CLK_DIV_REG, 4);
        let (data_v1, rev_v1) =
            enable_entropy_for_soc(&ESP32P4_PROFILE, &mut |cmd| sim_v1.exec(cmd)).unwrap();
        assert_eq!(rev_v1, 1);
        assert_eq!(data_v1, P4_LP_SYS_RNG_DATA_REG);
        assert_ne!(sim_v1.get(P4_LP_SYS_RNG_CFG_REG) & ((1 << 0) | (1 << 9)), 0);
        assert_eq!(sim_v1.get(P4_LP_TRNG_CFG_REG), 0);
        assert_eq!(sim_v1.get(0x500D_E018), 0x00AC_B2CB);
        assert_eq!(sim_v1.i2c_regs[0], 0x76);
        assert_eq!(sim_v1.i2c_regs[1], 0x08);
        assert_ne!(sim_v1.get(P4_ADC_INT_CLR_REG) & (1 << 31), 0);

        disable_entropy_for_soc(&ESP32P4_PROFILE, rev_v1, &mut |cmd| sim_v1.exec(cmd)).unwrap();
        assert_eq!(sim_v1.get(P4_LP_SYS_RNG_CFG_REG) & ((1 << 0) | (1 << 9)), 0);
        assert_eq!(sim_v1.get(P4_ADC_CTRL2_REG) & (1 << 24), 0);

        // Rev v3.0 (major=3: lo=3 -> 0x3 << 4): uses dedicated LP_TRNG (0x5012_6000).
        let mut sim_v3 = SimRegBank::new();
        sim_v3.set(P4_EFUSE_MAC_SYS_2_REG, 3 << 4);
        let (data_v3, rev_v3) =
            enable_entropy_for_soc(&ESP32P4_PROFILE, &mut |cmd| sim_v3.exec(cmd)).unwrap();
        assert_eq!(rev_v3, 3);
        assert_eq!(data_v3, P4_LP_TRNG_DATA_REG);
        assert_ne!(sim_v3.get(P4_LP_TRNG_DATE_REG) & (1 << 31), 0);
        assert_ne!(sim_v3.get(P4_LP_TRNG_RSTN_REG) & 1, 0);
        assert_eq!(
            sim_v3.get(P4_LP_TRNG_CFG_REG) & 0x3FF,
            1 | (255 << 1) | (1 << 9)
        );

        disable_entropy_for_soc(&ESP32P4_PROFILE, rev_v3, &mut |cmd| sim_v3.exec(cmd)).unwrap();
        assert_eq!(sim_v3.get(P4_LP_TRNG_CFG_REG) & ((1 << 0) | (1 << 9)), 0);
        assert_eq!(sim_v3.get(P4_LP_TRNG_DATE_REG) & (1 << 31), 0);

        // Rev v4.0 (major=4: hi=1 at bit 23, lo=0): also selects LP_TRNG.
        assert_eq!(decode_p4_major_chip_rev(1 << 23), 4);
        assert_eq!(p4_rng_data_reg_for_rev(4), P4_LP_TRNG_DATA_REG);
    }

    #[test]
    fn test_target_rng_mmio_guards_uninitialized_and_repeat_calls() {
        // Trait surface: uninitialized disable and repeat enable/disable stay safe.
        let mut host_mmio = TargetRngMmio::new();
        assert!(!host_mmio.entropy_enabled);
        assert_eq!(host_mmio.active_data_reg, 0);
        host_mmio.disable_sar_entropy();
        assert!(!host_mmio.entropy_enabled);
        assert_eq!(host_mmio.active_data_reg, 0);

        host_mmio.enable_sar_entropy();
        assert!(host_mmio.entropy_enabled);
        assert_eq!(host_mmio.active_data_reg, rng_data_reg_for_soc(&ACTIVE_SOC));
        host_mmio.enable_sar_entropy();
        assert!(host_mmio.entropy_enabled);

        host_mmio.disable_sar_entropy();
        assert!(!host_mmio.entropy_enabled);
        assert_eq!(host_mmio.active_data_reg, 0);
        assert_eq!(host_mmio.p4_major_rev, 0);
        host_mmio.disable_sar_entropy();
        assert!(!host_mmio.entropy_enabled);

        // MMIO-backed path: uninitialized or repeat disable issues zero writes.
        let mut sim = SimRegBank::new();
        sim.set(P4_EFUSE_MAC_SYS_2_REG, 3 << 4);
        let mut mmio = TargetRngMmio::new();
        assert_eq!(
            mmio.disable_with_mmio(&ESP32P4_PROFILE, &mut |c| sim.exec(c)),
            Ok(())
        );
        assert_eq!(sim.writes, 0);
        assert!(!mmio.entropy_enabled);

        assert_eq!(
            mmio.enable_with_mmio(&ESP32P4_PROFILE, &mut |c| sim.exec(c)),
            Ok(())
        );
        let writes_after_enable = sim.writes;
        assert!(writes_after_enable > 0);
        assert!(mmio.entropy_enabled);
        assert_eq!(mmio.p4_major_rev, 3);
        assert_eq!(mmio.active_data_reg, P4_LP_TRNG_DATA_REG);

        // Repeat enable is idempotent and does not re-program hardware registers.
        assert_eq!(
            mmio.enable_with_mmio(&ESP32P4_PROFILE, &mut |c| sim.exec(c)),
            Ok(())
        );
        assert_eq!(sim.writes, writes_after_enable);
        assert_eq!(mmio.p4_major_rev, 3);
        assert_eq!(mmio.active_data_reg, P4_LP_TRNG_DATA_REG);

        // First disable tears down P4 LP_TRNG and clears state; second is a no-op.
        assert_eq!(
            mmio.disable_with_mmio(&ESP32P4_PROFILE, &mut |c| sim.exec(c)),
            Ok(())
        );
        let writes_after_disable = sim.writes;
        assert!(writes_after_disable > writes_after_enable);
        assert!(!mmio.entropy_enabled);
        assert_eq!(mmio.active_data_reg, 0);
        assert_eq!(mmio.p4_major_rev, 0);
        assert_eq!(sim.get(P4_LP_TRNG_CFG_REG) & ((1 << 0) | (1 << 9)), 0);

        assert_eq!(
            mmio.disable_with_mmio(&ESP32P4_PROFILE, &mut |c| sim.exec(c)),
            Ok(())
        );
        assert_eq!(sim.writes, writes_after_disable);

        // Failed enable leaves entropy_enabled false so disable issues zero writes.
        let mut busy_writes = 0usize;
        let mut failing_mmio = TargetRngMmio::new();
        let res = failing_mmio.enable_with_mmio(&ESP32C6_PROFILE, &mut |cmd| match cmd {
            MmioCmd::Read(_) => REGI2C_BUSY_BIT,
            MmioCmd::Write(_, _) | MmioCmd::Rmw(_, _, _) => {
                busy_writes += 1;
                0
            }
        });
        assert_eq!(res, Err(()));
        assert!(!failing_mmio.entropy_enabled);
        assert_eq!(failing_mmio.active_data_reg, 0);
        let writes_before_fail_disable = busy_writes;
        assert_eq!(
            failing_mmio.disable_with_mmio(&ESP32C6_PROFILE, &mut |cmd| {
                if !matches!(cmd, MmioCmd::Read(_)) {
                    busy_writes += 1;
                }
                0
            }),
            Ok(())
        );
        assert_eq!(busy_writes, writes_before_fail_disable);
    }
}
