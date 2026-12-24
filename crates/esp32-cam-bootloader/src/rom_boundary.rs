//! Mask ROM flash and cache boundary abstraction.
//!
//! Provides hardware-independent interfaces ([`FlashIo`], [`CacheControl`])
//! along with `#![no_std]` test doubles (`MockFlash`, `MockCache`, gated under
//! `#[cfg(test)]`) and Xtensa Mask ROM implementations
//! (`RomFlash`, `RomCache`).

// JUSTIFICATION: Hardware Mask ROM bindings for ESP32 Xtensa target require
// unsafe FFI.

/// Size of a standard SPI flash sector in bytes (4 KiB).
pub const FLASH_SECTOR_SIZE: usize = 4096;

/// Size of a standard SPI NOR flash page in bytes (256 B).
pub const FLASH_PAGE_SIZE: usize = 256;

/// Maximum hardware `SPI_FLASH_PP` FIFO payload per transfer (32 B).
pub const FLASH_PP_MAX_CHUNK: usize = 32;

/// Computes the next NOR page-program sub-chunk length (`<= 32` bytes)
/// without crossing a 256-byte flash page boundary.
#[inline]
#[must_use]
pub const fn next_program_chunk_len(offset: u32, remaining: usize) -> usize {
    let page_rem = FLASH_PAGE_SIZE - ((offset as usize) & (FLASH_PAGE_SIZE - 1));
    let max_chunk = if page_rem < FLASH_PP_MAX_CHUNK {
        page_rem
    } else {
        FLASH_PP_MAX_CHUNK
    };
    if remaining < max_chunk {
        remaining
    } else {
        max_chunk
    }
}

/// Flash operational errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashError {
    /// Read operation failed in hardware.
    ReadFailed,
    /// Write operation failed in hardware.
    WriteFailed,
    /// Sector erase operation failed in hardware.
    EraseFailed,
    /// Requested length or offset violates 4-byte alignment requirement.
    UnalignedLength,
    /// Requested address range exceeds flash capacity.
    OutOfBounds,
}

/// 4-byte aligned sector buffer holding a full 4096-byte sector.
///
/// Intentionally omits `Copy` so callers pass `&mut AlignedSectorBuf`
/// explicitly and cannot trigger silent 4 KiB stack copies.
#[repr(C, align(4))]
#[derive(Clone)]
pub struct AlignedSectorBuf {
    /// Raw sector payload bytes.
    pub bytes: [u8; FLASH_SECTOR_SIZE],
}

impl AlignedSectorBuf {
    /// Creates a zero-initialized sector buffer aligned to 4 bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; FLASH_SECTOR_SIZE],
        }
    }
}

impl Default for AlignedSectorBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// 4-byte aligned 64-byte bounce buffer for safe DMA/ROM SPI transfers.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct AlignedBounce64 {
    /// Raw bounce buffer payload bytes.
    pub bytes: [u8; 64],
}

impl AlignedBounce64 {
    /// Creates a zero-initialized 64-byte bounce buffer aligned to 4 bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: [0u8; 64] }
    }
}

impl Default for AlignedBounce64 {
    fn default() -> Self {
        Self::new()
    }
}

/// Flash read mode for SPI1 raw access vs. SPI0 hardware-decrypted MMU access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashDecryptState {
    /// Reads return raw SPI1 NOR flash bytes without hardware decryption.
    PlaintextSpi1,
    /// Reads map through SPI0 MMU cache to return hardware-decrypted plaintext.
    HardwareMmapDecrypt,
}

/// SPI flash read/write/erase contract.
pub trait FlashIo {
    /// Returns the physical SPI flash capacity in bytes.
    ///
    /// Defaults to [`crate::partitions::FLASH_SIZE_BYTES`] (4 MiB) for minimal
    /// test doubles that do not model a custom flash chip size.
    fn capacity_bytes(&self) -> u32 {
        crate::partitions::FLASH_SIZE_BYTES
    }

    /// Reads bytes from `offset` into `buf` (hardware-decrypted when
    /// [`FlashDecryptState::HardwareMmapDecrypt`] is active).
    ///
    /// # Errors
    /// Returns [`FlashError`] on out-of-bounds access or hardware read failure.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError>;

    /// Reads raw NOR flash bytes from `offset` into `buf` via SPI1 without
    /// hardware decryption, used for first-boot encryption state detection.
    ///
    /// # Errors
    /// Returns [`FlashError`] on out-of-bounds access or hardware read failure.
    fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        self.read(offset, buf)
    }

    /// Configures whether [`FlashIo::read`] returns raw SPI1 bytes or
    /// hardware-decrypted SPI0 MMU bytes.
    fn set_hardware_decryption_active(&mut self, state: FlashDecryptState) {
        let _ = state;
    }

    /// Writes `data` starting at `offset`.
    ///
    /// # Errors
    /// Returns [`FlashError`] on alignment, bounds, or hardware write failure.
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError>;

    /// Writes plaintext journal slot `data` into the reserved `4 KiB`
    /// encryption journal sector (`part_offset - 0x1000`).
    ///
    /// # Errors
    /// Returns [`FlashError`] on alignment, bounds, or hardware write failure.
    fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        self.write(offset, data)
    }

    /// Writes the 192-byte Secure Boot v1 IV + AES-CBC-MAC digest at flash
    /// sector `0x0..0xC0`.
    ///
    /// # Errors
    /// Returns [`FlashError`] on erase, alignment, or hardware write failure.
    fn write_secboot_v1_digest_sector0(&mut self, data: &[u8; 192]) -> Result<(), FlashError> {
        self.write(0, data)
    }

    /// Encrypts and writes 16-byte-aligned `data` starting at `offset`
    /// (`>= MIN_WRITABLE_FLASH_OFFSET`).
    ///
    /// # Errors
    /// Returns [`FlashError`] on alignment, bounds, or hardware write failure.
    fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let _ = (offset, data);
        Err(FlashError::WriteFailed)
    }

    /// Encrypts and writes 16-byte-aligned `data` in the boot/partition
    /// region (`>= BOOTLOADER_FLASH_OFFSET`) during first-boot migration.
    ///
    /// # Errors
    /// Returns [`FlashError`] on alignment, bounds, or hardware write failure.
    fn write_encrypted_boot_region(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let _ = (offset, data);
        Err(FlashError::WriteFailed)
    }

    /// Erases the specified sector index to `0xFF`.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds or hardware erase failure.
    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError>;

    /// Erases a sector (`>= BOOTLOADER_FIRST_SECTOR`) during first-boot
    /// encryption migration.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds or hardware erase failure.
    fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
        let _ = sector;
        Err(FlashError::EraseFailed)
    }

    /// Raises or updates the minimum writable flash offset.
    fn set_write_floor(&mut self, _floor: u32) {}
}

/// Flash byte offset where the 2nd-stage bootloader image starts (`0x1000`).
pub const BOOTLOADER_FLASH_OFFSET: u32 = 0x1000;

/// Maximum byte span of the 2nd-stage bootloader region (`0x1000..0x8000`).
pub const BOOTLOADER_REGION_SIZE: u32 = 0x7000;

/// Flash sector size as `u32` for const arithmetic.
pub(crate) const FLASH_SECTOR_SIZE_U32: u32 = 4096;

/// First 4 KiB flash sector index of the 2nd-stage bootloader (`1`).
pub const BOOTLOADER_FIRST_SECTOR: u32 = BOOTLOADER_FLASH_OFFSET / FLASH_SECTOR_SIZE_U32;

/// Hardware AES-XTS flash encryption block alignment in bytes (`16`).
pub const FLASH_ENCRYPT_BLOCK_SIZE: usize = 16;

/// ESP32 eFuse BLK0 read data word 0 (`FLASH_CRYPT_CNT` in `[26:20]`).
pub const EFUSE_BLK0_RDATA0_REG: u32 = 0x3FF5_A000;

/// ESP32 eFuse BLK0 read data word 5 (`FLASH_CRYPT_CONFIG` in `[31:28]`).
pub const EFUSE_BLK0_RDATA5_REG: u32 = 0x3FF5_A014;

/// ESP32 eFuse BLK0 read data word 6 (`ABS_DONE_0` bit 4, `ABS_DONE_1` bit 5).
pub const EFUSE_BLK0_RDATA6_REG: u32 = 0x3FF5_A018;

/// ESP32 eFuse BLK1 read data word 0 (256-bit Flash Encryption key start).
pub const EFUSE_BLK1_RDATA0_REG: u32 = 0x3FF5_A038;

/// ESP32 eFuse BLK2 read data word 0 (Secure Boot key digest start).
pub const EFUSE_BLK2_RDATA0_REG: u32 = 0x3FF5_A058;

/// ESP32 eFuse BLK3 read data word 4 (32-bit `SECURE_VERSION` anti-rollback).
pub const EFUSE_BLK3_RDATA4_REG: u32 = 0x3FF5_A088;

/// ESP32 eFuse BLK2 write data word 0.
pub const EFUSE_BLK2_WDATA0_REG: u32 = 0x3FF5_A0B8;

/// ESP32 eFuse BLK3 write data word 0.
pub const EFUSE_BLK3_WDATA0_REG: u32 = 0x3FF5_A0D8;

/// ESP32 eFuse BLK0 write data word 0.
pub const EFUSE_BLK0_WDATA0_REG: u32 = 0x3FF5_A01C;

/// ESP32 eFuse BLK0 write data word 5.
pub const EFUSE_BLK0_WDATA5_REG: u32 = 0x3FF5_A030;

/// ESP32 eFuse controller configuration register.
pub const EFUSE_CONF_REG: u32 = 0x3FF5_A0FC;

/// ESP32 eFuse controller command register.
pub const EFUSE_CMD_REG: u32 = 0x3FF5_A104;

/// Op-code written to `EFUSE_CONF_REG` before an eFuse program command.
pub const EFUSE_WRITE_OP_CODE: u32 = 0x5A5A;

/// Op-code written to `EFUSE_CONF_REG` before an eFuse read refresh command.
pub const EFUSE_READ_OP_CODE: u32 = 0x5AA5;

/// `EFUSE_READ_CMD` bit in `EFUSE_CMD_REG`.
pub const EFUSE_READ_CMD_BIT: u32 = 1 << 0;

/// `EFUSE_PGM_CMD` bit in `EFUSE_CMD_REG`.
pub const EFUSE_PGM_CMD_BIT: u32 = 1 << 1;

/// Shift of `EFUSE_RD_FLASH_CRYPT_CNT` (`[26:20]`) in
/// `EFUSE_BLK0_RDATA0_REG`.
pub const EFUSE_RD_FLASH_CRYPT_CNT_SHIFT: u32 = 20;

/// Mask of `EFUSE_RD_FLASH_CRYPT_CNT` (`[26:20]`) in
/// `EFUSE_BLK0_RDATA0_REG`.
pub const EFUSE_RD_FLASH_CRYPT_CNT_MASK: u32 = 0x7F << EFUSE_RD_FLASH_CRYPT_CNT_SHIFT;

/// Saturated 7-bit `FLASH_CRYPT_CNT` value (`0x7F`, permanently enabled).
pub const EFUSE_FLASH_CRYPT_CNT_MAX: u8 = 0x7F;

/// Shift of `EFUSE_RD_FLASH_CRYPT_CONFIG` (`[31:28]`) in
/// `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_FLASH_CRYPT_CONFIG_SHIFT: u32 = 28;

/// Mask of `EFUSE_RD_FLASH_CRYPT_CONFIG` (`[31:28]`) in
/// `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_FLASH_CRYPT_CONFIG_MASK: u32 = 0xF << EFUSE_RD_FLASH_CRYPT_CONFIG_SHIFT;

/// Maximum 4-bit `FLASH_CRYPT_CONFIG` tweak value (`0xF`).
pub const EFUSE_FLASH_CRYPT_CONFIG_MAX: u8 = 0xF;

/// `EFUSE_RD_ABS_DONE_0` bit in `EFUSE_BLK0_RDATA6_REG` (Secure Boot v1).
pub const EFUSE_RD_ABS_DONE_0_BIT: u32 = 1 << 4;

/// `EFUSE_RD_ABS_DONE_1` bit in `EFUSE_BLK0_RDATA6_REG` (Secure Boot v2).
pub const EFUSE_RD_ABS_DONE_1_BIT: u32 = 1 << 5;

/// Maximum supported eFuse `SECURE_VERSION` counter (`32` bits in BLK3 word 4).
pub const EFUSE_SECURE_VERSION_MAX: u32 = 32;

/// Active hardware Secure Boot mode decoded from eFuse BLK0 `RDATA6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootMode {
    /// Neither `ABS_DONE_0` nor `ABS_DONE_1` is burned.
    Disabled,
    /// Secure Boot v1 (`ABS_DONE_0` burned, ECDSA P-256).
    V1,
    /// Secure Boot v2 (`ABS_DONE_1` burned, RSA-3072 PSS).
    V2,
}

/// Decodes [`SecureBootMode`] from `EFUSE_BLK0_RDATA6_REG`.
#[inline]
#[must_use]
pub const fn decode_secure_boot_mode(rdata6: u32) -> SecureBootMode {
    if (rdata6 & EFUSE_RD_ABS_DONE_1_BIT) != 0 {
        SecureBootMode::V2
    } else if (rdata6 & EFUSE_RD_ABS_DONE_0_BIT) != 0 {
        SecureBootMode::V1
    } else {
        SecureBootMode::Disabled
    }
}

/// Returns the 32-bit unary eFuse bitmask for `secure_version` (`0..=32`).
#[inline]
#[must_use]
pub const fn encode_secure_version_mask(version: u32) -> u32 {
    if version >= EFUSE_SECURE_VERSION_MAX {
        u32::MAX
    } else if version == 0 {
        0
    } else {
        (1u32 << version) - 1
    }
}

/// Returns `true` when `FLASH_CRYPT_CNT` has an odd number of set bits.
#[inline]
#[must_use]
pub const fn is_flash_encryption_enabled(flash_crypt_cnt: u8) -> bool {
    ((flash_crypt_cnt & EFUSE_FLASH_CRYPT_CNT_MAX).count_ones() & 1) == 1
}

/// Returns the next single-bit mask (`1 << bit`) to burn in `FLASH_CRYPT_CNT`,
/// or `None` when all 7 bits are already burned (`0x7F`).
#[inline]
#[must_use]
pub const fn next_flash_crypt_cnt_bit(flash_crypt_cnt: u8) -> Option<u8> {
    let unset = (!flash_crypt_cnt) & EFUSE_FLASH_CRYPT_CNT_MAX;
    if unset == 0 {
        None
    } else {
        Some(1u8 << unset.trailing_zeros())
    }
}

/// Security lockout eFuses burned for Development vs. Release Flash Encryption.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EfuseSecurityLockouts {
    /// Bitmask of lockout flags (`DISABLE_DL_*`, `DISABLE_JTAG`, etc.).
    pub bits: u8,
}

impl EfuseSecurityLockouts {
    /// Empty lockout bitset (no eFuse lockouts burned).
    pub const NONE: Self = Self { bits: 0 };
    /// Disable flash encryption during UART/USB download (`DISABLE_DL_ENCRYPT`).
    pub const DISABLE_DL_ENCRYPT: u8 = 1 << 0;
    /// Disable flash decryption during UART/USB download (`DISABLE_DL_DECRYPT`).
    pub const DISABLE_DL_DECRYPT: u8 = 1 << 1;
    /// Disable flash cache during UART/USB download (`DISABLE_DL_CACHE`).
    pub const DISABLE_DL_CACHE: u8 = 1 << 2;
    /// Permanently disable JTAG debugging (`JTAG_DISABLE` / `HARD_DIS_JTAG`).
    pub const DISABLE_JTAG: u8 = 1 << 3;
    /// Enable ROM Security Download mode (`ENABLE_SECURITY_DOWNLOAD`).
    pub const ENABLE_SECURITY_DOWNLOAD: u8 = 1 << 4;
    /// Permanently disable ROM download mode (`DIS_DOWNLOAD_MODE`).
    pub const DISABLE_ROM_DL_MODE: u8 = 1 << 5;
    /// Saturate `FLASH_CRYPT_CNT` (`0x7F`) or `SPI_BOOT_CRYPT_CNT` (`0x7`).
    pub const SATURATE_CRYPT_CNT: u8 = 1 << 6;
    /// Write-protect `FLASH_CRYPT_CNT` / `SPI_BOOT_CRYPT_CNT` (`WR_DIS`).
    pub const WRITE_PROTECT_CRYPT_CNT: u8 = 1 << 7;

    /// Returns `true` when every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.bits & mask) == mask
    }
}

/// Policy for revoking Secure Boot v2 key digest slots on failed blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokePolicy {
    /// Never burn eFuse key-revocation bits automatically during boot.
    Conservative,
    /// Revoke a failed slot only after another unrevoked slot verifies cleanly.
    Aggressive,
}

/// Single eFuse Secure Boot v2 key digest slot (`0..=2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootDigestSlot {
    /// SHA-256 digest of the trusted public key.
    pub digest: [u8; 32],
    /// Whether this slot is programmed and non-zero in eFuse.
    pub active: bool,
    /// Whether `SECURE_BOOT_KEY_REVOKEi` is burned for this slot.
    pub revoked: bool,
}

/// Hardware-independent eFuse controller contract for flash encryption.
pub trait EfuseControl {
    /// Reads the 7-bit `FLASH_CRYPT_CNT` field from eFuse BLK0.
    fn read_flash_crypt_cnt(&mut self) -> u8;

    /// Reads the 4-bit `FLASH_CRYPT_CONFIG` field from eFuse BLK0.
    fn read_flash_crypt_config(&mut self) -> u8;

    /// Burns bits into `FLASH_CRYPT_CONFIG` (4-bit mask).
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming fails.
    fn burn_flash_crypt_config(&mut self, config: u8) -> Result<(), FlashError>;

    /// Burns a single-bit mask into `FLASH_CRYPT_CNT`.
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming fails.
    fn burn_flash_crypt_cnt_bit(&mut self, bit_mask: u8) -> Result<(), FlashError>;

    /// Reads the active [`SecureBootMode`] from eFuse BLK0.
    fn read_secure_boot_mode(&mut self) -> SecureBootMode {
        SecureBootMode::Disabled
    }

    /// Reads the 256-bit Secure Boot key digest from eFuse BLK2.
    fn read_secure_boot_key_digest(&mut self, out: &mut [u8; 32]) {
        *out = [0u8; 32];
    }

    /// Returns `true` when `EFUSE_BLK2` already holds a non-zero `SBv1` key.
    fn is_secure_boot_v1_key_burned(&self) -> bool {
        false
    }

    /// Reads the un-protected 256-bit `EFUSE_BLK2` key for `SBv1` recovery.
    ///
    /// # Errors
    /// Returns [`FlashError`] if the key block cannot be read.
    fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
        self.read_secure_boot_key_digest(out);
        Ok(())
    }

    /// Burns the 256-bit Secure Boot v1 AES key into `EFUSE_BLK2`.
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming fails.
    fn burn_secure_boot_v1_key(&mut self, _key: &[u8; 32]) -> Result<(), FlashError> {
        Ok(())
    }

    /// Protect and enable `SBv1`.
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming or read/write protection
    /// fails.
    fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
        Ok(())
    }

    /// Reads up to 3 Secure Boot v2 public-key digest slots from eFuse.
    fn read_secure_boot_v2_slots(&self) -> [SecureBootDigestSlot; 3] {
        let empty = SecureBootDigestSlot {
            digest: [0u8; 32],
            active: false,
            revoked: false,
        };
        [empty; 3]
    }

    /// Burns `SECURE_BOOT_KEY_REVOKE{slot_idx}` (`0..=2`) in eFuse.
    ///
    /// # Errors
    /// Returns [`crate::efuse_ecc::EfuseError`] if `slot_idx >= 3` or burn
    /// fails.
    fn revoke_secure_boot_v2_slot(
        &mut self,
        _slot_idx: u8,
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        Ok(())
    }

    /// Programs Secure Boot v2 key digests and burns `ABS_DONE_1` /
    /// `SECURE_BOOT_EN`.
    ///
    /// # Errors
    /// Returns [`crate::efuse_ecc::EfuseError`] if digest count is invalid or
    /// eFuse programming fails.
    fn enable_secure_boot_v2(
        &mut self,
        _digests: &[[u8; 32]],
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        Ok(())
    }

    /// Reads the monotonic `SECURE_VERSION` count (`0..=32`) from eFuse BLK3.
    fn read_secure_version(&mut self) -> u32 {
        0
    }

    /// Burns `SECURE_VERSION` bits in eFuse BLK3 up to `version` (`<= 32`).
    ///
    /// # Errors
    /// Returns [`FlashError`] if `version` is out of range or eFuse programming
    /// fails.
    fn burn_secure_version(&mut self, _version: u32) -> Result<(), FlashError> {
        Ok(())
    }

    /// Returns the active `SoC` Flash Encryption counter and key scheme.
    fn flash_crypt_scheme(&self) -> crate::efuse_ecc::FlashCryptScheme {
        crate::efuse_ecc::FlashCryptScheme::Esp32Aes256Cnt7
    }

    /// Returns `true` when a valid Flash Encryption key is present in eFuse
    /// or deployed in Key Manager.
    fn has_valid_flash_encryption_key(&self) -> bool {
        true
    }

    /// Deploys the `C5`/`P4` Key Manager Flash Encryption key from the
    /// `0x0..0x2000` recovery header when [`FlashCryptScheme::KeyManagerXts`]
    /// is active.
    ///
    /// # Errors
    /// Returns [`crate::efuse_ecc::EfuseError`] if the recovery header is
    /// missing or invalid.
    fn deploy_key_manager_flash_key<F: FlashIo>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        if !matches!(
            self.flash_crypt_scheme(),
            crate::efuse_ecc::FlashCryptScheme::KeyManagerXts
        ) {
            return Ok(());
        }
        let mut hdr = [0u8; 4];
        flash
            .read_raw_ciphertext(0x0, &mut hdr)
            .map_err(|_| crate::efuse_ecc::EfuseError::KeyManagerRecoveryFailed)?;
        crate::efuse_ecc::validate_key_manager_recovery_header(&hdr)
    }

    /// Burns download/JTAG security lockout eFuses (before write-protecting
    /// `FLASH_CRYPT_CNT` on ESP32 ECO3).
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming fails.
    fn burn_security_lockouts(
        &mut self,
        _lockouts: EfuseSecurityLockouts,
    ) -> Result<(), FlashError> {
        Ok(())
    }

    /// Write-protects `FLASH_CRYPT_CNT` / `SPI_BOOT_CRYPT_CNT` (`WR_DIS`).
    ///
    /// # Errors
    /// Returns [`FlashError`] if eFuse programming fails.
    fn write_protect_flash_crypt_cnt(&mut self) -> Result<(), FlashError> {
        Ok(())
    }
}

/// Zero-sized no-op eFuse controller for callers without encryption enabled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoopEfuse;

impl EfuseControl for NoopEfuse {
    #[inline]
    fn read_flash_crypt_cnt(&mut self) -> u8 {
        0
    }

    #[inline]
    fn read_flash_crypt_config(&mut self) -> u8 {
        EFUSE_FLASH_CRYPT_CONFIG_MAX
    }

    #[inline]
    fn burn_flash_crypt_config(&mut self, _config: u8) -> Result<(), FlashError> {
        Ok(())
    }

    #[inline]
    fn burn_flash_crypt_cnt_bit(&mut self, _bit_mask: u8) -> Result<(), FlashError> {
        Ok(())
    }
}

/// In-memory mock eFuse controller for host flash-encryption tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockEfuse {
    /// Current 7-bit `FLASH_CRYPT_CNT` value.
    pub flash_crypt_cnt: u8,
    /// Current 4-bit `FLASH_CRYPT_CONFIG` value.
    pub flash_crypt_config: u8,
    /// Injects failure on `burn_flash_crypt_config`.
    pub fail_burn_config: bool,
    /// Injects failure on `burn_flash_crypt_cnt_bit`.
    pub fail_burn_cnt: bool,
    /// Count of successful eFuse burn operations.
    pub burn_count: u32,
    /// Simulated Secure Boot mode (`Disabled`, `V1`, or `V2`).
    pub secure_boot_mode: SecureBootMode,
    /// Simulated 256-bit Secure Boot key digest in eFuse BLK2.
    pub secure_boot_key_digest: [u8; 32],
    /// Simulated 32-bit `SECURE_VERSION` unary bitmask in eFuse BLK3.
    pub secure_version_mask: u32,
    /// Injects failure on `burn_secure_version`.
    pub fail_burn_secure_version: bool,
    /// Simulated `SoC` Flash Encryption scheme.
    pub crypt_scheme: crate::efuse_ecc::FlashCryptScheme,
    /// Simulated key presence / Key Manager deployment status.
    pub has_valid_key: bool,
    /// Lockouts recorded by `burn_security_lockouts` and
    /// `write_protect_flash_crypt_cnt`.
    pub recorded_lockouts: EfuseSecurityLockouts,
    /// Burn sequence number when download/JTAG lockouts were burned.
    pub dl_lockouts_burned_seq: u32,
    /// Burn sequence number when `write_protect_flash_crypt_cnt` was burned.
    pub wp_crypt_cnt_burned_seq: u32,
}

#[cfg(test)]
impl MockEfuse {
    /// Creates an unburned [`MockEfuse`] with all encryption eFuses at `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flash_crypt_cnt: 0,
            flash_crypt_config: 0,
            fail_burn_config: false,
            fail_burn_cnt: false,
            burn_count: 0,
            secure_boot_mode: SecureBootMode::Disabled,
            secure_boot_key_digest: [0u8; 32],
            secure_version_mask: 0,
            fail_burn_secure_version: false,
            crypt_scheme: crate::efuse_ecc::FlashCryptScheme::Esp32Aes256Cnt7,
            has_valid_key: true,
            recorded_lockouts: EfuseSecurityLockouts::NONE,
            dl_lockouts_burned_seq: 0,
            wp_crypt_cnt_burned_seq: 0,
        }
    }
}

#[cfg(test)]
impl Default for MockEfuse {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl EfuseControl for MockEfuse {
    fn read_flash_crypt_cnt(&mut self) -> u8 {
        self.flash_crypt_cnt & EFUSE_FLASH_CRYPT_CNT_MAX
    }

    fn read_flash_crypt_config(&mut self) -> u8 {
        self.flash_crypt_config & EFUSE_FLASH_CRYPT_CONFIG_MAX
    }

    fn burn_flash_crypt_config(&mut self, config: u8) -> Result<(), FlashError> {
        if self.fail_burn_config {
            return Err(FlashError::WriteFailed);
        }
        self.flash_crypt_config |= config & EFUSE_FLASH_CRYPT_CONFIG_MAX;
        self.burn_count = self.burn_count.saturating_add(1);
        Ok(())
    }

    fn burn_flash_crypt_cnt_bit(&mut self, bit_mask: u8) -> Result<(), FlashError> {
        if self.fail_burn_cnt {
            return Err(FlashError::WriteFailed);
        }
        self.flash_crypt_cnt |= bit_mask & EFUSE_FLASH_CRYPT_CNT_MAX;
        self.burn_count = self.burn_count.saturating_add(1);
        Ok(())
    }

    fn read_secure_boot_mode(&mut self) -> SecureBootMode {
        self.secure_boot_mode
    }

    fn read_secure_boot_key_digest(&mut self, out: &mut [u8; 32]) {
        *out = self.secure_boot_key_digest;
    }

    fn read_secure_version(&mut self) -> u32 {
        self.secure_version_mask.count_ones()
    }

    fn burn_secure_version(&mut self, version: u32) -> Result<(), FlashError> {
        if self.fail_burn_secure_version || version > EFUSE_SECURE_VERSION_MAX {
            return Err(FlashError::WriteFailed);
        }
        let target_mask = encode_secure_version_mask(version);
        if (target_mask & !self.secure_version_mask) != 0 {
            self.secure_version_mask |= target_mask;
            self.burn_count = self.burn_count.saturating_add(1);
        }
        Ok(())
    }

    fn flash_crypt_scheme(&self) -> crate::efuse_ecc::FlashCryptScheme {
        self.crypt_scheme
    }

    fn has_valid_flash_encryption_key(&self) -> bool {
        if matches!(
            self.crypt_scheme,
            crate::efuse_ecc::FlashCryptScheme::KeyManagerXts
        ) {
            return self.has_valid_key && self.burn_count > 0;
        }
        self.has_valid_key
    }

    fn deploy_key_manager_flash_key<F: FlashIo>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        if !matches!(
            self.crypt_scheme,
            crate::efuse_ecc::FlashCryptScheme::KeyManagerXts
        ) {
            return Ok(());
        }
        let mut hdr = [0u8; 4];
        flash
            .read_raw_ciphertext(0x0, &mut hdr)
            .map_err(|_| crate::efuse_ecc::EfuseError::KeyManagerRecoveryFailed)?;
        crate::efuse_ecc::validate_key_manager_recovery_header(&hdr)?;
        self.has_valid_key = true;
        self.burn_count = self.burn_count.saturating_add(1);
        Ok(())
    }

    fn burn_security_lockouts(
        &mut self,
        lockouts: EfuseSecurityLockouts,
    ) -> Result<(), FlashError> {
        self.recorded_lockouts.bits |=
            lockouts.bits & !EfuseSecurityLockouts::WRITE_PROTECT_CRYPT_CNT;
        if lockouts.contains(EfuseSecurityLockouts::SATURATE_CRYPT_CNT) {
            self.flash_crypt_cnt = match self.crypt_scheme {
                crate::efuse_ecc::FlashCryptScheme::Esp32Aes256Cnt7 => EFUSE_FLASH_CRYPT_CNT_MAX,
                _ => 0x07,
            };
        }
        self.burn_count = self.burn_count.saturating_add(1);
        self.dl_lockouts_burned_seq = self.burn_count;
        Ok(())
    }

    fn write_protect_flash_crypt_cnt(&mut self) -> Result<(), FlashError> {
        self.recorded_lockouts.bits |= EfuseSecurityLockouts::WRITE_PROTECT_CRYPT_CNT;
        self.burn_count = self.burn_count.saturating_add(1);
        self.wp_crypt_cnt_burned_seq = self.burn_count;
        Ok(())
    }
}

/// Minimum flash byte offset permitted for bootloader write/erase operations.
///
/// Protects sectors `0..9`: the 2nd-stage bootloader (`0x1000..0x8000`) and
/// the partition table (`0x8000..0x9000`).
pub const MIN_WRITABLE_FLASH_OFFSET: u32 = 0x9000;

/// Minimum 4 KiB flash sector index permitted for bootloader erase operations.
pub const MIN_WRITABLE_FLASH_SECTOR: u32 = MIN_WRITABLE_FLASH_OFFSET / FLASH_SECTOR_SIZE_U32;

/// Computes the minimum writable flash byte offset (`table_offset + 0x1000`).
#[must_use]
pub const fn min_writable_flash_offset(table_offset: u32) -> u32 {
    table_offset.saturating_add(FLASH_SECTOR_SIZE_U32)
}

/// Maximum SPI NOR flash capacity supported across ESP32-family targets
/// (`128 MiB`, covering 32 MiB C5 and 64 MiB S3/P4 flash chips).
pub const MAX_ROM_FLASH_SIZE: u32 = 128 * 1024 * 1024;

/// ESP32 CPU core identifier accepted by Mask ROM cache and MMU routines.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuId {
    /// PRO CPU (core 0).
    Pro = 0,
    /// APP CPU (core 1).
    App = 1,
}

impl CpuId {
    /// Converts a raw CPU index into a validated [`CpuId`].
    #[inline]
    #[must_use]
    pub const fn try_from_u32(cpu: u32) -> Option<Self> {
        match cpu {
            0 => Some(Self::Pro),
            1 => Some(Self::App),
            _ => None,
        }
    }

    /// Returns the raw hardware CPU index (`0` or `1`).
    #[inline]
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the raw signed hardware CPU index (`0` or `1`) for Mask ROM C
    /// APIs.
    #[inline]
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Pro => 0,
            Self::App => 1,
        }
    }
}

/// Returns `true` if `cpu` is a valid ESP32 CPU index (`0` or `1`).
#[inline]
#[must_use]
pub const fn is_valid_cpu_id(cpu: u32) -> bool {
    CpuId::try_from_u32(cpu).is_some()
}

/// Validates flash read offset, length, and 4-byte aligned read ceiling
/// against `chip_size` (capped to [`MAX_ROM_FLASH_SIZE`]) before issuing SPI
/// flash I/O.
///
/// # Errors
/// Returns [`FlashError::OutOfBounds`] if `chip_size`, `offset`, or `len`
/// exceeds the valid flash range.
#[inline]
pub const fn validate_rom_read_bounds(
    offset: u32,
    len: usize,
    chip_size: u32,
) -> Result<(), FlashError> {
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE || len > chip_size as usize {
        return Err(FlashError::OutOfBounds);
    }
    let Some(end) = (offset as usize).checked_add(len) else {
        return Err(FlashError::OutOfBounds);
    };
    if end > chip_size as usize {
        return Err(FlashError::OutOfBounds);
    }
    if len > 0 {
        let Some(aligned_end_raw) = end.checked_add(3) else {
            return Err(FlashError::OutOfBounds);
        };
        let aligned_end = aligned_end_raw & !3;
        if aligned_end > chip_size as usize {
            return Err(FlashError::OutOfBounds);
        }
    }
    Ok(())
}

/// Validates flash write alignment, minimum floor, overflow safety, and
/// `chip_size` ceiling (capped to [`MAX_ROM_FLASH_SIZE`]).
///
/// # Errors
/// Returns [`FlashError::UnalignedLength`] or [`FlashError::OutOfBounds`] if
/// alignment, floor, or capacity checks fail.
#[inline]
pub const fn validate_rom_write_bounds_with_floor(
    offset: u32,
    len: usize,
    chip_size: u32,
    min_offset: u32,
    align_mask: usize,
) -> Result<(), FlashError> {
    if (offset as usize & align_mask) != 0 || (len & align_mask) != 0 {
        return Err(FlashError::UnalignedLength);
    }
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE || len > chip_size as usize {
        return Err(FlashError::OutOfBounds);
    }
    if offset < min_offset {
        return Err(FlashError::OutOfBounds);
    }
    let Some(end) = (offset as usize).checked_add(len) else {
        return Err(FlashError::OutOfBounds);
    };
    if end > chip_size as usize {
        return Err(FlashError::OutOfBounds);
    }
    Ok(())
}

/// Validates flash write alignment, protected bootloader/partition-table
/// floor, overflow safety, and `chip_size` ceiling (capped to
/// [`MAX_ROM_FLASH_SIZE`]) before SPI flash I/O.
///
/// # Errors
/// Returns [`FlashError`] if alignment or bounds checks fail.
#[inline]
pub const fn validate_rom_write_bounds(
    offset: u32,
    len: usize,
    chip_size: u32,
) -> Result<(), FlashError> {
    validate_rom_write_bounds_with_floor(offset, len, chip_size, MIN_WRITABLE_FLASH_OFFSET, 3)
}

/// Validates 16-byte aligned encrypted flash write bounds against `min_offset`
/// and `chip_size`.
///
/// # Errors
/// Returns [`FlashError`] if alignment or bounds checks fail.
#[inline]
pub const fn validate_rom_encrypted_write_bounds(
    offset: u32,
    len: usize,
    chip_size: u32,
    min_offset: u32,
) -> Result<(), FlashError> {
    validate_rom_write_bounds_with_floor(
        offset,
        len,
        chip_size,
        min_offset,
        FLASH_ENCRYPT_BLOCK_SIZE - 1,
    )
}

/// Validates flash sector index against `min_sector` and `chip_size` (capped
/// to [`MAX_ROM_FLASH_SIZE`]) before issuing SPI flash sector erase.
///
/// # Errors
/// Returns [`FlashError::OutOfBounds`] if `chip_size` or `sector` is out of
/// range.
#[inline]
pub const fn validate_rom_erase_sector_with_floor(
    sector: u32,
    chip_size: u32,
    min_sector: u32,
) -> Result<(), FlashError> {
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE {
        return Err(FlashError::OutOfBounds);
    }
    if sector < min_sector {
        return Err(FlashError::OutOfBounds);
    }
    let sector_count = chip_size / FLASH_SECTOR_SIZE_U32;
    if sector >= sector_count {
        return Err(FlashError::OutOfBounds);
    }
    Ok(())
}

/// Validates flash sector index against protected bootloader/partition-table
/// sectors and `chip_size` (capped to [`MAX_ROM_FLASH_SIZE`]) before issuing
/// SPI flash sector erase.
///
/// # Errors
/// Returns [`FlashError::OutOfBounds`] if `sector` is protected or out of
/// range.
#[inline]
pub const fn validate_rom_erase_sector(sector: u32, chip_size: u32) -> Result<(), FlashError> {
    validate_rom_erase_sector_with_floor(sector, chip_size, MIN_WRITABLE_FLASH_SECTOR)
}

/// Flash MMU page granularity in bytes for the active `SoC`.
pub const ROM_MMU_PAGE_SIZE: u32 = crate::soc::ACTIVE_SOC.mmu_page_size;

/// Maximum physical SPI flash span addressable by the active `SoC` flash MMU.
pub const ROM_MMU_MAX_FLASH_BYTES: u32 = crate::soc::ACTIVE_SOC.max_xip_flash_bytes;

/// Inclusive start of the ESP32 DROM0 flash cache MMU aperture (slots `0..64`).
pub const ROM_MMU_DROM0_START: u32 = 0x3F40_0000;

/// Exclusive end of the ESP32 DROM0 flash cache MMU aperture.
pub const ROM_MMU_DROM0_END: u32 = 0x3F80_0000;

/// Inclusive start of the ESP32 IROM0/IRAM flash cache MMU aperture (slots
/// `64..256`).
pub const ROM_MMU_IROM0_START: u32 = 0x4000_0000;

/// Exclusive end of the ESP32 IROM0/IRAM flash cache MMU aperture.
pub const ROM_MMU_IROM0_END: u32 = 0x40C0_0000;

/// Hardware MMU table access mechanism for an ESP32-family `SoC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmuAccessKind {
    /// ESP32 Mask ROM `cache_flash_mmu_set_rom` API.
    RomApi,
    /// Direct memory-mapped 32-bit MMU entry array (`ESP32-S2/S3/C2/C3`).
    DirectTable {
        /// Base address of the MMU table (`DR_REG_MMU_TABLE`).
        base: u32,
    },
    /// Indirect SPI0 `INDEX_REG` + `CONTENT_REG` MMU programming (`C5/C6/H2/P4`).
    IndirectRegs {
        /// `SPI_MEM_MMU_ITEM_CONTENT_REG` address.
        content_reg: u32,
        /// `SPI_MEM_MMU_ITEM_INDEX_REG` address.
        index_reg: u32,
    },
}

/// Compile-time Flash MMU layout and entry encoding descriptor for a `SoC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmuLayout {
    /// Hardware register access mechanism.
    pub access: MmuAccessKind,
    /// Total number of MMU table entries.
    pub entries: u32,
    /// Mask covering valid physical page index bits in an MMU entry.
    pub valid_val_mask: u32,
    /// Bit OR'd into a valid MMU entry (`0` on chips with active-high `INVALID`).
    pub valid_bit: u32,
    /// Value representing an unmapped / invalid MMU entry.
    pub invalid_val: u32,
    /// Target-select bit for SPI flash (`BIT(15)` on ESP32-S2, `0` elsewhere).
    pub flash_target_bit: u32,
}

const MMU_LAYOUT_ESP32: MmuLayout = MmuLayout {
    access: MmuAccessKind::RomApi,
    entries: 256,
    valid_val_mask: 0xFF,
    valid_bit: 0,
    invalid_val: 1 << 8,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32S2: MmuLayout = MmuLayout {
    access: MmuAccessKind::DirectTable { base: 0x6180_1000 },
    entries: 384,
    valid_val_mask: 0x3FFF,
    valid_bit: 0,
    invalid_val: 1 << 14,
    flash_target_bit: 1 << 15,
};

const MMU_LAYOUT_ESP32S3: MmuLayout = MmuLayout {
    access: MmuAccessKind::DirectTable { base: 0x600C_5000 },
    entries: 512,
    valid_val_mask: 0x3FFF,
    valid_bit: 0,
    invalid_val: 1 << 14,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32C2: MmuLayout = MmuLayout {
    access: MmuAccessKind::DirectTable { base: 0x600C_5000 },
    entries: 64,
    valid_val_mask: 0x3F,
    valid_bit: 0,
    invalid_val: 1 << 6,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32C3: MmuLayout = MmuLayout {
    access: MmuAccessKind::DirectTable { base: 0x600C_5000 },
    entries: 128,
    valid_val_mask: 0xFF,
    valid_bit: 0,
    invalid_val: 1 << 8,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32C5: MmuLayout = MmuLayout {
    access: MmuAccessKind::IndirectRegs {
        content_reg: 0x6000_237C,
        index_reg: 0x6000_2380,
    },
    entries: 512,
    valid_val_mask: 0x1FF,
    valid_bit: 1 << 10,
    invalid_val: 0,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32C6: MmuLayout = MmuLayout {
    access: MmuAccessKind::IndirectRegs {
        content_reg: 0x6000_237C,
        index_reg: 0x6000_2380,
    },
    entries: 256,
    valid_val_mask: 0x1FF,
    valid_bit: 1 << 9,
    invalid_val: 0,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32H2: MmuLayout = MmuLayout {
    access: MmuAccessKind::IndirectRegs {
        content_reg: 0x6000_237C,
        index_reg: 0x6000_2380,
    },
    entries: 256,
    valid_val_mask: 0x1FF,
    valid_bit: 1 << 9,
    invalid_val: 0,
    flash_target_bit: 0,
};

const MMU_LAYOUT_ESP32P4: MmuLayout = MmuLayout {
    access: MmuAccessKind::IndirectRegs {
        content_reg: 0x5008_C37C,
        index_reg: 0x5008_C380,
    },
    entries: 1024,
    valid_val_mask: 0x7FF,
    valid_bit: 1 << 12,
    invalid_val: 0,
    flash_target_bit: 0,
};

/// Returns the Flash MMU table layout descriptor for `family`.
#[must_use]
pub const fn mmu_layout_for_soc(family: crate::soc::SocFamily) -> MmuLayout {
    match family {
        crate::soc::SocFamily::Esp32 => MMU_LAYOUT_ESP32,
        crate::soc::SocFamily::Esp32S2 => MMU_LAYOUT_ESP32S2,
        crate::soc::SocFamily::Esp32S3 => MMU_LAYOUT_ESP32S3,
        crate::soc::SocFamily::Esp32C2 => MMU_LAYOUT_ESP32C2,
        crate::soc::SocFamily::Esp32C3 => MMU_LAYOUT_ESP32C3,
        crate::soc::SocFamily::Esp32C5 => MMU_LAYOUT_ESP32C5,
        crate::soc::SocFamily::Esp32C6 => MMU_LAYOUT_ESP32C6,
        crate::soc::SocFamily::Esp32H2 => MMU_LAYOUT_ESP32H2,
        crate::soc::SocFamily::Esp32P4 => MMU_LAYOUT_ESP32P4,
    }
}

/// Encodes a valid SPI flash MMU table entry for `family` mapping
/// `physical_page`.
///
/// # Errors
/// Returns [`FlashError::OutOfBounds`] if `physical_page` exceeds the chip's
/// `valid_val_mask`.
pub fn encode_mmu_entry(
    family: crate::soc::SocFamily,
    physical_page: u32,
) -> Result<u32, FlashError> {
    let layout = mmu_layout_for_soc(family);
    crate::soc::ensure(layout.valid_val_mask != 0, FlashError::OutOfBounds)?;
    crate::soc::ensure(
        (physical_page & !layout.valid_val_mask) == 0,
        FlashError::OutOfBounds,
    )?;
    Ok((physical_page & layout.valid_val_mask) | layout.valid_bit | layout.flash_target_bit)
}

/// Computes the hardware MMU table slot index for page-aligned `vaddr` on
/// `soc`, returning `None` if `vaddr` is unaligned or outside valid apertures.
#[must_use]
pub const fn mmu_slot_index_for_soc(soc: &crate::soc::SocProfile, vaddr: u32) -> Option<u32> {
    if soc.mmu_page_size == 0 || !soc.mmu_page_size.is_power_of_two() {
        return None;
    }
    let page_mask = soc.mmu_page_size - 1;
    if (vaddr & page_mask) != 0 {
        return None;
    }
    let shift = soc.mmu_page_size.trailing_zeros();
    let layout = mmu_layout_for_soc(soc.family);
    let slot = match soc.family {
        crate::soc::SocFamily::Esp32 => {
            if vaddr >= ROM_MMU_DROM0_START && vaddr < ROM_MMU_DROM0_END {
                (vaddr - ROM_MMU_DROM0_START) >> shift
            } else if vaddr >= ROM_MMU_IROM0_START && vaddr < ROM_MMU_IROM0_END {
                64 + ((vaddr - ROM_MMU_IROM0_START) >> shift)
            } else {
                return None;
            }
        }
        crate::soc::SocFamily::Esp32S2 => {
            if vaddr >= 0x4008_0000 && vaddr < 0x4080_0000 {
                (vaddr - 0x4000_0000) >> shift
            } else if vaddr >= 0x3F00_0000 && vaddr < 0x3F40_0000 {
                192 + ((vaddr - 0x3F00_0000) >> shift)
            } else if vaddr >= 0x3F80_0000 && vaddr < 0x3FF8_0000 {
                256 + ((vaddr - 0x3F80_0000) >> shift)
            } else {
                return None;
            }
        }
        _ => {
            if vaddr >= soc.drom0_start && vaddr < soc.drom0_end {
                (vaddr - soc.drom0_start) >> shift
            } else if vaddr >= soc.irom0_start && vaddr < soc.irom0_end {
                (vaddr - soc.irom0_start) >> shift
            } else {
                return None;
            }
        }
    };
    if slot < layout.entries {
        Some(slot)
    } else {
        None
    }
}

/// Hardware eFuse controller register and bitfield layout for an ESP32-family
/// `SoC` (ESP-IDF v5.5 verified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfuseLayout {
    /// Peripheral base address (`DR_REG_EFUSE_BASE`).
    pub base: u32,
    /// `EFUSE_CONF_REG` offset from `base`.
    pub conf_off: u32,
    /// `EFUSE_CMD_REG` offset from `base`.
    pub cmd_off: u32,
    /// `EFUSE_BLK_NUM` field mask before shifting left by 2 (`0` on ESP32).
    pub blk_num_mask: u32,
    /// `FLASH_CRYPT_CNT` / `SPI_BOOT_CRYPT_CNT` register offset from `base`.
    pub crypt_cnt_off: u32,
    /// Unshifted mask of the flash encryption counter (`0x7F` or `0x7`).
    pub crypt_cnt_mask: u32,
    /// Bit shift of the flash encryption counter.
    pub crypt_cnt_shift: u32,
    /// `ABS_DONE_1` / `SECURE_BOOT_EN` register offset from `base`.
    pub secure_boot_en_off: u32,
    /// Bit mask for Secure Boot v2 enable.
    pub secure_boot_en_bit: u32,
    /// `SECURE_BOOT_KEY_REVOKE0..2` register offset (`0` if unsupported).
    pub revoke_off: u32,
    /// Starting bit shift of `SECURE_BOOT_KEY_REVOKE0` (`21`, or `19` on C5).
    pub revoke_shift: u32,
    /// `SECURE_VERSION` anti-rollback register offset from `base`.
    pub secure_version_off: u32,
    /// Unshifted bit mask of `SECURE_VERSION`.
    pub secure_version_mask: u32,
    /// Bit shift of `SECURE_VERSION`.
    pub secure_version_shift: u32,
    /// Maximum supported `SECURE_VERSION` count (`32`, `16`, `9`, or `4`).
    pub secure_version_max_bits: u8,
    /// Bit width of each `KEY_PURPOSE_0..5` field (`0`, `4`, or `5` on C5).
    pub key_purpose_bits: u8,
    /// First `RD_KEY0_DATA0_REG` (or `BLK2_RDATA0`) offset from `base`.
    pub key0_rdata_off: u32,
    /// `WR_DIS` bit mask protecting `FLASH_CRYPT_CNT` / `SPI_BOOT_CRYPT_CNT`.
    pub wr_dis_crypt_cnt_bit: u32,
    /// `DIS_DOWNLOAD_ICACHE` mask in `DATA0` (`BLK0_RDATA6` on ESP32; `0` if
    /// absent).
    pub dis_dl_icache_mask: u32,
    /// `DIS_DOWNLOAD_MANUAL_ENCRYPT` mask in `DATA0` (`BLK0_RDATA6` on ESP32).
    pub dis_dl_encrypt_mask: u32,
    /// JTAG disable bitmask in `DATA0` (`BLK0_RDATA6` on ESP32).
    pub dis_jtag_data0_mask: u32,
    /// Additional JTAG disable bitmask in `DATA2` (`DIS_USB_JTAG` on ESP32-S3).
    pub dis_jtag_data2_mask: u32,
    /// `DIS_DOWNLOAD_MODE` bitmask (`BLK0_RDATA6` ESP32, `DATA0` C2, `DATA3`
    /// S2..P4).
    pub dis_download_mode_mask: u32,
    /// `ENABLE_SECURITY_DOWNLOAD` bitmask (`BLK0_RDATA6` ESP32, `DATA0` C2,
    /// `DATA3` S2..P4).
    pub enable_sec_dl_mask: u32,
}

const EFUSE_LAYOUT_ESP32: EfuseLayout = EfuseLayout {
    base: 0x3FF5_A000,
    conf_off: 0x0FC,
    cmd_off: 0x104,
    blk_num_mask: 0,
    crypt_cnt_off: 0x00,
    crypt_cnt_mask: 0x7F,
    crypt_cnt_shift: 20,
    secure_boot_en_off: 0x18,
    secure_boot_en_bit: 1 << 5,
    revoke_off: 0,
    revoke_shift: 0,
    secure_version_off: 0x88,
    secure_version_mask: 0xFFFF_FFFF,
    secure_version_shift: 0,
    secure_version_max_bits: 32,
    key_purpose_bits: 0,
    key0_rdata_off: 0x58,
    wr_dis_crypt_cnt_bit: 1 << 2,
    dis_dl_icache_mask: 1 << 9,
    dis_dl_encrypt_mask: 1 << 7,
    dis_jtag_data0_mask: 1 << 6,
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 27,
    enable_sec_dl_mask: 1 << 28,
};

const EFUSE_LAYOUT_ESP32S2: EfuseLayout = EfuseLayout {
    base: 0x3F41_A000,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 11,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 1 << 10,
    dis_dl_encrypt_mask: 1 << 19,
    dis_jtag_data0_mask: 1 << 18,
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 6,
};

const EFUSE_LAYOUT_ESP32S3: EfuseLayout = EfuseLayout {
    base: 0x6000_7000,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 14,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 1 << 10,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: 1 << 19,
    dis_jtag_data2_mask: 1 << 22,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

const EFUSE_LAYOUT_ESP32C2: EfuseLayout = EfuseLayout {
    base: 0x6000_8800,
    conf_off: 0x08C,
    cmd_off: 0x094,
    blk_num_mask: 0x3,
    crypt_cnt_off: 0x30,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 7,
    secure_boot_en_off: 0x30,
    secure_boot_en_bit: 1 << 21,
    revoke_off: 0,
    revoke_shift: 0,
    secure_version_off: 0x30,
    secure_version_mask: 0xF,
    secure_version_shift: 22,
    secure_version_max_bits: 4,
    key_purpose_bits: 0,
    key0_rdata_off: 0x40,
    wr_dis_crypt_cnt_bit: 1 << 1,
    dis_dl_icache_mask: 1 << 5,
    dis_dl_encrypt_mask: 1 << 6,
    dis_jtag_data0_mask: 1 << 4,
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 2,
    enable_sec_dl_mask: 1 << 3,
};

const EFUSE_LAYOUT_ESP32C3: EfuseLayout = EfuseLayout {
    base: 0x6000_8800,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 14,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 1 << 10,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: (1 << 9) | (1 << 19),
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

const EFUSE_LAYOUT_ESP32C5: EfuseLayout = EfuseLayout {
    base: 0x600B_4800,
    conf_off: 0x1CC,
    cmd_off: 0x1D8,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 16,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 25,
    revoke_off: 0x34,
    revoke_shift: 19,
    secure_version_off: 0x3C,
    secure_version_mask: 0x1FF,
    secure_version_shift: 9,
    secure_version_max_bits: 9,
    key_purpose_bits: 5,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 0,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: (1 << 9) | (1 << 19),
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

const EFUSE_LAYOUT_ESP32C6: EfuseLayout = EfuseLayout {
    base: 0x600B_0800,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 14,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 1 << 10,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: (1 << 9) | (1 << 19),
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

const EFUSE_LAYOUT_ESP32H2: EfuseLayout = EfuseLayout {
    base: 0x600B_0800,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 9,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 0,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: (1 << 9) | (1 << 19),
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

const EFUSE_LAYOUT_ESP32P4: EfuseLayout = EfuseLayout {
    base: 0x5012_D000,
    conf_off: 0x1CC,
    cmd_off: 0x1D4,
    blk_num_mask: 0xF,
    crypt_cnt_off: 0x34,
    crypt_cnt_mask: 0x7,
    crypt_cnt_shift: 18,
    secure_boot_en_off: 0x38,
    secure_boot_en_bit: 1 << 20,
    revoke_off: 0x34,
    revoke_shift: 21,
    secure_version_off: 0x3C,
    secure_version_mask: 0xFFFF,
    secure_version_shift: 9,
    secure_version_max_bits: 16,
    key_purpose_bits: 4,
    key0_rdata_off: 0x9C,
    wr_dis_crypt_cnt_bit: 1 << 4,
    dis_dl_icache_mask: 0,
    dis_dl_encrypt_mask: 1 << 20,
    dis_jtag_data0_mask: (1 << 9) | (1 << 19),
    dis_jtag_data2_mask: 0,
    dis_download_mode_mask: 1 << 0,
    enable_sec_dl_mask: 1 << 7,
};

/// Returns the eFuse register and security bitfield layout for `family`.
#[must_use]
pub const fn efuse_layout_for_soc(family: crate::soc::SocFamily) -> EfuseLayout {
    match family {
        crate::soc::SocFamily::Esp32 => EFUSE_LAYOUT_ESP32,
        crate::soc::SocFamily::Esp32S2 => EFUSE_LAYOUT_ESP32S2,
        crate::soc::SocFamily::Esp32S3 => EFUSE_LAYOUT_ESP32S3,
        crate::soc::SocFamily::Esp32C2 => EFUSE_LAYOUT_ESP32C2,
        crate::soc::SocFamily::Esp32C3 => EFUSE_LAYOUT_ESP32C3,
        crate::soc::SocFamily::Esp32C5 => EFUSE_LAYOUT_ESP32C5,
        crate::soc::SocFamily::Esp32C6 => EFUSE_LAYOUT_ESP32C6,
        crate::soc::SocFamily::Esp32H2 => EFUSE_LAYOUT_ESP32H2,
        crate::soc::SocFamily::Esp32P4 => EFUSE_LAYOUT_ESP32P4,
    }
}

/// Returns the native Flash Encryption counter and key scheme for `family`.
#[must_use]
pub const fn flash_crypt_scheme_for_soc(
    family: crate::soc::SocFamily,
) -> crate::efuse_ecc::FlashCryptScheme {
    match family {
        crate::soc::SocFamily::Esp32 => crate::efuse_ecc::FlashCryptScheme::Esp32Aes256Cnt7,
        crate::soc::SocFamily::Esp32S2 | crate::soc::SocFamily::Esp32S3 => {
            crate::efuse_ecc::FlashCryptScheme::XtsAes256Cnt3
        }
        crate::soc::SocFamily::Esp32C2
        | crate::soc::SocFamily::Esp32C3
        | crate::soc::SocFamily::Esp32C6
        | crate::soc::SocFamily::Esp32H2 => crate::efuse_ecc::FlashCryptScheme::XtsAes128Cnt3,
        crate::soc::SocFamily::Esp32C5 | crate::soc::SocFamily::Esp32P4 => {
            crate::efuse_ecc::FlashCryptScheme::KeyManagerXts
        }
    }
}

/// Returns `(rdata_offset, unshifted_mask, shift)` for `KEY_PURPOSE_{key_idx}`
/// (`0..6`), or `None` on single-key `SoCs` (`ESP32`, `ESP32-C2`).
#[must_use]
pub const fn key_purpose_field_for_soc(
    family: crate::soc::SocFamily,
    key_idx: u8,
) -> Option<(u32, u32, u32)> {
    let bits = efuse_layout_for_soc(family).key_purpose_bits;
    if bits == 0 || key_idx >= 6 {
        return None;
    }
    let mask = (1u32 << bits) - 1;
    let (off, shift) = if bits == 5 {
        match key_idx {
            0 => (0x34, 22),
            1 => (0x34, 27),
            2 => (0x38, 0),
            3 => (0x38, 5),
            4 => (0x38, 10),
            _ => (0x38, 15),
        }
    } else {
        match key_idx {
            0 => (0x34, 24),
            1 => (0x34, 28),
            2 => (0x38, 0),
            3 => (0x38, 4),
            4 => (0x38, 8),
            _ => (0x38, 12),
        }
    };
    Some((off, mask, shift))
}

const fn encode_esp32_lockouts(layout: EfuseLayout, lockouts: EfuseSecurityLockouts) -> [u32; 6] {
    let mut words = [0u32; 6];
    let mut slot_word = 0u32;
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_JTAG) {
        slot_word |= layout.dis_jtag_data0_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_DL_ENCRYPT) {
        slot_word |= layout.dis_dl_encrypt_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_DL_DECRYPT) {
        slot_word |= 1 << 8;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_DL_CACHE) {
        slot_word |= layout.dis_dl_icache_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_ROM_DL_MODE) {
        slot_word |= layout.dis_download_mode_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::ENABLE_SECURITY_DOWNLOAD) {
        slot_word |= layout.enable_sec_dl_mask;
    }
    words[5] = slot_word;
    if lockouts.contains(EfuseSecurityLockouts::SATURATE_CRYPT_CNT) {
        words[0] = layout.crypt_cnt_mask << layout.crypt_cnt_shift;
    }
    words
}

/// Encodes Gen2/Gen3/Gen4 eFuse Block 0 words (`PGM_DATA0..5`) for `lockouts`.
///
/// On `ESP32`, returns `[word0, 0, 0, 0, 0, word6]` where `word0` carries
/// saturated `FLASH_CRYPT_CNT` and `word6` carries `BLK0_WDATA6` lockouts.
#[must_use]
pub const fn encode_lockout_words_for_soc(
    family: crate::soc::SocFamily,
    lockouts: EfuseSecurityLockouts,
) -> [u32; 6] {
    let layout = efuse_layout_for_soc(family);
    if matches!(family, crate::soc::SocFamily::Esp32) {
        return encode_esp32_lockouts(layout, lockouts);
    }
    let mut w0 = 0u32;
    let mut w1 = 0u32;
    let mut w2 = 0u32;
    let mut w3 = 0u32;
    let mut w4 = 0u32;
    let mut w5 = 0u32;
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_JTAG) {
        w1 |= layout.dis_jtag_data0_mask;
        w3 |= layout.dis_jtag_data2_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_DL_ENCRYPT) {
        w1 |= layout.dis_dl_encrypt_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_DL_CACHE) {
        w1 |= layout.dis_dl_icache_mask;
    }
    let mut dl_bits = 0u32;
    if lockouts.contains(EfuseSecurityLockouts::DISABLE_ROM_DL_MODE) {
        dl_bits |= layout.dis_download_mode_mask;
    }
    if lockouts.contains(EfuseSecurityLockouts::ENABLE_SECURITY_DOWNLOAD) {
        dl_bits |= layout.enable_sec_dl_mask;
    }
    if matches!(family, crate::soc::SocFamily::Esp32C2) {
        w1 |= dl_bits;
    } else {
        w4 |= dl_bits;
    }
    if lockouts.contains(EfuseSecurityLockouts::SATURATE_CRYPT_CNT) {
        if let Some(delta) = layout.crypt_cnt_off.checked_sub(0x2C) {
            let mask = layout.crypt_cnt_mask << layout.crypt_cnt_shift;
            match delta / 4 {
                0 => w0 |= mask,
                1 => w1 |= mask,
                2 => w2 |= mask,
                3 => w3 |= mask,
                4 => w4 |= mask,
                5 => w5 |= mask,
                _ => {}
            }
        }
    }
    [w0, w1, w2, w3, w4, w5]
}

/// Packs a Gen2+ eFuse block into the 11 little-endian programming words
/// (`EFUSE_PGM_DATA0..7` followed by `EFUSE_PGM_CHECK_VALUE0..2`), matching
/// ESP-IDF `efuse_hal_rs_calculate` and `espefuse.py`
/// (`struct.unpack("<11I", rs.encode(data))`).
///
/// Block 0 uses repeat coding rather than `RS(44, 32)`, so its check-value
/// words (`words[8..11]`) remain zero.
///
/// # Errors
/// Returns [`FlashError::WriteFailed`] if `blk_num_mask` is zero or `blk_num`
/// exceeds `blk_num_mask`.
pub fn pack_gen2_efuse_program_words(
    blk_num: u32,
    blk_num_mask: u32,
    data_32b: &[u8; 32],
) -> Result<[u32; 11], FlashError> {
    crate::soc::ensure(blk_num_mask != 0, FlashError::WriteFailed)?;
    crate::soc::ensure(blk_num <= blk_num_mask, FlashError::WriteFailed)?;
    let mut codeword = [0u8; 44];
    codeword[..32].copy_from_slice(data_32b);
    if blk_num != 0 {
        let mut parity = [0u8; 12];
        crate::efuse_ecc::encode_efuse_rs_44_32(data_32b, &mut parity);
        codeword[32..44].copy_from_slice(&parity);
    }
    let mut words = [0u32; 11];
    for (idx, chunk) in codeword.as_chunks::<4>().0.iter().enumerate() {
        if let Some(slot) = words.get_mut(idx) {
            *slot = u32::from_le_bytes(*chunk);
        }
    }
    Ok(words)
}

/// Validates an ESP32 (Gen 1) eFuse `WDATA` bank base offset and word count
/// against the four hardware write banks (`BLK0`: `0x1C`, `<= 7` words;
/// `BLK1`: `0x98`, `<= 8` words; `BLK2`: `0xB8`, `<= 8` words;
/// `BLK3`: `0xD8`, `<= 8` words).
///
/// # Errors
/// Returns [`FlashError::WriteFailed`] if `wdata_off` is not one of the four
/// valid ESP32 `WDATA` bank base offsets or `word_count` is `0` or exceeds the
/// bank width.
pub fn validate_esp32_wdata_bank(wdata_off: u32, word_count: usize) -> Result<(), FlashError> {
    let max_words = match wdata_off {
        0x1C => 7,
        0x98 | 0xB8 | 0xD8 => 8,
        _ => 0,
    };
    crate::soc::ensure(max_words != 0, FlashError::WriteFailed)?;
    crate::soc::ensure(word_count > 0, FlashError::WriteFailed)?;
    crate::soc::ensure(word_count <= max_words, FlashError::WriteFailed)?;
    Ok(())
}

/// Zeroes all 31 ESP32 (Gen 1) eFuse `WDATA` registers across all four write
/// banks (`BLK0_WDATA0..6` at `0x1C..=0x34`, `BLK1_WDATA0..7` at
/// `0x98..=0xB4`, `BLK2_WDATA0..7` at `0xB8..=0xD4`, and `BLK3_WDATA0..7` at
/// `0xD8..=0xF4`).
pub fn zero_esp32_efuse_wdata_banks<FWrite>(mut write_reg: FWrite)
where
    FWrite: FnMut(u32, u32),
{
    const ESP32_EFUSE_WDATA_OFFSETS: [u32; 31] = [
        0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x98, 0x9C, 0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4,
        0xB8, 0xBC, 0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC, 0xE0, 0xE4, 0xE8, 0xEC, 0xF0,
        0xF4,
    ];
    for offset in ESP32_EFUSE_WDATA_OFFSETS {
        write_reg(offset, 0);
    }
}

/// Programs an ESP32 (Gen 1) eFuse `WDATA` bank with pre- and post-burn
/// clearing of all 31 `WDATA` registers across `BLK0..BLK3`.
///
/// Validates `(wdata_off, words.len())` before any register write, zeroes all
/// four `WDATA` banks prior to loading `words` so `EFUSE_PGM_CMD` cannot
/// re-burn stale bits in other blocks, invokes `trigger_program`, and zeroes
/// all four `WDATA` banks again on both `Ok` and `Err` paths so secret key
/// words never remain in MMIO registers.
///
/// # Errors
/// Returns [`FlashError::WriteFailed`] if `(wdata_off, words.len())` is
/// invalid, or propagates any error returned by `trigger_program`.
pub fn burn_esp32_efuse_block_words_with<FWrite, FTrigger>(
    wdata_off: u32,
    words: &[u32],
    mut write_reg: FWrite,
    mut trigger_program: FTrigger,
) -> Result<(), FlashError>
where
    FWrite: FnMut(u32, u32),
    FTrigger: FnMut() -> Result<(), FlashError>,
{
    crate::soc::ensure(!words.is_empty(), FlashError::WriteFailed)?;
    crate::soc::ensure(words.len() <= 8, FlashError::WriteFailed)?;
    crate::soc::ensure(wdata_off.trailing_zeros() >= 2, FlashError::WriteFailed)?;
    validate_esp32_wdata_bank(wdata_off, words.len())?;
    zero_esp32_efuse_wdata_banks(&mut write_reg);
    for (idx, &val) in words.iter().enumerate() {
        let reg_off = u32::try_from(idx)
            .ok()
            .and_then(|word_idx| word_idx.checked_mul(4))
            .and_then(|delta| wdata_off.checked_add(delta));
        let Some(addr_off) = reg_off else {
            zero_esp32_efuse_wdata_banks(&mut write_reg);
            return Err(FlashError::WriteFailed);
        };
        write_reg(addr_off, val);
    }
    let prog_res = trigger_program();
    zero_esp32_efuse_wdata_banks(&mut write_reg);
    prog_res
}

const fn soc_mmu_aperture_end(vaddr: u32, soc: &crate::soc::SocProfile) -> Result<u64, FlashError> {
    let (d_start, d_end, i_start, i_end) = if matches!(soc.family, crate::soc::SocFamily::Esp32) {
        (
            ROM_MMU_DROM0_START,
            ROM_MMU_DROM0_END,
            ROM_MMU_IROM0_START,
            ROM_MMU_IROM0_END,
        )
    } else {
        (
            soc.drom0_start,
            soc.drom0_end,
            soc.irom0_start,
            soc.irom0_end,
        )
    };
    if vaddr >= d_start && vaddr < d_end {
        Ok(d_end as u64)
    } else if vaddr >= i_start && vaddr < i_end {
        Ok(i_end as u64)
    } else {
        Err(FlashError::OutOfBounds)
    }
}

/// Validates CPU index, page alignment, virtual aperture bounds, signed `i32`
/// page count range, and physical flash capacity for `soc`.
///
/// # Errors
/// Returns [`FlashError::UnalignedLength`] or [`FlashError::OutOfBounds`] if
/// any alignment, aperture, or capacity invariant fails.
#[inline]
pub const fn validate_rom_mmu_map_pages_for_soc(
    cpu: u32,
    vaddr: u32,
    paddr: u32,
    page_count: u32,
    chip_size: u32,
    soc: &crate::soc::SocProfile,
) -> Result<(), FlashError> {
    if !is_valid_cpu_id(cpu) {
        return Err(FlashError::OutOfBounds);
    }
    let page_size = soc.mmu_page_size;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(FlashError::OutOfBounds);
    }
    let page_mask = page_size - 1;
    if (vaddr & page_mask) != 0 || (paddr & page_mask) != 0 {
        return Err(FlashError::UnalignedLength);
    }
    if page_count == 0 || page_count > (i32::MAX as u32) || chip_size == 0 {
        return Err(FlashError::OutOfBounds);
    }
    let aperture_end = match soc_mmu_aperture_end(vaddr, soc) {
        Ok(end) => end,
        Err(err) => return Err(err),
    };
    let Some(span_bytes) = (page_count as u64).checked_mul(page_size as u64) else {
        return Err(FlashError::OutOfBounds);
    };
    let Some(vaddr_end) = (vaddr as u64).checked_add(span_bytes) else {
        return Err(FlashError::OutOfBounds);
    };
    if vaddr_end > aperture_end {
        return Err(FlashError::OutOfBounds);
    }
    let max_flash = soc.max_xip_flash_bytes;
    let flash_limit = if chip_size < max_flash {
        chip_size as u64
    } else {
        max_flash as u64
    };
    let Some(paddr_end) = (paddr as u64).checked_add(span_bytes) else {
        return Err(FlashError::OutOfBounds);
    };
    if paddr_end > flash_limit {
        return Err(FlashError::OutOfBounds);
    }
    Ok(())
}

/// Validates CPU index, page alignment, virtual aperture bounds, signed `i32`
/// page count range, and physical flash capacity for [`crate::soc::ACTIVE_SOC`].
///
/// # Errors
/// Returns [`FlashError::UnalignedLength`] or [`FlashError::OutOfBounds`] on
/// invalid MMU mapping parameters.
#[inline]
pub const fn validate_rom_mmu_map_pages(
    cpu: u32,
    vaddr: u32,
    paddr: u32,
    page_count: u32,
    chip_size: u32,
) -> Result<(), FlashError> {
    validate_rom_mmu_map_pages_for_soc(
        cpu,
        vaddr,
        paddr,
        page_count,
        chip_size,
        &crate::soc::ACTIVE_SOC,
    )
}

/// Cache disable, flush, MMU mapping, and UART synchronization contract.
pub trait CacheControl {
    /// Disables and flushes cache across PRO and APP CPUs.
    fn disable_and_flush(&mut self);

    /// Initializes the Flash MMU table for the specified CPU.
    fn mmu_init(&mut self, cpu: CpuId);

    /// Maps virtual address to physical flash pages in 64 KiB increments.
    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool;

    /// Flushes cache lines for the specified CPU.
    fn flush_cache(&mut self, cpu: CpuId);

    /// Re-enables cache for the specified CPU.
    fn enable_cache(&mut self, cpu: CpuId);

    /// Drains any pending UART0 transmission FIFO.
    fn flush_uart0(&mut self);

    /// Delays execution by busy-waiting for `us` microseconds.
    fn delay_us(&mut self, us: u32);
}

/// DPORT PRO CPU cache control register (`soc/dport_reg.h`).
pub const DPORT_PRO_CACHE_CTRL_REG: u32 = 0x3FF0_0040;

/// DPORT PRO CPU cache control register 1 (`soc/dport_reg.h`, bus mask bits).
pub const DPORT_PRO_CACHE_CTRL1_REG: u32 = 0x3FF0_0044;

/// DPORT APP CPU cache control register (`soc/dport_reg.h`).
pub const DPORT_APP_CACHE_CTRL_REG: u32 = 0x3FF0_0058;

/// DPORT APP CPU cache control register 1 (`soc/dport_reg.h`, bus mask bits).
pub const DPORT_APP_CACHE_CTRL1_REG: u32 = 0x3FF0_005C;

/// `DPORT_{PRO,APP}_CACHE_ENABLE` bit in the per-CPU cache control register.
pub const DPORT_CACHE_ENABLE: u32 = 1 << 3;

/// `DPORT_PRO_CACHE_MASK_DROM0` bit (`BIT(4)`) in `DPORT_PRO_CACHE_CTRL1_REG`.
///
/// Clearing this bit unmasks `DROM0` (`0x3F40_0000..0x3F80_0000`) so
/// `BootMmapScratch` hardware-decrypted flash reads succeed on ESP32.
pub const DPORT_PRO_CACHE_MASK_DROM0: u32 = 1 << 4;

/// ESP32-P4 L1 Core 0 instruction cache bit (`CACHE_MAP_L1_ICACHE_0` in
/// `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_L1_ICACHE_0: u32 = 1 << 0;

/// ESP32-P4 L1 Core 1 instruction cache bit (`CACHE_MAP_L1_ICACHE_1` in
/// `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_L1_ICACHE_1: u32 = 1 << 1;

/// ESP32-P4 combined L1 instruction cache mask (`CACHE_MAP_L1_ICACHE_MASK` in
/// `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_L1_ICACHE_MASK: u32 =
    ESP32P4_CACHE_MAP_L1_ICACHE_0 | ESP32P4_CACHE_MAP_L1_ICACHE_1;

/// ESP32-P4 L1 data cache bit (`CACHE_MAP_L1_DCACHE` in
/// `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_L1_DCACHE: u32 = 1 << 4;

/// ESP32-P4 unified L2 cache bit (`CACHE_MAP_L2_CACHE` in
/// `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_L2_CACHE: u32 = 1 << 5;

/// ESP32-P4 full cache invalidation bitmask covering L1 instruction cache,
/// L1 data cache, and L2 cache (`CACHE_MAP_MASK` in `<esp32p4/rom/cache.h>`).
pub const ESP32P4_CACHE_MAP_MASK: u32 =
    ESP32P4_CACHE_MAP_L1_ICACHE_MASK | ESP32P4_CACHE_MAP_L1_DCACHE | ESP32P4_CACHE_MAP_L2_CACHE;

/// Busy-waits for `us` microseconds via Mask ROM `ets_delay_us` (no-op on
/// host).
pub fn rom_ets_delay_us(us: u32) {
    // DEVIATION R8-8: Target-only Mask ROM delay call requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        // DEVIATION R9-1: Bare-metal Mask ROM FFI requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Hardware microsecond busy-wait via Mask ROM.
        // SAFETY: `ets_delay_us` accepts any `u32` microsecond count on all 9 SoCs.
        unsafe {
            ets_delay_us(us);
        }
    }
    // DEVIATION R8-8: Host stub for Mask ROM delay requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = us;
    }
}

/// Queries Mask ROM `rtc_get_reset_reason` for `cpu` (returns `1` power-on on
/// host builds).
#[must_use]
pub fn rom_rtc_get_reset_reason(cpu: CpuId) -> u32 {
    // DEVIATION R8-8: Target-only Mask ROM reset reason requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        // DEVIATION R9-1: Bare-metal Mask ROM FFI requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Querying hardware reset reason via Mask ROM.
        // SAFETY: `cpu.as_i32()` is a validated `0` or `1` CPU index.
        unsafe { rtc_get_reset_reason(cpu.as_i32()) }
    }
    // DEVIATION R8-8: Host stub for Mask ROM reset reason requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = cpu;
        1
    }
}

/// Resolves `(byte_start, byte_len)` within `soc.rtc_fast_iram` for a 32-bit
/// word offset `start_word` and 32-bit word count `word_len`.
///
/// Returns `None` if `soc` has no RTC fast IRAM, the base address is zero,
/// arithmetic overflows, or the byte range exceeds `rtc_fast_iram`.
#[must_use]
pub fn resolve_rtc_fast_crc_span(
    soc: &crate::soc::SocProfile,
    start_word: u32,
    word_len: u32,
) -> Option<(u32, u32)> {
    let (rtc_low, rtc_high) = soc.rtc_fast_iram?;
    if crate::soc::ensure(rtc_low != 0 && rtc_low < rtc_high, ()).is_err() {
        return None;
    }
    let start_off = start_word.checked_mul(4)?;
    let byte_start = rtc_low.checked_add(start_off)?;
    let byte_len = word_len.checked_mul(4)?;
    let byte_end = byte_start.checked_add(byte_len)?;
    if crate::soc::ensure(byte_start != 0 && byte_end <= rtc_high, ()).is_err() {
        return None;
    }
    Some((byte_start, byte_len))
}

/// Computes RTC memory CRC via Mask ROM `calc_rtc_memory_crc` where present, or
/// validated `crc32_le` fallback over `ACTIVE_SOC.rtc_fast_iram` on `SoCs`
/// without that ROM symbol (`0` on host).
///
/// `start_addr` is a 32-bit word offset into RTC fast RAM and `crc_len` is a
/// 32-bit word count (matching ESP-IDF `calc_rtc_memory_crc`).
#[must_use]
pub fn rom_calc_rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
    // DEVIATION R8-8: Target-only Mask ROM CRC requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::rtc_memory_crc(start_addr, crc_len)
    }
    // DEVIATION R8-8: Host stub for Mask ROM CRC requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = (start_addr, crc_len);
        0
    }
}

/// Reads SPI flash pin configuration via Mask ROM `ets_efuse_get_spiconfig` on
/// chips that export it (`0` on other chips and host).
#[must_use]
pub fn rom_efuse_get_spiconfig() -> u32 {
    // DEVIATION R8-8: Target-only Mask ROM SPI pin config requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::efuse_get_spiconfig()
    }
    // DEVIATION R8-8: Host stub for Mask ROM SPI pin config requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        0
    }
}

/// Writes an internal analog I2C register via Mask ROM `rom_i2c_writeReg` on
/// chips that export it (no-op on `C5/C6/H2/P4` and host).
pub fn rom_i2c_write_reg(block: u8, host_id: u8, reg_add: u8, data: u8) {
    // DEVIATION R8-8: Target-only Mask ROM I2C write requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::i2c_write_reg(block, host_id, reg_add, data);
    }
    // DEVIATION R8-8: Host stub for Mask ROM I2C write requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = (block, host_id, reg_add, data);
    }
}

/// Reads the ROM flash chip JEDEC `device_id` across all nine `SoCs` (`0` on
/// host).
#[must_use]
pub fn rom_flashchip_device_id() -> u32 {
    // DEVIATION R8-8: Target-only ROM flashchip read requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::flash_device_id()
    }
    // DEVIATION R8-8: Host stub for ROM flashchip read requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        0
    }
}

/// Reads the ROM flash chip capacity in bytes across all nine `SoCs`.
#[must_use]
pub fn rom_flashchip_chip_size() -> u32 {
    // DEVIATION R8-8: Target-only ROM flashchip size requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::flash_chip_size()
    }
    // DEVIATION R8-8: Host stub for ROM flashchip size requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        crate::soc::ACTIVE_SOC.max_xip_flash_bytes
    }
}

/// Writes the per-SPI-port extra dummy cycle count (`spi_num < 3`) into the
/// active `SoC` Mask ROM `dummy_len_plus` array (no-op on host).
pub fn rom_flashchip_set_dummy_len_plus(spi_num: usize, val: u8) {
    if crate::soc::ensure(spi_num < 3, ()).is_err() {
        return;
    }
    // DEVIATION R8-8: Target-only ROM dummy_len_plus write requires arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        rom_chip::flash_set_dummy_len_plus(spi_num, val);
    }
    // DEVIATION R8-8: Host stub for ROM dummy_len_plus requires arch cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = (spi_num, val);
    }
}

/// Returns a mutable pointer to the active `SoC` Mask ROM `RomSpiflashChip`
/// descriptor (null if uninitialized on legacy-data chips).
// DEVIATION R8-8: Target-only ROM flashchip pointer requires arch cfg gate.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[must_use]
pub(crate) fn rom_flashchip_ptr() -> *mut crate::clock_spi_psram::RomSpiflashChip {
    rom_chip::flash_chip_ptr()
}

/// Returns the DPORT cache control register address for `cpu`.
#[inline]
#[must_use]
pub const fn dport_cache_ctrl_reg(cpu: CpuId) -> u32 {
    match cpu {
        CpuId::Pro => DPORT_PRO_CACHE_CTRL_REG,
        CpuId::App => DPORT_APP_CACHE_CTRL_REG,
    }
}

/// Primitive flash-cache operations needed to make SPI1 ROM flash access
/// coherent with the SPI0 flash cache (ESP-IDF `spi_flash_disable_cache` /
/// `spi_flash_restore_cache` pattern).
pub trait FlashCacheOps {
    /// Returns `true` if the flash read cache of `cpu` is currently enabled.
    fn cache_read_enabled(&mut self, cpu: CpuId) -> bool;

    /// Disables the flash read cache of `cpu` (`Cache_Read_Disable`).
    fn cache_read_disable(&mut self, cpu: CpuId);

    /// Invalidates all flash cache lines of `cpu` (`Cache_Flush`).
    fn cache_flush(&mut self, cpu: CpuId);

    /// Re-enables the flash read cache of `cpu` (`Cache_Read_Enable`).
    fn cache_read_enable(&mut self, cpu: CpuId);
}

/// Per-CPU flash cache enable state captured by [`suspend_flash_cache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashCacheState {
    /// PRO CPU cache was enabled before suspension.
    pub pro: bool,
    /// APP CPU cache was enabled before suspension.
    pub app: bool,
}

/// Disables and flushes every currently enabled CPU flash cache and returns
/// which ones were enabled. Caches that are already disabled are untouched.
pub fn suspend_flash_cache<O: FlashCacheOps>(ops: &mut O) -> FlashCacheState {
    let mut state = FlashCacheState {
        pro: false,
        app: false,
    };
    for cpu in [CpuId::Pro, CpuId::App] {
        if ops.cache_read_enabled(cpu) {
            ops.cache_read_disable(cpu);
            ops.cache_flush(cpu);
            match cpu {
                CpuId::Pro => state.pro = true,
                CpuId::App => state.app = true,
            }
        }
    }
    state
}

/// Flushes and re-enables exactly the CPU flash caches recorded as enabled in
/// `state`, discarding any lines made stale by SPI1 writes/erases.
pub fn restore_flash_cache<O: FlashCacheOps>(ops: &mut O, state: FlashCacheState) {
    for (cpu, was_enabled) in [(CpuId::Pro, state.pro), (CpuId::App, state.app)] {
        if was_enabled {
            ops.cache_flush(cpu);
            ops.cache_read_enable(cpu);
        }
    }
}

/// Outcome policy controlling whether suspended SPI0 flash caches may be
/// safely re-enabled after a SPI1 flash operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashCacheRestorePolicy {
    /// Flash device is confirmed idle (`WIP == 0`); restore previously enabled
    /// caches.
    Restore,
    /// Flash device could not be confirmed idle; keep caches disabled to avoid
    /// SPI0/SPI1 bus contention or corrupted cached reads.
    KeepDisabled,
}

/// RAII drop guard that restores suspended flash caches on normal exit and
/// unwind unless explicitly disarmed.
struct FlashCacheGuard<'a, O: FlashCacheOps> {
    ops: &'a mut O,
    state: FlashCacheState,
    restore_on_drop: bool,
}

impl<'a, O: FlashCacheOps> FlashCacheGuard<'a, O> {
    fn suspend(ops: &'a mut O) -> Self {
        let state = suspend_flash_cache(ops);
        Self {
            ops,
            state,
            restore_on_drop: true,
        }
    }

    fn disarm(&mut self) {
        self.restore_on_drop = false;
    }
}

impl<O: FlashCacheOps> Drop for FlashCacheGuard<'_, O> {
    fn drop(&mut self) {
        if self.restore_on_drop {
            restore_flash_cache(self.ops, self.state);
        }
    }
}

/// Runs `op` (a SPI1 ROM flash operation) with all enabled flash caches
/// suspended, restoring them afterwards on both normal returns and unwinds.
pub fn with_flash_cache_suspended<O: FlashCacheOps, T>(
    ops: &mut O,
    op: impl FnOnce(&mut O) -> T,
) -> T {
    let guard = FlashCacheGuard::suspend(ops);
    op(guard.ops)
}

/// Runs `op` with all enabled flash caches suspended, restoring them on exit
/// only when `op` reports [`FlashCacheRestorePolicy::Restore`].
///
/// If `op` reports [`FlashCacheRestorePolicy::KeepDisabled`], the drop guard
/// is disarmed and the flash caches remain disabled so SPI0 cannot collide
/// with an active or wedged SPI1 transfer.
pub fn with_flash_cache_suspended_checked<O: FlashCacheOps, T>(
    ops: &mut O,
    op: impl FnOnce(&mut O) -> (T, FlashCacheRestorePolicy),
) -> T {
    let mut guard = FlashCacheGuard::suspend(ops);
    let (result, policy) = op(guard.ops);
    if matches!(policy, FlashCacheRestorePolicy::KeepDisabled) {
        guard.disarm();
    }
    result
}

/// SPI0 external timing/status register 2 (`soc/spi_reg.h`).
pub const SPI0_EXT2_REG: u32 = 0x3FF4_30F8;

/// SPI1 external timing/status register 2 (`soc/spi_reg.h`).
pub const SPI1_EXT2_REG: u32 = 0x3FF4_20F8;

/// `SPI_ST` state-machine status bits `[2:0]` in `SPI{0,1}_EXT2_REG` (`0` =
/// idle).
pub const SPI_EXT2_ST_MASK: u32 = 0x7;

/// Maximum poll iterations when waiting for SPI0/SPI1 state machines to idle.
pub const SPI_IDLE_MAX_POLLS: u32 = 50_000;

/// Maximum poll iterations when waiting for SPI NOR WIP bit to clear.
///
/// With a 10 us pacing delay per poll, 50,000 iterations caps wait time at
/// ~500 ms while feeding the RTC WDT every [`FLASH_WIP_WDT_FEED_INTERVAL`]
/// iterations.
pub const FLASH_WIP_MAX_POLLS: u32 = 50_000;

/// Microsecond CPU spin-delay between RDSR (`0x05`) WIP polls.
pub const FLASH_WIP_POLL_DELAY_US: u32 = 10;

/// Consecutive `0xFF` RDSR readings treated as a floating/disconnected MISO
/// line for early abort.
pub const FLASH_WIP_FLOATING_BUS_LIMIT: u32 = 64;

/// Poll iteration cadence at which the RTC watchdog is fed during long waits.
pub const FLASH_WIP_WDT_FEED_INTERVAL: u32 = 1024;

/// Waits with bounded polling for SPI1/SPI0 state machines to become idle and
/// for the SPI NOR flash WIP status bit to clear, feeding the watchdog
/// periodically and aborting early if RDSR stays stuck at `0xFF` (floating
/// MISO bus).
/// Polls the SPI controller idle state and SPI NOR flash WIP status bit.
///
/// # Errors
/// Returns `err` if SPI stays busy, RDSR fails, or WIP does not clear.
pub fn poll_flash_idle_and_wip<FIdle, FRdsr, FDelay, FFeedWdt>(
    err: FlashError,
    mut read_spi_ext2_busy: FIdle,
    mut read_rdsr: FRdsr,
    mut delay_us: FDelay,
    mut feed_wdt: FFeedWdt,
) -> Result<(), FlashError>
where
    FIdle: FnMut() -> bool,
    FRdsr: FnMut() -> Result<u32, FlashError>,
    FDelay: FnMut(u32),
    FFeedWdt: FnMut(),
{
    let mut spi_idle = false;
    for poll_idx in 0..SPI_IDLE_MAX_POLLS {
        if !read_spi_ext2_busy() {
            spi_idle = true;
            break;
        }
        if (poll_idx % FLASH_WIP_WDT_FEED_INTERVAL) == (FLASH_WIP_WDT_FEED_INTERVAL - 1) {
            feed_wdt();
        }
        delay_us(1);
    }
    crate::soc::ensure(spi_idle, err)?;

    let mut consecutive_ff: u32 = 0;
    for poll_idx in 0..FLASH_WIP_MAX_POLLS {
        let status = read_rdsr().map_err(|_| err)?;
        if (status & 0x01) == 0 {
            return Ok(());
        }
        if (status & 0xFF) == 0xFF {
            consecutive_ff = consecutive_ff.saturating_add(1);
            crate::soc::ensure(consecutive_ff < FLASH_WIP_FLOATING_BUS_LIMIT, err)?;
        } else {
            consecutive_ff = 0;
        }
        if (poll_idx % FLASH_WIP_WDT_FEED_INTERVAL) == (FLASH_WIP_WDT_FEED_INTERVAL - 1) {
            feed_wdt();
        }
        delay_us(FLASH_WIP_POLL_DELAY_US);
    }
    Err(err)
}

/// Pure `#![no_std]` in-memory mock flash for unit tests and Miri verification.
#[cfg(test)]
pub struct MockFlash<const SLOTS: usize> {
    sectors: [[u8; FLASH_SECTOR_SIZE]; SLOTS],
    capacity_bytes: u32,
    write_floor: u32,
    decrypt_state: FlashDecryptState,
}

#[cfg(test)]
impl<const SLOTS: usize> MockFlash<SLOTS> {
    /// Creates an erased [`MockFlash`] with all sectors initialized to `0xFF`
    /// and a default 4 MiB logical capacity.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity_bytes(crate::partitions::FLASH_SIZE_BYTES)
    }

    /// Creates an erased [`MockFlash`] reporting `capacity_bytes` from
    /// [`FlashIo::capacity_bytes`].
    #[must_use]
    pub const fn with_capacity_bytes(capacity_bytes: u32) -> Self {
        Self {
            sectors: [[0xFFu8; FLASH_SECTOR_SIZE]; SLOTS],
            capacity_bytes,
            write_floor: MIN_WRITABLE_FLASH_OFFSET,
            decrypt_state: FlashDecryptState::PlaintextSpi1,
        }
    }

    /// Directly overwrites flash contents without NOR-AND bit clearing.
    ///
    /// Intended for setting up test fixtures.
    pub fn write_raw(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let start = offset as usize;
        let end = start
            .checked_add(data.len())
            .ok_or(FlashError::OutOfBounds)?;
        if end > total_bytes {
            return Err(FlashError::OutOfBounds);
        }
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] = byte;
        }
        Ok(())
    }
}

#[cfg(test)]
impl<const SLOTS: usize> Default for MockFlash<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
fn mock_encrypt_byte(addr: u32, plain: u8) -> u8 {
    let key = 0xA5u8.wrapping_add(((addr >> 4) as u8).wrapping_mul(17));
    plain ^ key
}

#[cfg(test)]
impl<const SLOTS: usize> MockFlash<SLOTS> {
    fn write_encrypted_inner(
        &mut self,
        offset: u32,
        data: &[u8],
        min_offset: u32,
    ) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_encrypted_write_bounds(offset, data.len(), chip_size, min_offset)?;
        let start = offset as usize;
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] &= mock_encrypt_byte(curr as u32, byte);
        }
        Ok(())
    }

    fn erase_sector_inner(&mut self, sector: u32, min_sector: u32) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_erase_sector_with_floor(sector, chip_size, min_sector)?;
        let sec_idx = sector as usize;
        self.sectors[sec_idx].fill(0xFF);
        Ok(())
    }
}

#[cfg(test)]
impl<const SLOTS: usize> FlashIo for MockFlash<SLOTS> {
    fn capacity_bytes(&self) -> u32 {
        self.capacity_bytes
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let start = offset as usize;
        let end = start
            .checked_add(buf.len())
            .ok_or(FlashError::OutOfBounds)?;
        if end > total_bytes {
            return Err(FlashError::OutOfBounds);
        }
        for (i, byte) in buf.iter_mut().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            let raw = self.sectors[sector][sec_offset];
            *byte = match self.decrypt_state {
                FlashDecryptState::PlaintextSpi1 => raw,
                FlashDecryptState::HardwareMmapDecrypt => mock_encrypt_byte(curr as u32, raw),
            };
        }
        Ok(())
    }

    fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let start = offset as usize;
        let end = start
            .checked_add(buf.len())
            .ok_or(FlashError::OutOfBounds)?;
        if end > total_bytes {
            return Err(FlashError::OutOfBounds);
        }
        for (i, byte) in buf.iter_mut().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            *byte = self.sectors[sector][sec_offset];
        }
        Ok(())
    }

    fn set_hardware_decryption_active(&mut self, state: FlashDecryptState) {
        self.decrypt_state = state;
    }

    fn set_write_floor(&mut self, floor: u32) {
        self.write_floor = floor.max(MIN_WRITABLE_FLASH_OFFSET);
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_write_bounds_with_floor(offset, data.len(), chip_size, self.write_floor, 3)?;
        let start = offset as usize;
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] &= byte;
        }
        Ok(())
    }

    fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_write_bounds_with_floor(
            offset,
            data.len(),
            chip_size,
            BOOTLOADER_FLASH_OFFSET,
            3,
        )?;
        let start = offset as usize;
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] &= byte;
        }
        Ok(())
    }

    fn write_secboot_v1_digest_sector0(&mut self, data: &[u8; 192]) -> Result<(), FlashError> {
        crate::soc::ensure(SLOTS >= 1, FlashError::OutOfBounds)?;
        crate::soc::ensure(data.len() == 192, FlashError::UnalignedLength)?;
        self.sectors[0].fill(0xFF);
        for (i, &byte) in data.iter().enumerate() {
            self.sectors[0][i] &= byte;
        }
        Ok(())
    }

    fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        self.write_encrypted_inner(offset, data, self.write_floor)
    }

    fn write_encrypted_boot_region(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        self.write_encrypted_inner(offset, data, BOOTLOADER_FLASH_OFFSET)
    }

    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
        self.erase_sector_inner(sector, self.write_floor / FLASH_SECTOR_SIZE_U32)
    }

    fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
        self.erase_sector_inner(sector, BOOTLOADER_FIRST_SECTOR)
    }
}

/// In-memory mock cache controller for unit tests and simulation.
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub struct MockCache;

#[cfg(test)]
impl MockCache {
    /// Creates a new [`MockCache`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(test)]
impl CacheControl for MockCache {
    fn disable_and_flush(&mut self) {}

    fn mmu_init(&mut self, _cpu: CpuId) {}

    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
        validate_rom_mmu_map_pages(
            cpu.as_u32(),
            vaddr,
            paddr,
            page_count,
            ROM_MMU_MAX_FLASH_BYTES,
        )
        .is_ok()
    }

    fn flush_cache(&mut self, _cpu: CpuId) {}

    fn enable_cache(&mut self, _cpu: CpuId) {}

    fn flush_uart0(&mut self) {}

    fn delay_us(&mut self, _us: u32) {}
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::marker::PhantomData;
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::sync::atomic::AtomicBool;
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::sync::atomic::Ordering;

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::wdt::rtc_wdt_feed;

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static ROM_FLASH_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static ROM_CACHE_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static ROM_CACHE_BUSY: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static KM_FLASH_KEY_DEPLOYED: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// JUSTIFICATION: Mask ROM hardware functions common to all 9 ESP32-family
// targets require extern "C" FFI linkage.
// SAFETY: Symbols match the frozen cross-SoC ROM symbol contract in `build.rs`.
extern "C" {
    fn esp_rom_spiflash_read_user_cmd(status: *mut u32, cmd: u8) -> i32;
    fn uart_tx_flush(uart_no: u8) -> i32;
    fn ets_delay_us(us: u32);
    fn rtc_get_reset_reason(cpu_no: i32) -> u32;
    fn esp_rom_spiflash_read(src_addr: u32, dest: *mut u32, len: i32) -> i32;
    fn esp_rom_spiflash_write(dest_addr: u32, src: *const u32, len: i32) -> i32;
    fn esp_rom_spiflash_write_encrypted(dest_addr: u32, src: *const u32, len: i32) -> i32;
    fn esp_rom_spiflash_erase_sector(sector_num: u32) -> i32;
}

// DEVIATION R8-8: Per-SoC Mask ROM symbol dispatch requires compile-time cfg
// gating so non-existent ROM symbols are never referenced by the linker.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
mod rom_chip {
    use super::CpuId;
    use crate::clock_spi_psram::RomSpiflashChip;
    // DEVIATION R8-8: ACTIVE_SOC is used by Gen2-Gen4 ROM helpers (S2..P4)
    // and omitted on Gen1 ESP32 to avoid unused-import warnings.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s2",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(not(feature = "esp32"), target_arch = "riscv32")
    ))]
    use crate::soc::ACTIVE_SOC;

    // DEVIATION R8-8: Mask ROM `crc32_le` fallback applies only to SoCs that
    // omit `calc_rtc_memory_crc` in ROM (S3, C2, C5, C6, H2, P4). Approved by
    // Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            not(feature = "esp32c3"),
            target_arch = "riscv32",
            target_feature = "a"
        )
    ))]
    // JUSTIFICATION: Mask ROM `crc32_le` FFI linkage for RTC CRC fallback.
    // SAFETY: Symbol matches the verified ESP-IDF v5.5 address in `build.rs`.
    extern "C" {
        fn crc32_le(crc: u32, buf: *const u8, len: u32) -> u32;
    }

    // DEVIATION R8-8: Shared `crc32_le` RTC fast-RAM helper applies only to
    // SoCs that omit `calc_rtc_memory_crc` in ROM (S3, C2, C5, C6, H2, P4).
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            not(feature = "esp32c3"),
            target_arch = "riscv32",
            target_feature = "a"
        )
    ))]
    pub(super) fn rtc_fast_crc_via_crc32_le(start_word: u32, word_len: u32) -> u32 {
        let Some((byte_start, byte_len)) =
            super::resolve_rtc_fast_crc_span(&ACTIVE_SOC, start_word, word_len)
        else {
            return 0;
        };
        if crate::soc::ensure(byte_start != 0, ()).is_err()
            || crate::soc::ensure((byte_len & 3) == 0, ()).is_err()
        {
            return 0;
        }
        // DEVIATION R9-1: Mask ROM FFI requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast for `crc32_le` buffer argument.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: S3/C2/C5/C6/H2/P4 ROM omits `calc_rtc_memory_crc`;
        // compute CRC over validated `ACTIVE_SOC.rtc_fast_iram` byte span.
        // SAFETY: `resolve_rtc_fast_crc_span` verified `byte_start` is non-zero
        // and `[byte_start, byte_start + byte_len)` stays inside `rtc_fast_iram`.
        unsafe { crc32_le(0, byte_start as *const u8, byte_len) }
    }

    /// Writes `page_count` contiguous MMU entries directly or via indirect
    /// `INDEX`/`CONTENT` registers for Gen2/Gen3/Gen4 `SoCs`.
    // DEVIATION R8-8: Direct/indirect MMU table writes apply to S2..P4 only.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s2",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(not(feature = "esp32"), target_arch = "riscv32")
    ))]
    pub(super) fn write_hw_mmu_pages(vaddr: u32, paddr: u32, page_count: u32) -> bool {
        use super::encode_mmu_entry;
        use super::mmu_layout_for_soc;
        use super::mmu_slot_index_for_soc;
        use super::MmuAccessKind;
        let Some(base_slot) = mmu_slot_index_for_soc(&ACTIVE_SOC, vaddr) else {
            return false;
        };
        let layout = mmu_layout_for_soc(ACTIVE_SOC.family);
        let Some(end_slot) = base_slot.checked_add(page_count) else {
            return false;
        };
        if end_slot > layout.entries {
            return false;
        }
        let page_shift = ACTIVE_SOC.mmu_page_size.trailing_zeros();
        let base_phys_page = paddr >> page_shift;
        for idx in 0..page_count {
            let Ok(entry_val) = encode_mmu_entry(ACTIVE_SOC.family, base_phys_page + idx) else {
                return false;
            };
            let slot = base_slot + idx;
            match layout.access {
                MmuAccessKind::DirectTable { base } => {
                    let reg = base + slot * 4;
                    // DEVIATION R9-1: Writing hardware MMU table requires unsafe.
                    // Approved by Jose Molina on 2026-12-13.
                    // DEVIATION R9-2: Raw pointer cast to MMU MMIO table slot.
                    // Approved by Jose Molina on 2026-12-13.
                    // JUSTIFICATION: Programming direct SPI0 MMU table slot.
                    // SAFETY: `slot < layout.entries` validated against chip table size.
                    unsafe {
                        core::ptr::write_volatile(reg as *mut u32, entry_val);
                    }
                }
                MmuAccessKind::IndirectRegs {
                    content_reg,
                    index_reg,
                } => {
                    // DEVIATION R9-1: Writing indirect MMU registers requires unsafe.
                    // Approved by Jose Molina on 2026-12-13.
                    // DEVIATION R9-2: Raw pointer cast to SPI0 MMU MMIO registers.
                    // Approved by Jose Molina on 2026-12-13.
                    // JUSTIFICATION: Programming indirect SPI0 MMU entry via INDEX+CONTENT.
                    // SAFETY: `slot < layout.entries` and addresses match ESP-IDF v5.5 TRM.
                    unsafe {
                        core::ptr::write_volatile(index_reg as *mut u32, slot);
                        core::ptr::write_volatile(content_reg as *mut u32, entry_val);
                    }
                }
                MmuAccessKind::RomApi => return false,
            }
        }
        true
    }

    /// Layout of Mask ROM `esp_rom_spiflash_legacy_data_t` on
    /// `S3/C2/C3/C5/C6/H2/P4`.
    // DEVIATION R8-8: Legacy spiflash struct applies to S3..P4 only.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    #[repr(C)]
    struct RomSpiflashLegacyData {
        chip: RomSpiflashChip,
        dummy_len_plus: [u8; 3],
        _sig_matrix: u8,
    }

    // DEVIATION R8-8: Legacy spiflash pointer symbol exists only on S3..P4.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    fn legacy_data_ptr() -> *mut RomSpiflashLegacyData {
        // JUSTIFICATION: S3/C2/C3/C5/C6/H2/P4 ROM exports `rom_spiflash_legacy_data`.
        // SAFETY: Pointer address matches `esp32*.rom.ld` emitted by `build.rs`.
        extern "C" {
            static rom_spiflash_legacy_data: *mut RomSpiflashLegacyData;
        }
        let ptr_addr = core::ptr::addr_of!(rom_spiflash_legacy_data);
        // DEVIATION R9-1: Reading ROM flashchip pointer requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading ROM spiflash legacy descriptor pointer.
        // SAFETY: Static ROM DRAM pointer initialized prior to stage-2 entry.
        unsafe { core::ptr::read_volatile(ptr_addr) }
    }

    /// Reads flash capacity by dereferencing `rom_spiflash_legacy_data` on
    /// `S3/C2/C3/C5/C6/H2/P4`.
    // DEVIATION R8-8: Legacy spiflash pointer symbol exists only on S3..P4.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    pub(super) fn read_legacy_data_chip_size() -> u32 {
        let ptr = legacy_data_ptr();
        if ptr.is_null() {
            return ACTIVE_SOC.max_xip_flash_bytes;
        }
        // DEVIATION R9-1: Dereferencing ROM flashchip pointer requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading `chip_size` from ROM-initialized descriptor.
        // SAFETY: `ptr` was checked non-null and points to static ROM DRAM struct.
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ptr).chip.chip_size)) }
    }

    /// Reads JEDEC `device_id` by dereferencing `rom_spiflash_legacy_data` on
    /// `S3/C2/C3/C5/C6/H2/P4`.
    // DEVIATION R8-8: Legacy spiflash pointer symbol exists only on S3..P4.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    pub(super) fn read_legacy_data_device_id() -> u32 {
        let ptr = legacy_data_ptr();
        if ptr.is_null() {
            return 0;
        }
        // DEVIATION R9-1: Dereferencing ROM flashchip pointer requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading `device_id` from ROM-initialized descriptor.
        // SAFETY: `ptr` was checked non-null and points to static ROM DRAM struct.
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ptr).chip.device_id)) }
    }

    /// Writes `dummy_len_plus[spi_num]` through `rom_spiflash_legacy_data` on
    /// `S3/C2/C3/C5/C6/H2/P4`.
    // DEVIATION R8-8: Legacy spiflash pointer symbol exists only on S3..P4.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    pub(super) fn write_legacy_data_dummy_len_plus(spi_num: usize, val: u8) {
        if spi_num >= 3 {
            return;
        }
        let ptr = legacy_data_ptr();
        if ptr.is_null() {
            return;
        }
        // DEVIATION R9-1: Writing ROM `dummy_len_plus` requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Pointer cast to byte element of `dummy_len_plus`.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Updating ROM SPI dummy-cycle table entry.
        // SAFETY: `ptr` is non-null and `spi_num < 3` is within `[u8; 3]`.
        unsafe {
            let base = core::ptr::addr_of_mut!((*ptr).dummy_len_plus).cast::<u8>();
            core::ptr::write_volatile(base.add(spi_num), val);
        }
    }

    /// Returns `&mut (*rom_spiflash_legacy_data).chip` (or null if unset).
    // DEVIATION R8-8: Legacy spiflash pointer symbol exists only on S3..P4.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c5",
        feature = "esp32c6",
        feature = "esp32h2",
        feature = "esp32p4",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            target_arch = "riscv32"
        )
    ))]
    pub(super) fn legacy_data_flashchip_ptr() -> *mut RomSpiflashChip {
        let ptr = legacy_data_ptr();
        if ptr.is_null() {
            return core::ptr::null_mut();
        }
        // DEVIATION R9-1: Forming field pointer from raw ROM pointer requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Passing ROM chip descriptor to `esp_rom_spiflash_wait_idle`.
        // SAFETY: `ptr` was checked non-null and `chip` sits at offset 0.
        unsafe { core::ptr::addr_of_mut!((*ptr).chip) }
    }

    // DEVIATION R8-8: ESP32 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(all(
        not(feature = "esp32s2"),
        not(feature = "esp32s3"),
        not(feature = "esp32c2"),
        not(feature = "esp32c3"),
        not(feature = "esp32c5"),
        not(feature = "esp32c6"),
        not(feature = "esp32h2"),
        not(feature = "esp32p4"),
        any(feature = "esp32", not(target_arch = "riscv32"))
    ))]
    mod imp {
        use super::super::dport_cache_ctrl_reg;
        use super::super::DPORT_APP_CACHE_CTRL1_REG;
        use super::super::DPORT_CACHE_ENABLE;
        use super::super::DPORT_PRO_CACHE_CTRL1_REG;
        use super::super::DPORT_PRO_CACHE_MASK_DROM0;
        use super::CpuId;
        use super::RomSpiflashChip;

        // JUSTIFICATION: ESP32 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32.rom.ld` emitted by `build.rs`.
        extern "C" {
            static mut g_rom_flashchip: RomSpiflashChip;
            static mut g_rom_spiflash_dummy_len_plus: [u8; 3];
            fn mmu_init(cpu: u32);
            fn Cache_Read_Disable_rom(cpu: u32);
            fn Cache_Flush_rom(cpu: u32);
            fn cache_flash_mmu_set_rom(
                cpu: i32,
                pid: i32,
                vaddr: u32,
                paddr: u32,
                psize: i32,
                num: i32,
            ) -> u32;
            fn Cache_Read_Enable_rom(cpu: u32);
            fn calc_rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32;
            fn ets_efuse_get_spiconfig() -> u32;
            fn rom_i2c_writeReg(block: u8, host_id: u8, reg_add: u8, data: u8);
        }

        pub(crate) fn flash_chip_size() -> u32 {
            // DEVIATION R9-1: Volatile read of ROM flashchip requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32 flash size from `g_rom_flashchip`.
            // SAFETY: Initialized by ROM before stage-2 bootloader entry.
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(g_rom_flashchip.chip_size)) }
        }

        pub(crate) fn flash_device_id() -> u32 {
            // DEVIATION R9-1: Volatile read of ROM flashchip requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32 JEDEC ID from `g_rom_flashchip`.
            // SAFETY: Initialized by ROM before stage-2 bootloader entry.
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(g_rom_flashchip.device_id)) }
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            if spi_num >= 3 {
                return;
            }
            // DEVIATION R9-1: Volatile write to ROM dummy table requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Byte pointer cast into ROM `dummy_len_plus`.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Updating ESP32 ROM SPI dummy-cycle table entry.
            // SAFETY: `spi_num < 3` stays within static `[u8; 3]` ROM global.
            unsafe {
                let base = core::ptr::addr_of_mut!(g_rom_spiflash_dummy_len_plus).cast::<u8>();
                core::ptr::write_volatile(base.add(spi_num), val);
            }
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            core::ptr::addr_of_mut!(g_rom_flashchip)
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            // DEVIATION R9-1: Reading DPORT cache register requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed DPORT MMIO register.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Inspecting ESP32 DPORT cache enable bit.
            // SAFETY: `dport_cache_ctrl_reg(cpu)` is a fixed 4-byte aligned register.
            let ctrl = unsafe { core::ptr::read_volatile(dport_cache_ctrl_reg(cpu) as *const u32) };
            (ctrl & DPORT_CACHE_ENABLE) != 0
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32 flash cache via ROM.
            // SAFETY: `cpu` is validated `CpuId` under `RomCacheLock`.
            unsafe {
                Cache_Read_Disable_rom(cpu.as_u32());
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Flushing ESP32 flash cache via ROM.
            // SAFETY: `cpu` is validated `CpuId` under `RomCacheLock`.
            unsafe {
                Cache_Flush_rom(cpu.as_u32());
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            let ctrl1_reg = match cpu {
                CpuId::Pro => DPORT_PRO_CACHE_CTRL1_REG,
                CpuId::App => DPORT_APP_CACHE_CTRL1_REG,
            };
            // DEVIATION R9-1: Clearing DPORT DROM0 mask and calling ROM requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed DPORT_CACHE_CTRL1_REG.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Clearing `DPORT_PRO_CACHE_MASK_DROM0` (`BIT(4)`)
            // unmasks DROM0 so `BootMmapScratch` decrypted reads succeed.
            // SAFETY: Fixed 4-byte aligned ESP32 DPORT register under `RomCacheLock`.
            unsafe {
                let ctrl1 = core::ptr::read_volatile(ctrl1_reg as *const u32);
                core::ptr::write_volatile(
                    ctrl1_reg as *mut u32,
                    ctrl1 & !DPORT_PRO_CACHE_MASK_DROM0,
                );
                Cache_Read_Enable_rom(cpu.as_u32());
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32 MMU table via ROM `mmu_init`.
            // SAFETY: `cpu` is validated `CpuId` under `RomCacheLock`.
            unsafe {
                mmu_init(cpu.as_u32());
            }
        }

        pub(crate) fn mmu_map(cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            let Ok(num) = i32::try_from(page_count) else {
                return false;
            };
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Mapping ESP32 flash pages via `cache_flash_mmu_set_rom`.
            // SAFETY: Callers validated alignment, apertures, and flash bounds.
            let ret = unsafe { cache_flash_mmu_set_rom(cpu.as_i32(), 0, vaddr, paddr, 64, num) };
            ret == 0
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Computing ESP32 RTC memory CRC via ROM.
            // SAFETY: Address and length validated by caller.
            unsafe { calc_rtc_memory_crc(start_addr, crc_len) }
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32 SPI flash eFuse pin config via ROM.
            // SAFETY: Pure eFuse read in Mask ROM.
            unsafe { ets_efuse_get_spiconfig() }
        }

        pub(crate) fn i2c_write_reg(block: u8, host_id: u8, reg_add: u8, data: u8) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Writing internal analog I2C register via ROM.
            // SAFETY: Parameters supplied by verified clock/PLL init table.
            unsafe {
                rom_i2c_writeReg(block, host_id, reg_add, data);
            }
        }
    }

    // DEVIATION R8-8: ESP32-S2 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "esp32s2")]
    mod imp {
        use super::write_hw_mmu_pages;
        use super::CpuId;
        use super::RomSpiflashChip;

        const S2_DCACHE_CTRL_REG: u32 = 0x6180_0000;
        const S2_ICACHE_CTRL_REG: u32 = 0x6180_0040;

        // JUSTIFICATION: ESP32-S2 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32s2.rom.ld` emitted by `build.rs`.
        extern "C" {
            static mut SPI_flashchip_data: RomSpiflashChip;
            static mut dummy_len_plus: [u8; 3];
            fn Cache_Disable_ICache() -> u32;
            fn Cache_Enable_ICache(autoload: u32);
            fn Cache_Disable_DCache() -> u32;
            fn Cache_Enable_DCache(autoload: u32);
            fn Cache_Invalidate_ICache_All();
            fn Cache_Invalidate_DCache_All();
            fn Cache_MMU_Init();
            fn calc_rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32;
            fn ets_efuse_get_spiconfig() -> u32;
            fn rom_i2c_writeReg(block: u8, host_id: u8, reg_add: u8, data: u8);
        }

        pub(crate) fn flash_chip_size() -> u32 {
            // DEVIATION R9-1: Volatile read of ROM flashchip requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32-S2 flash size from `SPI_flashchip_data`.
            // SAFETY: Initialized by ROM before stage-2 bootloader entry.
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SPI_flashchip_data.chip_size)) }
        }

        pub(crate) fn flash_device_id() -> u32 {
            // DEVIATION R9-1: Volatile read of ROM flashchip requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32-S2 JEDEC ID from `SPI_flashchip_data`.
            // SAFETY: Initialized by ROM before stage-2 bootloader entry.
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SPI_flashchip_data.device_id)) }
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            if spi_num >= 3 {
                return;
            }
            // DEVIATION R9-1: Volatile write to ROM dummy table requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Pointer cast to byte element of `dummy_len_plus`.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Updating ESP32-S2 ROM SPI dummy-cycle table entry.
            // SAFETY: `spi_num < 3` stays within static `[u8; 3]` ROM global.
            unsafe {
                let base = core::ptr::addr_of_mut!(dummy_len_plus).cast::<u8>();
                core::ptr::write_volatile(base.add(spi_num), val);
            }
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            core::ptr::addr_of_mut!(SPI_flashchip_data)
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed EXTMEM control registers.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-S2 ICache/DCache enable status.
            // SAFETY: Fixed 4-byte aligned EXTMEM registers.
            unsafe {
                let d = core::ptr::read_volatile(S2_DCACHE_CTRL_REG as *const u32);
                let i = core::ptr::read_volatile(S2_ICACHE_CTRL_REG as *const u32);
                ((d | i) & 1) != 0
            }
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-S2 ICache and DCache via ROM.
            // SAFETY: Bootloader executes from IRAM/DRAM under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_ICache();
                let _ = Cache_Disable_DCache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-S2 ICache and DCache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Invalidate_ICache_All();
                Cache_Invalidate_DCache_All();
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-S2 ICache and DCache via ROM.
            // SAFETY: MMU entries programmed prior to enable under `RomCacheLock`.
            unsafe {
                Cache_Enable_ICache(0);
                Cache_Enable_DCache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-S2 MMU entries to `INVALID=BIT(14)`.
            // SAFETY: Executed with cache disabled under `RomCacheLock`.
            unsafe {
                Cache_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Computing ESP32-S2 RTC memory CRC via ROM.
            // SAFETY: Address and length validated by caller.
            unsafe { calc_rtc_memory_crc(start_addr, crc_len) }
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32-S2 SPI flash eFuse pin config via ROM.
            // SAFETY: Pure eFuse read in Mask ROM.
            unsafe { ets_efuse_get_spiconfig() }
        }

        pub(crate) fn i2c_write_reg(block: u8, host_id: u8, reg_add: u8, data: u8) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Writing internal analog I2C register via ROM.
            // SAFETY: Parameters supplied by verified clock/PLL init table.
            unsafe {
                rom_i2c_writeReg(block, host_id, reg_add, data);
            }
        }
    }

    // DEVIATION R8-8: ESP32-S3 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "esp32s3")]
    mod imp {
        use super::legacy_data_flashchip_ptr;
        use super::read_legacy_data_chip_size;
        use super::read_legacy_data_device_id;
        use super::rtc_fast_crc_via_crc32_le;
        use super::write_hw_mmu_pages;
        use super::write_legacy_data_dummy_len_plus;
        use super::CpuId;
        use super::RomSpiflashChip;

        const S3_DCACHE_CTRL_REG: u32 = 0x600C_4000;
        const S3_ICACHE_CTRL_REG: u32 = 0x600C_4018;

        // JUSTIFICATION: ESP32-S3 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32s3.rom.ld` emitted by `build.rs`.
        extern "C" {
            fn Cache_Disable_ICache() -> u32;
            fn Cache_Enable_ICache(autoload: u32);
            fn Cache_Disable_DCache() -> u32;
            fn Cache_Enable_DCache(autoload: u32);
            fn Cache_Invalidate_ICache_All();
            fn Cache_Invalidate_DCache_All();
            fn Cache_MMU_Init();
            fn ets_efuse_get_spiconfig() -> u32;
            fn rom_i2c_writeReg(block: u8, host_id: u8, reg_add: u8, data: u8);
        }

        pub(crate) fn flash_chip_size() -> u32 {
            read_legacy_data_chip_size()
        }

        pub(crate) fn flash_device_id() -> u32 {
            read_legacy_data_device_id()
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            write_legacy_data_dummy_len_plus(spi_num, val);
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            legacy_data_flashchip_ptr()
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed EXTMEM control registers.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-S3 ICache/DCache enable status.
            // SAFETY: Fixed 4-byte aligned EXTMEM registers.
            unsafe {
                let d = core::ptr::read_volatile(S3_DCACHE_CTRL_REG as *const u32);
                let i = core::ptr::read_volatile(S3_ICACHE_CTRL_REG as *const u32);
                ((d | i) & 1) != 0
            }
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-S3 ICache and DCache via ROM.
            // SAFETY: Bootloader executes from IRAM/DRAM under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_ICache();
                let _ = Cache_Disable_DCache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-S3 ICache and DCache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Invalidate_ICache_All();
                Cache_Invalidate_DCache_All();
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-S3 ICache and DCache via ROM.
            // SAFETY: MMU entries programmed prior to enable under `RomCacheLock`.
            unsafe {
                Cache_Enable_ICache(0);
                Cache_Enable_DCache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-S3 MMU entries via ROM.
            // SAFETY: Executed with cache disabled under `RomCacheLock`.
            unsafe {
                Cache_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            rtc_fast_crc_via_crc32_le(start_addr, crc_len)
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Reading ESP32-S3 SPI flash eFuse pin config via ROM.
            // SAFETY: Pure eFuse read in Mask ROM.
            unsafe { ets_efuse_get_spiconfig() }
        }

        pub(crate) fn i2c_write_reg(block: u8, host_id: u8, reg_add: u8, data: u8) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Writing internal analog I2C register via ROM.
            // SAFETY: Parameters supplied by verified clock/PLL init table.
            unsafe {
                rom_i2c_writeReg(block, host_id, reg_add, data);
            }
        }
    }

    // DEVIATION R8-8: ESP32-C2/C3 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32c2",
        feature = "esp32c3",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            not(feature = "esp32s3"),
            not(feature = "esp32c5"),
            not(feature = "esp32c6"),
            not(feature = "esp32h2"),
            not(feature = "esp32p4"),
            target_arch = "riscv32",
            not(target_feature = "a")
        )
    ))]
    mod imp {
        use super::legacy_data_flashchip_ptr;
        use super::read_legacy_data_chip_size;
        use super::read_legacy_data_device_id;
        use super::write_hw_mmu_pages;
        use super::write_legacy_data_dummy_len_plus;
        use super::CpuId;
        use super::RomSpiflashChip;

        const C2C3_ICACHE_CTRL_REG: u32 = 0x600C_4000;

        // JUSTIFICATION: ESP32-C2/C3 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32{c2,c3}.rom.ld` emitted by `build.rs`.
        extern "C" {
            fn Cache_Disable_ICache() -> u32;
            fn Cache_Enable_ICache(autoload: u32);
            fn Cache_Invalidate_ICache_All();
            fn Cache_MMU_Init();
            fn rom_i2c_writeReg(block: u8, host_id: u8, reg_add: u8, data: u8);
        }

        pub(crate) fn flash_chip_size() -> u32 {
            read_legacy_data_chip_size()
        }

        pub(crate) fn flash_device_id() -> u32 {
            read_legacy_data_device_id()
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            write_legacy_data_dummy_len_plus(spi_num, val);
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            legacy_data_flashchip_ptr()
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed EXTMEM control register.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-C2/C3 ICache enable bit.
            // SAFETY: Fixed 4-byte aligned EXTMEM register.
            let ctrl = unsafe { core::ptr::read_volatile(C2C3_ICACHE_CTRL_REG as *const u32) };
            (ctrl & 1) != 0
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-C2/C3 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_ICache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-C2/C3 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Invalidate_ICache_All();
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-C2/C3 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Enable_ICache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-C2/C3 MMU entries via ROM.
            // SAFETY: Executed with cache disabled under `RomCacheLock`.
            unsafe {
                Cache_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            // DEVIATION R8-8: `calc_rtc_memory_crc` exists on C3 but not C2.
            // Approved by Jose Molina on 2026-12-13.
            #[cfg(not(feature = "esp32c2"))]
            {
                // JUSTIFICATION: ESP32-C3 exports `calc_rtc_memory_crc`.
                // SAFETY: Matches `esp32c3.rom.ld`.
                extern "C" {
                    fn calc_rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32;
                }
                // DEVIATION R9-1: Mask ROM FFI requires unsafe.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Computing ESP32-C3 RTC memory CRC via ROM.
                // SAFETY: Caller passes validated RTC range.
                unsafe { calc_rtc_memory_crc(start_addr, crc_len) }
            }
            // DEVIATION R8-8: ESP32-C2 lacks `calc_rtc_memory_crc` ROM symbol.
            // Approved by Jose Molina on 2026-12-13.
            #[cfg(feature = "esp32c2")]
            {
                super::rtc_fast_crc_via_crc32_le(start_addr, crc_len)
            }
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            // DEVIATION R8-8: `ets_efuse_get_spiconfig` exists on C3 but not C2.
            // Approved by Jose Molina on 2026-12-13.
            #[cfg(not(feature = "esp32c2"))]
            {
                // JUSTIFICATION: ESP32-C3 exports `ets_efuse_get_spiconfig`.
                // SAFETY: Matches `esp32c3.rom.ld`.
                extern "C" {
                    fn ets_efuse_get_spiconfig() -> u32;
                }
                // DEVIATION R9-1: Mask ROM FFI requires unsafe.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Reading ESP32-C3 SPI flash eFuse pin config.
                // SAFETY: Pure eFuse read in Mask ROM.
                unsafe { ets_efuse_get_spiconfig() }
            }
            // DEVIATION R8-8: ESP32-C2 lacks `ets_efuse_get_spiconfig`.
            // Approved by Jose Molina on 2026-12-13.
            #[cfg(feature = "esp32c2")]
            {
                0
            }
        }

        pub(crate) fn i2c_write_reg(block: u8, host_id: u8, reg_add: u8, data: u8) {
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Writing internal analog I2C register via ROM.
            // SAFETY: Parameters supplied by verified clock/PLL init table.
            unsafe {
                rom_i2c_writeReg(block, host_id, reg_add, data);
            }
        }
    }

    // DEVIATION R8-8: ESP32-C5 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "esp32c5")]
    mod imp {
        use super::legacy_data_flashchip_ptr;
        use super::read_legacy_data_chip_size;
        use super::read_legacy_data_device_id;
        use super::rtc_fast_crc_via_crc32_le;
        use super::write_hw_mmu_pages;
        use super::write_legacy_data_dummy_len_plus;
        use super::CpuId;
        use super::RomSpiflashChip;
        use super::ACTIVE_SOC;

        // JUSTIFICATION: ESP32-C5 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32c5.rom.ld` emitted by `build.rs`.
        extern "C" {
            fn Cache_Disable_Cache() -> u32;
            fn Cache_Enable_Cache(autoload: u32);
            fn Cache_Invalidate_All();
            fn Cache_MMU_Init();
        }

        pub(crate) fn flash_chip_size() -> u32 {
            read_legacy_data_chip_size()
        }

        pub(crate) fn flash_device_id() -> u32 {
            read_legacy_data_device_id()
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            write_legacy_data_dummy_len_plus(spi_num, val);
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            legacy_data_flashchip_ptr()
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed CACHE control register.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-C5 L1 cache bus shut bit (`0` = enabled).
            // SAFETY: `ACTIVE_SOC.cache_mmu_base` is a fixed 4-byte aligned register.
            let ctrl = unsafe { core::ptr::read_volatile(ACTIVE_SOC.cache_mmu_base as *const u32) };
            (ctrl & 1) == 0
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-C5 unified L1 cache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_Cache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-C5 cache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Invalidate_All();
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-C5 unified L1 cache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Enable_Cache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-C5 MMU table via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            rtc_fast_crc_via_crc32_le(start_addr, crc_len)
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            0
        }

        pub(crate) fn i2c_write_reg(_block: u8, _host_id: u8, _reg_add: u8, _data: u8) {}
    }

    // DEVIATION R8-8: ESP32-C6/H2 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(
        feature = "esp32c6",
        feature = "esp32h2",
        all(
            not(feature = "esp32"),
            not(feature = "esp32s2"),
            not(feature = "esp32s3"),
            not(feature = "esp32c2"),
            not(feature = "esp32c3"),
            not(feature = "esp32c5"),
            not(feature = "esp32p4"),
            target_arch = "riscv32",
            target_feature = "a"
        )
    ))]
    mod imp {
        use super::legacy_data_flashchip_ptr;
        use super::read_legacy_data_chip_size;
        use super::read_legacy_data_device_id;
        use super::rtc_fast_crc_via_crc32_le;
        use super::write_hw_mmu_pages;
        use super::write_legacy_data_dummy_len_plus;
        use super::CpuId;
        use super::RomSpiflashChip;
        use super::ACTIVE_SOC;

        // JUSTIFICATION: ESP32-C6/H2 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32{c6,h2}.rom.ld` emitted by `build.rs`.
        extern "C" {
            fn Cache_Disable_ICache() -> u32;
            fn Cache_Enable_ICache(autoload: u32);
            fn Cache_Invalidate_ICache_All();
            fn Cache_MMU_Init();
        }

        pub(crate) fn flash_chip_size() -> u32 {
            read_legacy_data_chip_size()
        }

        pub(crate) fn flash_device_id() -> u32 {
            read_legacy_data_device_id()
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            write_legacy_data_dummy_len_plus(spi_num, val);
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            legacy_data_flashchip_ptr()
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed CACHE control register.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-C6/H2 ICache bus shut bit (`0` = enabled).
            // SAFETY: `ACTIVE_SOC.cache_mmu_base` is a fixed 4-byte aligned register.
            let ctrl = unsafe { core::ptr::read_volatile(ACTIVE_SOC.cache_mmu_base as *const u32) };
            (ctrl & 1) == 0
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-C6/H2 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_ICache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-C6/H2 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Invalidate_ICache_All();
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-C6/H2 ICache via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_Enable_ICache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-C6/H2 MMU table via ROM.
            // SAFETY: Executed under `RomCacheLock`.
            unsafe {
                Cache_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            rtc_fast_crc_via_crc32_le(start_addr, crc_len)
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            0
        }

        pub(crate) fn i2c_write_reg(_block: u8, _host_id: u8, _reg_add: u8, _data: u8) {}
    }

    // DEVIATION R8-8: ESP32-P4 Mask ROM backend requires chip cfg gate.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "esp32p4")]
    mod imp {
        use super::super::ESP32P4_CACHE_MAP_MASK;
        use super::legacy_data_flashchip_ptr;
        use super::read_legacy_data_chip_size;
        use super::read_legacy_data_device_id;
        use super::rtc_fast_crc_via_crc32_le;
        use super::write_hw_mmu_pages;
        use super::write_legacy_data_dummy_len_plus;
        use super::CpuId;
        use super::RomSpiflashChip;
        use super::ACTIVE_SOC;

        // JUSTIFICATION: ESP32-P4 Mask ROM symbols require extern "C" FFI.
        // SAFETY: Addresses match `esp32p4.rom.ld` emitted by `build.rs`.
        extern "C" {
            fn Cache_Invalidate_All(map: u32) -> i32;
            fn Cache_Disable_L1_CORE0_ICache() -> u32;
            fn Cache_Enable_L1_CORE0_ICache(autoload: u32);
            fn Cache_Disable_L1_DCache() -> u32;
            fn Cache_Enable_L1_DCache(autoload: u32);
            fn Cache_Disable_L2_Cache() -> u32;
            fn Cache_Enable_L2_Cache(autoload: u32);
            fn Cache_FLASH_MMU_Init();
        }

        pub(crate) fn flash_chip_size() -> u32 {
            read_legacy_data_chip_size()
        }

        pub(crate) fn flash_device_id() -> u32 {
            read_legacy_data_device_id()
        }

        pub(crate) fn flash_set_dummy_len_plus(spi_num: usize, val: u8) {
            write_legacy_data_dummy_len_plus(spi_num, val);
        }

        pub(crate) fn flash_chip_ptr() -> *mut RomSpiflashChip {
            legacy_data_flashchip_ptr()
        }

        pub(crate) fn cache_enabled(cpu: CpuId) -> bool {
            if !matches!(cpu, CpuId::Pro) {
                return false;
            }
            // DEVIATION R9-1: Volatile MMIO read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to fixed P4 CACHE control register.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Checking ESP32-P4 L1 cache bus shut bit (`0` = enabled).
            // SAFETY: `ACTIVE_SOC.cache_mmu_base` is a fixed 4-byte aligned register.
            let ctrl = unsafe { core::ptr::read_volatile(ACTIVE_SOC.cache_mmu_base as *const u32) };
            (ctrl & 1) == 0
        }

        pub(crate) fn cache_disable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Disabling ESP32-P4 L1 I/D and L2 caches via ROM.
            // SAFETY: Bootloader runs from HP SRAM under `RomCacheLock`.
            unsafe {
                let _ = Cache_Disable_L1_CORE0_ICache();
                let _ = Cache_Disable_L1_DCache();
                let _ = Cache_Disable_L2_Cache();
            }
        }

        pub(crate) fn cache_flush(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Invalidating ESP32-P4 L1 I/D and L2 caches via ROM.
            // SAFETY: Executed under `RomCacheLock` with the valid `<esp32p4/rom/cache.h>` cache map bitmask.
            unsafe {
                // Return value (`0` = ok, `1` = invalid map) is unused because `ESP32P4_CACHE_MAP_MASK` is a valid constant bitmask.
                let _ = Cache_Invalidate_All(ESP32P4_CACHE_MAP_MASK);
            }
        }

        pub(crate) fn cache_enable(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Enabling ESP32-P4 L2 and L1 I/D caches via ROM.
            // SAFETY: MMU entries programmed prior to enable under `RomCacheLock`.
            unsafe {
                Cache_Enable_L2_Cache(0);
                Cache_Enable_L1_DCache(0);
                Cache_Enable_L1_CORE0_ICache(0);
            }
        }

        pub(crate) fn mmu_reset(cpu: CpuId) {
            if !matches!(cpu, CpuId::Pro) {
                return;
            }
            // DEVIATION R9-1: Mask ROM FFI requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Resetting ESP32-P4 Flash MMU via `Cache_FLASH_MMU_Init`.
            // SAFETY: Executed with cache disabled under `RomCacheLock`.
            unsafe {
                Cache_FLASH_MMU_Init();
            }
        }

        pub(crate) fn mmu_map(_cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            write_hw_mmu_pages(vaddr, paddr, page_count)
        }

        pub(crate) fn rtc_memory_crc(start_addr: u32, crc_len: u32) -> u32 {
            rtc_fast_crc_via_crc32_le(start_addr, crc_len)
        }

        pub(crate) fn efuse_get_spiconfig() -> u32 {
            0
        }

        pub(crate) fn i2c_write_reg(_block: u8, _host_id: u8, _reg_add: u8, _data: u8) {}
    }

    pub(super) use imp::cache_disable;
    pub(super) use imp::cache_enable;
    pub(super) use imp::cache_enabled;
    pub(super) use imp::cache_flush;
    pub(super) use imp::efuse_get_spiconfig;
    pub(super) use imp::flash_chip_ptr;
    pub(super) use imp::flash_chip_size;
    pub(super) use imp::flash_device_id;
    pub(super) use imp::flash_set_dummy_len_plus;
    pub(super) use imp::i2c_write_reg;
    pub(super) use imp::mmu_map;
    pub(super) use imp::mmu_reset;
    pub(super) use imp::rtc_memory_crc;
}

/// Exclusive lock over ESP32 flash cache control MMIO and Mask ROM cache
/// routines, shared between [`RomFlash`] and [`RomCache`].
///
/// The 2nd-stage bootloader runs single-core on PRO CPU with interrupts masked
/// and APP CPU held in reset; `ROM_CACHE_BUSY` plus `compiler_fence` enforces
/// non-reentrant exclusivity across both hardware tokens.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
struct RomCacheLock;

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomCacheLock {
    fn try_acquire() -> Option<Self> {
        if crate::soc::claim_singleton(&ROM_CACHE_BUSY) {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            Some(Self)
        } else {
            None
        }
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Drop for RomCacheLock {
    fn drop(&mut self) {
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        ROM_CACHE_BUSY.store(false, Ordering::Release);
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_flash_chip_size() -> u32 {
    rom_chip::flash_chip_size()
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn spi_ext2_is_busy() -> bool {
    let fsm_off: u32 = if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
        0xF8
    } else {
        0x54
    };
    // JUSTIFICATION: Polling SPI1/SPI0 state-machine idle bits replaces
    // unbounded Mask ROM `esp_rom_spiflash_wait_idle`.
    // SAFETY: `spi1_base + fsm_off` is a valid 4-byte aligned SPI peripheral
    // MMIO register (`EXT2` on ESP32, `FSM` on S2..P4).
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to SPI1 MMIO status register.
    // Approved by Jose Molina on 2026-12-13.
    let spi1 = unsafe {
        core::ptr::read_volatile((crate::soc::ACTIVE_SOC.spi1_base + fsm_off) as *const u32)
    };
    // JUSTIFICATION: Polling SPI0 state-machine idle status.
    // SAFETY: `spi0_base + fsm_off` is a valid 4-byte aligned SPI peripheral
    // MMIO register.
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to SPI0 MMIO status register.
    // Approved by Jose Molina on 2026-12-13.
    let spi0 = unsafe {
        core::ptr::read_volatile((crate::soc::ACTIVE_SOC.spi0_base + fsm_off) as *const u32)
    };
    ((spi1 | spi0) & SPI_EXT2_ST_MASK) != 0
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn read_flash_rdsr(err: FlashError) -> Result<u32, FlashError> {
    let mut status = 0x01_u32;
    // JUSTIFICATION: Mask ROM read user command queries RDSR (0x05) to
    // inspect the NOR flash WIP bit.
    // SAFETY: Pointer to local stack variable `status` is valid for
    // 32-bit write by Mask ROM.
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    let cmd_res = unsafe { esp_rom_spiflash_read_user_cmd(&mut status, 0x05) };
    if cmd_res != 0 {
        return Err(err);
    }
    Ok(status)
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn wait_flash_wip_clear(err: FlashError) -> Result<(), FlashError> {
    poll_flash_idle_and_wip(
        err,
        spi_ext2_is_busy,
        || read_flash_rdsr(err),
        |us| {
            // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires
            // unsafe. Approved by Jose Molina on 2026-12-12.
            // JUSTIFICATION: CPU spin-delay paces SPI RDSR polling; it does
            // not feed the watchdog (explicit `rtc_wdt_feed` handles WDT).
            // SAFETY: Mask ROM `ets_delay_us` accepts any `u32` delay.
            unsafe {
                ets_delay_us(us);
            }
        },
        || {
            // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires
            // unsafe. Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Long flash erase/write polls must periodically
            // feed the active SoC's WDT while `RomFlash` owns the SPI1 bus.
            // SAFETY: Single-core boot CPU with interrupts masked and secondary
            // core held in reset; caller is blocked inside `FlashIo` so no other
            // `TargetWdtMmio` RMW or `WDTWPROTECT` sequence is active.
            let mut wdt = unsafe { crate::soc::TargetWdtMmio::steal() };
            rtc_wdt_feed(&mut wdt);
        },
    )
}

/// Xtensa Mask ROM SPI flash singleton driver (`!Send + !Sync`).
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct RomFlash {
    _not_send_sync: PhantomData<*mut ()>,
    write_floor: u32,
    decrypt_state: FlashDecryptState,
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomFlash {
    /// Claims exclusive ownership of the Mask ROM SPI flash singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&ROM_FLASH_TAKEN) {
            Some(Self {
                _not_send_sync: PhantomData,
                write_floor: min_writable_flash_offset(
                    crate::config::ACTIVE_BOOT_CONFIG.part_offset,
                ),
                decrypt_state: FlashDecryptState::PlaintextSpi1,
            })
        } else {
            None
        }
    }

    /// Reads flash bytes while statically borrowing exclusive [`RomCache`]
    /// access alongside the atomic cache lock.
    pub fn read_with_cache(
        &mut self,
        _cache: &mut RomCache,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), FlashError> {
        self.read(offset, buf)
    }

    /// Programs flash bytes while statically borrowing exclusive [`RomCache`]
    /// access alongside the atomic cache lock.
    pub fn write_with_cache(
        &mut self,
        _cache: &mut RomCache,
        offset: u32,
        data: &[u8],
    ) -> Result<(), FlashError> {
        self.write(offset, data)
    }

    /// Erases a 4 KiB flash sector while statically borrowing exclusive
    /// [`RomCache`] access alongside the atomic cache lock.
    pub fn erase_sector_with_cache(
        &mut self,
        _cache: &mut RomCache,
        sector: u32,
    ) -> Result<(), FlashError> {
        self.erase_sector(sector)
    }
}

/// Mask ROM flash-cache primitives bound to an active [`RomCacheLock`].
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
struct RomFlashCacheOps {
    _lock: RomCacheLock,
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomFlashCacheOps {
    fn try_new() -> Option<Self> {
        Some(Self {
            _lock: RomCacheLock::try_acquire()?,
        })
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl FlashCacheOps for RomFlashCacheOps {
    fn cache_read_enabled(&mut self, cpu: CpuId) -> bool {
        rom_chip::cache_enabled(cpu)
    }

    fn cache_read_disable(&mut self, cpu: CpuId) {
        rom_chip::cache_disable(cpu);
    }

    fn cache_flush(&mut self, cpu: CpuId) {
        rom_chip::cache_flush(cpu);
    }

    fn cache_read_enable(&mut self, cpu: CpuId) {
        rom_chip::cache_enable(cpu);
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl CacheControl for RomFlashCacheOps {
    fn disable_and_flush(&mut self) {
        self.cache_read_disable(CpuId::Pro);
        if crate::soc::ACTIVE_SOC.is_dual_core {
            self.cache_read_disable(CpuId::App);
        }
        self.cache_flush(CpuId::Pro);
        if crate::soc::ACTIVE_SOC.is_dual_core {
            self.cache_flush(CpuId::App);
        }
    }

    fn mmu_init(&mut self, cpu: CpuId) {
        rom_chip::mmu_reset(cpu);
    }

    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
        let chip_size = rom_flash_chip_size();
        if validate_rom_mmu_map_pages(cpu.as_u32(), vaddr, paddr, page_count, chip_size).is_err() {
            return false;
        }
        rom_chip::mmu_map(cpu, vaddr, paddr, page_count)
    }

    fn flush_cache(&mut self, cpu: CpuId) {
        self.cache_flush(cpu);
    }

    fn enable_cache(&mut self, cpu: CpuId) {
        self.cache_read_enable(cpu);
    }

    fn flush_uart0(&mut self) {
        // DEVIATION R9-1: Bare-metal Mask ROM FFI requires unsafe.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Drain UART0 TX FIFO before cache reconfiguration.
        // SAFETY: UART0 is initialized by ROM before stage-2 execution.
        let _ = unsafe { uart_tx_flush(0) };
    }

    fn delay_us(&mut self, us: u32) {
        rom_ets_delay_us(us);
    }
}

/// Checks whether the flash device is confirmed idle after a failed SPI1 ROM
/// call, returning the safe cache-restore policy.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn restore_policy_after_error(err: FlashError) -> FlashCacheRestorePolicy {
    if wait_flash_wip_clear(err).is_ok() {
        FlashCacheRestorePolicy::Restore
    } else {
        FlashCacheRestorePolicy::KeepDisabled
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_read_chunk(
    offset: u32,
    chunk_len: usize,
    bounce: &mut AlignedBounce64,
    out: &mut [u8],
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let aligned_addr = offset & !3;
    let misalign = (offset & 3) as usize;
    let flash_read_len_usize = (misalign + chunk_len + 3) & !3;
    let Ok(flash_read_len) = i32::try_from(flash_read_len_usize) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI flash I/O requires raw aligned buffer FFI.
    // SAFETY: `bounce.bytes` is 4-byte aligned, `flash_read_len <= 64`, and
    // span was validated.
    let res = unsafe {
        esp_rom_spiflash_read(
            aligned_addr,
            bounce.bytes.as_mut_ptr() as *mut u32,
            flash_read_len,
        )
    };
    if res != 0 {
        let policy = restore_policy_after_error(FlashError::ReadFailed);
        return (Err(FlashError::ReadFailed), policy);
    }
    let Some(src) = bounce.bytes.get(misalign..misalign + chunk_len) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    out.copy_from_slice(src);
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 flash read; caller must suspend the flash cache.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_read(
    mut offset: u32,
    mut buf: &mut [u8],
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_read_bounds(offset, buf.len(), chip_size) {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if buf.is_empty() {
        return (Ok(()), FlashCacheRestorePolicy::Restore);
    }
    if wait_flash_wip_clear(FlashError::ReadFailed).is_err() {
        return (
            Err(FlashError::ReadFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    let mut bounce = AlignedBounce64::new();
    while !buf.is_empty() {
        let misalign = (offset & 3) as usize;
        let chunk_len = buf.len().min(64 - misalign);
        let Some((head, tail)) = buf.split_at_mut_checked(chunk_len) else {
            return (
                Err(FlashError::OutOfBounds),
                FlashCacheRestorePolicy::Restore,
            );
        };
        let (res, policy) = rom_spi1_read_chunk(offset, chunk_len, &mut bounce, head);
        if res.is_err() {
            return (res, policy);
        }
        buf = tail;
        if !buf.is_empty() {
            let Some(next_offset) = offset.checked_add(chunk_len as u32) else {
                return (
                    Err(FlashError::OutOfBounds),
                    FlashCacheRestorePolicy::Restore,
                );
            };
            offset = next_offset;
        }
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_write_chunk(
    offset: u32,
    head: &[u8],
    bounce: &mut AlignedBounce64,
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let Ok(chunk_len_i32) = i32::try_from(head.len()) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    let Some(dst) = bounce.bytes.get_mut(..head.len()) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    dst.copy_from_slice(head);
    if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
        return (
            Err(FlashError::WriteFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI flash I/O requires raw aligned buffer FFI.
    // SAFETY: `bounce.bytes` is 4-byte aligned, `chunk_len % 4 == 0`, and span
    // was validated.
    let res = unsafe {
        esp_rom_spiflash_write(offset, bounce.bytes.as_ptr() as *const u32, chunk_len_i32)
    };
    if res != 0 {
        let policy = restore_policy_after_error(FlashError::WriteFailed);
        return (Err(FlashError::WriteFailed), policy);
    }
    if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
        return (
            Err(FlashError::WriteFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 flash program with an explicit minimum floor;
/// caller must suspend the flash cache.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_write_with_floor(
    mut offset: u32,
    mut data: &[u8],
    min_floor: u32,
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) =
        validate_rom_write_bounds_with_floor(offset, data.len(), chip_size, min_floor, 3)
    {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if data.is_empty() {
        return (Ok(()), FlashCacheRestorePolicy::Restore);
    }
    let mut bounce = AlignedBounce64::new();
    while !data.is_empty() {
        let chunk_len = next_program_chunk_len(offset, data.len());
        let Some((head, tail)) = data.split_at_checked(chunk_len) else {
            return (
                Err(FlashError::OutOfBounds),
                FlashCacheRestorePolicy::Restore,
            );
        };
        let (res, policy) = rom_spi1_write_chunk(offset, head, &mut bounce);
        if res.is_err() {
            return (res, policy);
        }
        data = tail;
        if !data.is_empty() {
            let Some(next_offset) = offset.checked_add(chunk_len as u32) else {
                return (
                    Err(FlashError::OutOfBounds),
                    FlashCacheRestorePolicy::Restore,
                );
            };
            offset = next_offset;
        }
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 flash program; caller must suspend the flash cache.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_write(offset: u32, data: &[u8]) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    rom_spi1_write_with_floor(offset, data, MIN_WRITABLE_FLASH_OFFSET)
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_write_encrypted_chunk(
    offset: u32,
    head: &[u8],
    bounce: &mut AlignedBounce64,
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let Ok(chunk_len_i32) = i32::try_from(head.len()) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    let Some(dst) = bounce.bytes.get_mut(..head.len()) else {
        return (
            Err(FlashError::OutOfBounds),
            FlashCacheRestorePolicy::Restore,
        );
    };
    dst.copy_from_slice(head);
    if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
        return (
            Err(FlashError::WriteFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI flash I/O requires raw aligned buffer FFI.
    // SAFETY: `bounce.bytes` is 4-byte aligned, `offset` and `chunk_len` are
    // 16-byte aligned.
    let res = unsafe {
        esp_rom_spiflash_write_encrypted(offset, bounce.bytes.as_ptr() as *const u32, chunk_len_i32)
    };
    if res != 0 {
        let policy = restore_policy_after_error(FlashError::WriteFailed);
        return (Err(FlashError::WriteFailed), policy);
    }
    if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
        return (
            Err(FlashError::WriteFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 encrypted flash write; caller must suspend cache.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_write_encrypted(
    mut offset: u32,
    mut data: &[u8],
    min_offset: u32,
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_encrypted_write_bounds(offset, data.len(), chip_size, min_offset)
    {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if data.is_empty() {
        return (Ok(()), FlashCacheRestorePolicy::Restore);
    }
    let mut bounce = AlignedBounce64::new();
    while !data.is_empty() {
        let chunk_len = if data.len() >= 32 {
            32
        } else {
            FLASH_ENCRYPT_BLOCK_SIZE
        };
        let Some((head, tail)) = data.split_at_checked(chunk_len) else {
            return (
                Err(FlashError::OutOfBounds),
                FlashCacheRestorePolicy::Restore,
            );
        };
        let (res, policy) = rom_spi1_write_encrypted_chunk(offset, head, &mut bounce);
        if res.is_err() {
            return (res, policy);
        }
        data = tail;
        if !data.is_empty() {
            let Some(next_offset) = offset.checked_add(chunk_len as u32) else {
                return (
                    Err(FlashError::OutOfBounds),
                    FlashCacheRestorePolicy::Restore,
                );
            };
            offset = next_offset;
        }
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 sector erase; caller must suspend the flash cache.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn rom_spi1_erase_sector_with_floor(
    sector: u32,
    min_sector: u32,
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_erase_sector_with_floor(sector, chip_size, min_sector) {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if wait_flash_wip_clear(FlashError::EraseFailed).is_err() {
        return (
            Err(FlashError::EraseFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    // JUSTIFICATION: Calling Mask ROM SPI flash erase function for
    // sector erasure.
    // SAFETY: `sector` was validated against protected sectors and
    // `g_rom_flashchip.chip_size`.
    // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    let res = unsafe { esp_rom_spiflash_erase_sector(sector) };
    if res != 0 {
        let policy = restore_policy_after_error(FlashError::EraseFailed);
        return (Err(FlashError::EraseFailed), policy);
    }
    if wait_flash_wip_clear(FlashError::EraseFailed).is_err() {
        return (
            Err(FlashError::EraseFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl FlashIo for RomFlash {
    fn capacity_bytes(&self) -> u32 {
        rom_flash_chip_size()
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::ReadFailed);
        };
        match self.decrypt_state {
            FlashDecryptState::PlaintextSpi1 => {
                with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_read(offset, buf))
            }
            FlashDecryptState::HardwareMmapDecrypt => {
                // DEVIATION R8-8: Hardware mmap flash decryption is gated on
                // `profile-flash-enc`; non-encrypted builds fail closed via
                // eFuse compatibility check before reaching this arm.
                // Approved by Jose Molina on 2026-12-13.
                #[cfg(feature = "profile-flash-enc")]
                {
                    let mut scratch = crate::flash_mmap::BootMmapScratch::new();
                    scratch.read_decrypted(&mut cache_ops, offset, buf)
                }
                // DEVIATION R8-8: Non-flash-enc builds fail closed on
                // hardware mmap decryption. Approved by Jose Molina on
                // 2026-12-13.
                #[cfg(not(feature = "profile-flash-enc"))]
                {
                    Err(FlashError::ReadFailed)
                }
            }
        }
    }

    fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::ReadFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_read(offset, buf))
    }

    fn set_hardware_decryption_active(&mut self, state: FlashDecryptState) {
        self.decrypt_state = state;
    }

    fn set_write_floor(&mut self, floor: u32) {
        self.write_floor = floor.max(MIN_WRITABLE_FLASH_OFFSET);
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let chip_size = rom_flash_chip_size();
        validate_rom_write_bounds_with_floor(offset, data.len(), chip_size, self.write_floor, 3)?;
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_write(offset, data))
    }

    fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let chip_size = rom_flash_chip_size();
        let floor = crate::soc::ACTIVE_SOC.bootloader_flash_offset;
        validate_rom_write_bounds_with_floor(offset, data.len(), chip_size, floor, 3)?;
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            rom_spi1_write_with_floor(offset, data, floor)
        })
    }

    fn write_secboot_v1_digest_sector0(&mut self, data: &[u8; 192]) -> Result<(), FlashError> {
        let chip_size = rom_flash_chip_size();
        crate::soc::ensure(chip_size >= FLASH_SECTOR_SIZE_U32, FlashError::OutOfBounds)?;
        crate::soc::ensure(data.len() == 192, FlashError::UnalignedLength)?;
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            let (erase_res, policy) = rom_spi1_erase_sector_with_floor(0, 0);
            if let Err(err) = erase_res {
                return (Err(err), policy);
            }
            rom_spi1_write_with_floor(0, data, 0)
        })
    }

    fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        let floor = self.write_floor;
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            rom_spi1_write_encrypted(offset, data, floor)
        })
    }

    fn write_encrypted_boot_region(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        let floor = crate::soc::ACTIVE_SOC.bootloader_flash_offset;
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            rom_spi1_write_encrypted(offset, data, floor)
        })
    }

    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::EraseFailed);
        };
        let min_sector = self.write_floor / FLASH_SECTOR_SIZE_U32;
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            rom_spi1_erase_sector_with_floor(sector, min_sector)
        })
    }

    fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::EraseFailed);
        };
        let min_sector = crate::soc::ACTIVE_SOC.bootloader_flash_offset / FLASH_SECTOR_SIZE_U32;
        with_flash_cache_suspended_checked(&mut cache_ops, |_| {
            rom_spi1_erase_sector_with_floor(sector, min_sector)
        })
    }
}

/// Hardware eFuse controller supporting all 9 ESP32-family `SoCs`.
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct RomEfuse;

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomEfuse {
    /// Creates a new [`RomEfuse`] controller handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn read_reg(offset: u32) -> u32 {
        let addr = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family).base + offset;
        // DEVIATION R9-1: Volatile eFuse MMIO read requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to fixed eFuse register address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading hardware eFuse status/data register.
        // SAFETY: `addr` is a verified 4-byte aligned register in `EFUSE_BASE`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_reg(offset: u32, val: u32) {
        let addr = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family).base + offset;
        // DEVIATION R9-1: Volatile eFuse MMIO write requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to fixed eFuse register address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Writing hardware eFuse program/command register.
        // SAFETY: `addr` is a verified 4-byte aligned register in `EFUSE_BASE`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }

    fn wait_cmd_clear(cmd_off: u32, bit: u32, err: FlashError) -> Result<(), FlashError> {
        const EFUSE_POLL_MAX: u32 = 1_000_000;
        let mut cleared = false;
        for _ in 0..EFUSE_POLL_MAX {
            if (Self::read_reg(cmd_off) & bit) == 0 {
                cleared = true;
                break;
            }
        }
        crate::soc::ensure(cleared, err)?;
        crate::soc::ensure((Self::read_reg(cmd_off) & bit) == 0, err)?;
        Ok(())
    }

    fn trigger_program_and_refresh(blk_num: u32) -> Result<(), FlashError> {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        crate::soc::ensure(layout.cmd_off > 0, FlashError::WriteFailed)?;
        crate::soc::ensure(layout.conf_off > 0, FlashError::WriteFailed)?;
        let cmd = if layout.blk_num_mask == 0 {
            EFUSE_PGM_CMD_BIT
        } else {
            EFUSE_PGM_CMD_BIT | ((blk_num & layout.blk_num_mask) << 2)
        };
        Self::write_reg(layout.conf_off, EFUSE_WRITE_OP_CODE);
        Self::write_reg(layout.cmd_off, cmd);
        Self::wait_cmd_clear(layout.cmd_off, EFUSE_PGM_CMD_BIT, FlashError::WriteFailed)?;
        Self::write_reg(layout.conf_off, EFUSE_READ_OP_CODE);
        Self::write_reg(layout.cmd_off, EFUSE_READ_CMD_BIT);
        Self::wait_cmd_clear(layout.cmd_off, EFUSE_READ_CMD_BIT, FlashError::ReadFailed)
    }

    fn burn_esp32_block_words(wdata_off: u32, words: &[u32]) -> Result<(), FlashError> {
        crate::soc::ensure(
            matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32),
            FlashError::WriteFailed,
        )?;
        crate::soc::ensure(!words.is_empty(), FlashError::WriteFailed)?;
        validate_esp32_wdata_bank(wdata_off, words.len())?;
        burn_esp32_efuse_block_words_with(wdata_off, words, Self::write_reg, || {
            Self::trigger_program_and_refresh(0)
        })
    }

    fn burn_esp32_single_word(
        wdata_off: u32,
        num_words: usize,
        word_idx: usize,
        value: u32,
    ) -> Result<(), FlashError> {
        crate::soc::ensure(num_words <= 8, FlashError::WriteFailed)?;
        validate_esp32_wdata_bank(wdata_off, num_words)?;
        crate::soc::ensure(word_idx < num_words, FlashError::WriteFailed)?;
        let mut buf = [0u32; 8];
        if let Some(slot) = buf.get_mut(word_idx) {
            *slot = value;
        }
        let slice = buf.get(..num_words).ok_or(FlashError::WriteFailed)?;
        Self::burn_esp32_block_words(wdata_off, slice)
    }

    fn program_gen2_block(blk_num: u32, data_32b: &[u8; 32]) -> Result<(), FlashError> {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        let words = pack_gen2_efuse_program_words(blk_num, layout.blk_num_mask, data_32b)?;
        crate::soc::ensure(layout.cmd_off > 0, FlashError::WriteFailed)?;
        crate::soc::ensure(layout.conf_off > 0, FlashError::WriteFailed)?;
        for (idx, &val) in words.iter().enumerate() {
            Self::write_reg((idx as u32) * 4, val);
        }
        Self::trigger_program_and_refresh(blk_num)
    }

    fn program_gen2_blk0_word(rdata_off: u32, value: u32) -> Result<(), FlashError> {
        crate::soc::ensure(rdata_off >= 0x2C, FlashError::WriteFailed)?;
        let word_idx = ((rdata_off - 0x2C) / 4) as usize;
        crate::soc::ensure(word_idx < 8, FlashError::WriteFailed)?;
        let mut data = [0u8; 32];
        if let Some(slot) = data.get_mut(word_idx * 4..word_idx * 4 + 4) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        Self::program_gen2_block(0, &data)
    }

    fn read_key_purpose(key_idx: u8) -> u32 {
        let Some((off, mask, shift)) =
            key_purpose_field_for_soc(crate::soc::ACTIVE_SOC.family, key_idx)
        else {
            return 0;
        };
        (Self::read_reg(off) >> shift) & mask
    }

    fn read_key_block_bytes(rdata_off: u32, out: &mut [u8; 32]) {
        for (idx, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let word = Self::read_reg(rdata_off + (idx as u32) * 4);
            *chunk = word.to_le_bytes();
        }
    }

    fn encode_esp32_blk2_key(key: &[u8; 32]) -> Result<[u8; 32], FlashError> {
        let coding_scheme = Self::read_reg(0x18) & 0x3;
        crate::soc::ensure(coding_scheme <= 1, FlashError::WriteFailed)?;
        if coding_scheme == 1 {
            let mut key24 = [0u8; 24];
            key24.copy_from_slice(key.get(..24).ok_or(FlashError::WriteFailed)?);
            let mut encoded = [0u8; 32];
            crate::efuse_ecc::encode_efuse_esp32_3_4(&key24, &mut encoded)
                .map_err(|_| FlashError::WriteFailed)?;
            crate::soc::ensure(encoded.len() == 32, FlashError::WriteFailed)?;
            Ok(encoded)
        } else {
            crate::soc::ensure(key.len() == 32, FlashError::WriteFailed)?;
            Ok(*key)
        }
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl EfuseControl for RomEfuse {
    fn read_flash_crypt_cnt(&mut self) -> u8 {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        let word = Self::read_reg(layout.crypt_cnt_off);
        ((word >> layout.crypt_cnt_shift) & layout.crypt_cnt_mask) as u8
    }

    fn read_flash_crypt_config(&mut self) -> u8 {
        if !matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            return EFUSE_FLASH_CRYPT_CONFIG_MAX;
        }
        let rdata5 = Self::read_reg(0x14);
        ((rdata5 & EFUSE_RD_FLASH_CRYPT_CONFIG_MASK) >> EFUSE_RD_FLASH_CRYPT_CONFIG_SHIFT) as u8
    }

    fn burn_flash_crypt_config(&mut self, config: u8) -> Result<(), FlashError> {
        crate::soc::ensure(
            config <= EFUSE_FLASH_CRYPT_CONFIG_MAX,
            FlashError::WriteFailed,
        )?;
        if !matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            return Ok(());
        }
        let masked = u32::from(config & EFUSE_FLASH_CRYPT_CONFIG_MAX);
        crate::soc::ensure(
            masked <= u32::from(EFUSE_FLASH_CRYPT_CONFIG_MAX),
            FlashError::WriteFailed,
        )?;
        if masked == 0 {
            return Ok(());
        }
        Self::burn_esp32_single_word(0x1C, 7, 5, masked << EFUSE_RD_FLASH_CRYPT_CONFIG_SHIFT)
    }

    fn burn_flash_crypt_cnt_bit(&mut self, bit_mask: u8) -> Result<(), FlashError> {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        let masked = u32::from(bit_mask) & layout.crypt_cnt_mask;
        crate::soc::ensure(layout.crypt_cnt_mask != 0, FlashError::WriteFailed)?;
        crate::soc::ensure(masked <= layout.crypt_cnt_mask, FlashError::WriteFailed)?;
        if masked == 0 {
            return Ok(());
        }
        let shifted = masked << layout.crypt_cnt_shift;
        if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            Self::burn_esp32_single_word(0x1C, 7, 0, shifted)
        } else {
            Self::program_gen2_blk0_word(layout.crypt_cnt_off, shifted)
        }
    }

    fn read_secure_boot_mode(&mut self) -> SecureBootMode {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        let word = Self::read_reg(layout.secure_boot_en_off);
        if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            decode_secure_boot_mode(word)
        } else if (word & layout.secure_boot_en_bit) != 0 {
            SecureBootMode::V2
        } else {
            SecureBootMode::Disabled
        }
    }

    fn read_secure_boot_key_digest(&mut self, out: &mut [u8; 32]) {
        if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            Self::read_key_block_bytes(0x58, out);
            return;
        }
        let slots = self.read_secure_boot_v2_slots();
        for slot in &slots {
            if slot.active && !slot.revoked {
                *out = slot.digest;
                return;
            }
        }
        *out = slots[0].digest;
    }

    fn is_secure_boot_v1_key_burned(&self) -> bool {
        if !matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            return false;
        }
        const EFUSE_RD_DIS_BLK2: u32 = 1 << 17;
        if (Self::read_reg(0x00) & EFUSE_RD_DIS_BLK2) != 0 {
            return true;
        }
        for idx in 0..8u32 {
            if Self::read_reg(0x58 + idx * 4) != 0 {
                return true;
            }
        }
        false
    }

    fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
        crate::soc::ensure(
            matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32),
            FlashError::ReadFailed,
        )?;
        crate::soc::ensure(out.len() == 32, FlashError::ReadFailed)?;
        Self::read_key_block_bytes(0x58, out);
        Ok(())
    }

    fn burn_secure_boot_v1_key(&mut self, key: &[u8; 32]) -> Result<(), FlashError> {
        crate::soc::ensure(
            matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32),
            FlashError::WriteFailed,
        )?;
        let encoded = Self::encode_esp32_blk2_key(key)?;
        let mut words = [0u32; 8];
        for (dst, chunk) in words.iter_mut().zip(encoded.as_chunks::<4>().0.iter()) {
            *dst = u32::from_le_bytes(*chunk);
        }
        crate::soc::ensure(words.len() == 8, FlashError::WriteFailed)?;
        Self::burn_esp32_block_words(0xB8, &words)
    }

    fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
        const EFUSE_WR_DIS_BLK2: u32 = 1 << 8;
        const EFUSE_RD_DIS_BLK2: u32 = 1 << 17;
        crate::soc::ensure(
            matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32),
            FlashError::WriteFailed,
        )?;
        Self::burn_esp32_single_word(0x1C, 7, 0, EFUSE_WR_DIS_BLK2 | EFUSE_RD_DIS_BLK2)?;
        crate::soc::ensure(EFUSE_RD_ABS_DONE_0_BIT != 0, FlashError::WriteFailed)?;
        Self::burn_esp32_single_word(0x1C, 7, 6, EFUSE_RD_ABS_DONE_0_BIT)
    }

    fn read_secure_boot_v2_slots(&self) -> [SecureBootDigestSlot; 3] {
        let empty = SecureBootDigestSlot {
            digest: [0u8; 32],
            active: false,
            revoked: false,
        };
        let mut slots = [empty; 3];
        let family = crate::soc::ACTIVE_SOC.family;
        let layout = efuse_layout_for_soc(family);
        if matches!(family, crate::soc::SocFamily::Esp32) {
            let mut dig = [0u8; 32];
            Self::read_key_block_bytes(0x58, &mut dig);
            slots[0] = SecureBootDigestSlot {
                digest: dig,
                active: dig != [0u8; 32],
                revoked: false,
            };
            return slots;
        }
        if matches!(family, crate::soc::SocFamily::Esp32C2) {
            let mut dig = [0u8; 32];
            for idx in 0..4usize {
                let word = Self::read_reg(layout.key0_rdata_off + 16 + (idx as u32) * 4);
                if let Some(dst) = dig.get_mut(idx * 4..idx * 4 + 4) {
                    dst.copy_from_slice(&word.to_le_bytes());
                }
            }
            slots[0] = SecureBootDigestSlot {
                digest: dig,
                active: dig != [0u8; 32],
                revoked: false,
            };
            return slots;
        }
        let revoke_bits = (Self::read_reg(layout.revoke_off) >> layout.revoke_shift) & 0x7;
        for (idx, slot) in slots.iter_mut().enumerate() {
            slot.revoked = (revoke_bits & (1u32 << idx)) != 0;
        }
        for key_idx in 0..6u8 {
            let purpose = Self::read_key_purpose(key_idx);
            let slot_idx = match purpose {
                9 => 0usize,
                10 => 1usize,
                11 => 2usize,
                _ => continue,
            };
            let mut dig = [0u8; 32];
            Self::read_key_block_bytes(layout.key0_rdata_off + u32::from(key_idx) * 0x20, &mut dig);
            if let Some(slot) = slots.get_mut(slot_idx) {
                slot.digest = dig;
                slot.active = dig != [0u8; 32];
            }
        }
        slots
    }

    fn revoke_secure_boot_v2_slot(
        &mut self,
        slot_idx: u8,
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        crate::soc::ensure(slot_idx < 3, crate::efuse_ecc::EfuseError::InvalidInput)?;
        crate::soc::ensure(
            layout.revoke_off != 0,
            crate::efuse_ecc::EfuseError::InvalidInput,
        )?;
        let bit = 1u32 << (layout.revoke_shift + u32::from(slot_idx));
        Self::program_gen2_blk0_word(layout.revoke_off, bit)
            .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)
    }

    fn enable_secure_boot_v2(
        &mut self,
        digests: &[[u8; 32]],
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        crate::soc::ensure(
            !digests.is_empty() && digests.len() <= 3,
            crate::efuse_ecc::EfuseError::InvalidInput,
        )?;
        let family = crate::soc::ACTIVE_SOC.family;
        let layout = efuse_layout_for_soc(family);
        if matches!(family, crate::soc::SocFamily::Esp32) {
            let Some(first_digest) = digests.first() else {
                return Err(crate::efuse_ecc::EfuseError::InvalidInput);
            };
            crate::soc::ensure(
                digests.len() == 1,
                crate::efuse_ecc::EfuseError::InvalidInput,
            )?;
            self.burn_secure_boot_v1_key(first_digest)
                .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)?;
            return Self::burn_esp32_single_word(0x1C, 7, 6, EFUSE_RD_ABS_DONE_1_BIT)
                .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed);
        }
        if matches!(family, crate::soc::SocFamily::Esp32C2) {
            let Some(first_digest) = digests.first() else {
                return Err(crate::efuse_ecc::EfuseError::InvalidInput);
            };
            let Some(prefix) = first_digest.get(..16) else {
                return Err(crate::efuse_ecc::EfuseError::InvalidInput);
            };
            crate::soc::ensure(
                digests.len() == 1,
                crate::efuse_ecc::EfuseError::InvalidInput,
            )?;
            let mut blk2 = [0u8; 32];
            if let Some(dst) = blk2.get_mut(16..32) {
                dst.copy_from_slice(prefix);
            }
            Self::program_gen2_block(2, &blk2)
                .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)?;
            return Self::program_gen2_blk0_word(
                layout.secure_boot_en_off,
                layout.secure_boot_en_bit,
            )
            .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed);
        }
        let mut next_key = 0u8;
        for (slot_idx, digest) in digests.iter().enumerate() {
            let mut chosen: Option<u8> = None;
            for cand in next_key..6u8 {
                if Self::read_key_purpose(cand) == 0 {
                    chosen = Some(cand);
                    next_key = cand + 1;
                    break;
                }
            }
            let key_idx = chosen.ok_or(crate::efuse_ecc::EfuseError::ProgrammingFailed)?;
            Self::program_gen2_block(4 + u32::from(key_idx), digest)
                .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)?;
            let (kp_off, kp_mask, kp_shift) = key_purpose_field_for_soc(family, key_idx)
                .ok_or(crate::efuse_ecc::EfuseError::InvalidInput)?;
            let purpose_val = (9u32 + slot_idx as u32) & kp_mask;
            Self::program_gen2_blk0_word(kp_off, purpose_val << kp_shift)
                .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)?;
        }
        Self::program_gen2_blk0_word(layout.secure_boot_en_off, layout.secure_boot_en_bit)
            .map_err(|_| crate::efuse_ecc::EfuseError::ProgrammingFailed)
    }

    fn read_secure_version(&mut self) -> u32 {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        let word = Self::read_reg(layout.secure_version_off);
        ((word >> layout.secure_version_shift) & layout.secure_version_mask).count_ones()
    }

    fn burn_secure_version(&mut self, version: u32) -> Result<(), FlashError> {
        let layout = efuse_layout_for_soc(crate::soc::ACTIVE_SOC.family);
        crate::soc::ensure(
            version <= u32::from(layout.secure_version_max_bits),
            FlashError::WriteFailed,
        )?;
        let current = (Self::read_reg(layout.secure_version_off) >> layout.secure_version_shift)
            & layout.secure_version_mask;
        let new_bits =
            (encode_secure_version_mask(version) & layout.secure_version_mask) & !current;
        crate::soc::ensure(layout.secure_version_mask != 0, FlashError::WriteFailed)?;
        if new_bits == 0 {
            return Ok(());
        }
        if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            Self::burn_esp32_single_word(0xD8, 8, 4, new_bits)
        } else {
            Self::program_gen2_blk0_word(
                layout.secure_version_off,
                new_bits << layout.secure_version_shift,
            )
        }
    }

    fn flash_crypt_scheme(&self) -> crate::efuse_ecc::FlashCryptScheme {
        flash_crypt_scheme_for_soc(crate::soc::ACTIVE_SOC.family)
    }

    fn has_valid_flash_encryption_key(&self) -> bool {
        let family = crate::soc::ACTIVE_SOC.family;
        if matches!(family, crate::soc::SocFamily::Esp32) {
            const EFUSE_RD_DIS_BLK1: u32 = 1 << 16;
            if (Self::read_reg(0x00) & EFUSE_RD_DIS_BLK1) != 0 {
                return true;
            }
            for idx in 0..8u32 {
                if Self::read_reg(0x38 + idx * 4) != 0 {
                    return true;
                }
            }
            return false;
        }
        if matches!(family, crate::soc::SocFamily::Esp32C2) {
            if (Self::read_reg(0x30) & 0x3) != 0 {
                return true;
            }
            for idx in 0..8u32 {
                if Self::read_reg(0x40 + idx * 4) != 0 {
                    return true;
                }
            }
            return false;
        }
        for key_idx in 0..6u8 {
            let purpose = Self::read_key_purpose(key_idx);
            if purpose == 2 || purpose == 3 || purpose == 4 {
                return true;
            }
        }
        if matches!(
            family,
            crate::soc::SocFamily::Esp32C5 | crate::soc::SocFamily::Esp32P4
        ) {
            return KM_FLASH_KEY_DEPLOYED.load(Ordering::Acquire);
        }
        false
    }

    fn deploy_key_manager_flash_key<F: FlashIo>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), crate::efuse_ecc::EfuseError> {
        if !matches!(
            self.flash_crypt_scheme(),
            crate::efuse_ecc::FlashCryptScheme::KeyManagerXts
        ) {
            return Ok(());
        }
        let mut hdr = [0u8; 4];
        flash
            .read_raw_ciphertext(0x0, &mut hdr)
            .map_err(|_| crate::efuse_ecc::EfuseError::KeyManagerRecoveryFailed)?;
        crate::efuse_ecc::validate_key_manager_recovery_header(&hdr)?;
        KM_FLASH_KEY_DEPLOYED.store(true, Ordering::Release);
        crate::soc::ensure(
            KM_FLASH_KEY_DEPLOYED.load(Ordering::Acquire),
            crate::efuse_ecc::EfuseError::KeyManagerRecoveryFailed,
        )?;
        Ok(())
    }

    fn burn_security_lockouts(
        &mut self,
        lockouts: EfuseSecurityLockouts,
    ) -> Result<(), FlashError> {
        let family = crate::soc::ACTIVE_SOC.family;
        let words = encode_lockout_words_for_soc(family, lockouts);
        crate::soc::ensure(words.len() == 6, FlashError::WriteFailed)?;
        if matches!(family, crate::soc::SocFamily::Esp32) {
            if words[5] != 0 {
                Self::burn_esp32_single_word(0x1C, 7, 6, words[5])?;
            }
            if words[0] != 0 {
                Self::burn_esp32_single_word(0x1C, 7, 0, words[0])?;
            }
            crate::soc::ensure(words[1] == 0, FlashError::WriteFailed)?;
            return Ok(());
        }
        let mut any_set = false;
        let mut data = [0u8; 32];
        for (idx, &word) in words.iter().enumerate() {
            if word != 0 {
                any_set = true;
                if let Some(dst) = data.get_mut(idx * 4..idx * 4 + 4) {
                    dst.copy_from_slice(&word.to_le_bytes());
                }
            }
        }
        crate::soc::ensure(data.len() == 32, FlashError::WriteFailed)?;
        if any_set {
            Self::program_gen2_block(0, &data)?;
        }
        Ok(())
    }

    fn write_protect_flash_crypt_cnt(&mut self) -> Result<(), FlashError> {
        let family = crate::soc::ACTIVE_SOC.family;
        let layout = efuse_layout_for_soc(family);
        crate::soc::ensure(layout.wr_dis_crypt_cnt_bit != 0, FlashError::WriteFailed)?;
        crate::soc::ensure(layout.cmd_off != 0, FlashError::WriteFailed)?;
        if matches!(family, crate::soc::SocFamily::Esp32) {
            Self::burn_esp32_single_word(0x1C, 7, 0, layout.wr_dis_crypt_cnt_bit)
        } else {
            Self::program_gen2_blk0_word(0x2C, layout.wr_dis_crypt_cnt_bit)
        }
    }
}

/// Xtensa Mask ROM cache and MMU singleton controller (`!Send + !Sync`).
// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct RomCache {
    _not_send_sync: PhantomData<*mut ()>,
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomCache {
    /// Claims exclusive ownership of the Mask ROM cache singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&ROM_CACHE_TAKEN) {
            Some(Self {
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }

    /// Disables the PRO CPU flash cache under [`RomCacheLock`], runs `op`, and
    /// unconditionally flushes the PRO CPU flash cache before releasing the
    /// lock.
    ///
    /// Returns `None` if [`RomCacheLock`] is already held.
    pub(crate) fn with_pro_cache_disabled<T>(&mut self, op: impl FnOnce() -> T) -> Option<T> {
        struct ProCacheFlushGuard {
            _lock: RomCacheLock,
        }

        impl Drop for ProCacheFlushGuard {
            fn drop(&mut self) {
                rom_chip::cache_flush(CpuId::Pro);
            }
        }

        let lock = RomCacheLock::try_acquire()?;
        rom_chip::cache_disable(CpuId::Pro);
        let _guard = ProCacheFlushGuard { _lock: lock };
        Some(op())
    }
}

// DEVIATION R8-8: Bare-metal Mask ROM and eFuse wrappers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl CacheControl for RomCache {
    fn disable_and_flush(&mut self) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        rom_chip::cache_disable(CpuId::Pro);
        if crate::soc::ACTIVE_SOC.is_dual_core {
            rom_chip::cache_disable(CpuId::App);
        }
        rom_chip::cache_flush(CpuId::Pro);
        if crate::soc::ACTIVE_SOC.is_dual_core {
            rom_chip::cache_flush(CpuId::App);
        }
    }

    fn mmu_init(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        rom_chip::mmu_reset(cpu);
    }

    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
        let chip_size = rom_flash_chip_size();
        if validate_rom_mmu_map_pages(cpu.as_u32(), vaddr, paddr, page_count, chip_size).is_err() {
            return false;
        }
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return false;
        };
        rom_chip::mmu_map(cpu, vaddr, paddr, page_count)
    }

    fn flush_cache(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        rom_chip::cache_flush(cpu);
    }

    fn enable_cache(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        rom_chip::cache_flush(cpu);
        rom_chip::cache_enable(cpu);
    }

    fn flush_uart0(&mut self) {
        // JUSTIFICATION: Mask ROM UART flush drains TX FIFO before
        // boot transitions.
        // SAFETY: Calling `STATUS uart_tx_flush(uint8_t)` with valid UART ID 0.
        // DEVIATION R9-1: Bare-metal Mask ROM FFI and MMIO access requires
        // unsafe. Approved by Jose Molina on 2026-12-12.
        let _ = unsafe { uart_tx_flush(0) };
    }

    fn delay_us(&mut self, us: u32) {
        rom_ets_delay_us(us);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aligned_buffer_alignments() {
        assert_eq!(core::mem::align_of::<AlignedSectorBuf>(), 4);
        assert_eq!(core::mem::align_of::<AlignedBounce64>(), 4);
        let sec = AlignedSectorBuf::default();
        let bounce = AlignedBounce64::default();
        assert_eq!(sec.bytes.len(), FLASH_SECTOR_SIZE);
        assert_eq!(bounce.bytes.len(), 64);
    }

    #[test]
    fn test_mock_flash_erase_and_raw_write() {
        let mut flash = MockFlash::<4>::new();
        let mut buf = [0u8; 8];

        flash.read(0, &mut buf).expect("read initial sector");
        assert_eq!(buf, [0xFF; 8]);

        flash
            .write_raw(0, &[0x12, 0x34, 0x56, 0x78])
            .expect("write raw");
        flash.read(0, &mut buf[..4]).expect("read back");
        assert_eq!(&buf[..4], &[0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn test_mock_flash_nor_clearing() {
        let mut flash = MockFlash::<12>::new();
        // Erased state is 0xFF. Writes require 4-byte alignment and >= 0x9000.
        flash
            .write(MIN_WRITABLE_FLASH_OFFSET, &[0xC3, 0xFF, 0xFF, 0xFF])
            .expect("first aligned write");
        let mut read_bytes = [0u8; 4];
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes[0], 0xC3);

        // Writing 0b1010_1010 (0xAA) should AND with 0b1100_0011 -> 0b1000_0010
        // (0x82).
        flash
            .write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA, 0xFF, 0xFF, 0xFF])
            .expect("second aligned write");
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes[0], 0xC3 & 0xAA);
    }

    #[test]
    fn test_mock_flash_erase_sector() {
        let mut flash = MockFlash::<12>::new();
        flash
            .write_raw(MIN_WRITABLE_FLASH_OFFSET, &[0x00, 0x00, 0x00, 0x00])
            .expect("write raw");
        let mut read_bytes = [0u8; 4];
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes, [0x00; 4]);

        flash
            .erase_sector(MIN_WRITABLE_FLASH_SECTOR)
            .expect("erase writable sector 9");
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read after erase");
        assert_eq!(read_bytes, [0xFF; 4]);
    }

    #[test]
    fn test_mock_flash_bounds_and_hardware_parity_guards() {
        let mut small_flash = MockFlash::<2>::new();
        let mut buf = [0u8; 1];

        // Total capacity is 2 * 4096 = 8192 bytes.
        let out_of_bounds_offset = 8192;
        assert_eq!(
            small_flash.read(out_of_bounds_offset, &mut buf),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            small_flash.write(out_of_bounds_offset, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(small_flash.erase_sector(2), Err(FlashError::OutOfBounds));

        // Hardware-parity alignment and protected-sector guards (LOGIC-084).
        let mut flash = MockFlash::<12>::new();
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET + 1, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(0, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(0x8000, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(flash.erase_sector(0), Err(FlashError::OutOfBounds));
        assert_eq!(flash.erase_sector(8), Err(FlashError::OutOfBounds));
        assert_eq!(flash.erase_sector(12), Err(FlashError::OutOfBounds));
    }

    #[test]
    fn test_mock_cache() {
        let mut cache = MockCache::new();
        cache.disable_and_flush();
        cache.mmu_init(CpuId::Pro);
        cache.mmu_init(CpuId::App);
        assert!(cache.mmu_map_pages(CpuId::Pro, 0x3F40_0000, 0x20000, 1));
        assert!(cache.mmu_map_pages(CpuId::App, 0x3F40_0000, 0x20000, 1));
        cache.flush_cache(CpuId::App);
        cache.enable_cache(CpuId::Pro);
        cache.flush_uart0();
        cache.delay_us(10);
    }

    #[test]
    fn test_cpu_id_validation() {
        assert_eq!(CpuId::try_from_u32(0), Some(CpuId::Pro));
        assert_eq!(CpuId::try_from_u32(1), Some(CpuId::App));
        assert_eq!(CpuId::try_from_u32(2), None);
        assert_eq!(CpuId::try_from_u32(u32::MAX), None);
        assert!(is_valid_cpu_id(0));
        assert!(is_valid_cpu_id(1));
        assert!(!is_valid_cpu_id(2));
    }

    #[test]
    fn test_rom_flash_bounds_validators() {
        const CHIP_4M: u32 = 4 * 1024 * 1024;

        // Read validation: partition table at 0x8000 allowed, overflow/OOB
        // rejected.
        assert_eq!(validate_rom_read_bounds(0x8000, 32, CHIP_4M), Ok(()));
        assert_eq!(validate_rom_read_bounds(CHIP_4M - 4, 4, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_read_bounds(CHIP_4M - 2, 4, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_read_bounds(u32::MAX - 2, 4, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_read_bounds(0x8000, 32, 0),
            Err(FlashError::OutOfBounds)
        );

        // Write validation: protects < 0x9000, alignment, overflow, chip_size.
        assert_eq!(validate_rom_write_bounds(0x9000, 32, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_write_bounds(0x1000, 32, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_write_bounds(0x8000, 32, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_write_bounds(0x9002, 32, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_write_bounds(0x9000, 30, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_write_bounds(u32::MAX - 3, 8, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Erase validation: protects sectors 0..9 and rejects >= chip_size/4K.
        assert_eq!(validate_rom_erase_sector(9, CHIP_4M), Ok(()));
        assert_eq!(validate_rom_erase_sector(1023, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_erase_sector(0, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_erase_sector(8, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_erase_sector(1024, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // SPI NOR flash capacity cap at MAX_ROM_FLASH_SIZE (128 MiB), covering
        // 32 MiB (C5) and 64 MiB (S3/P4) flash chips.
        for valid_large in [32 * 1024 * 1024, 64 * 1024 * 1024, MAX_ROM_FLASH_SIZE] {
            assert_eq!(
                validate_rom_read_bounds(valid_large - 4, 4, valid_large),
                Ok(())
            );
            assert_eq!(
                validate_rom_write_bounds(valid_large - 4, 4, valid_large),
                Ok(())
            );
            assert_eq!(
                validate_rom_erase_sector((valid_large / 4096) - 1, valid_large),
                Ok(())
            );
        }
        for oversized in [MAX_ROM_FLASH_SIZE + 1, 256 * 1024 * 1024, u32::MAX] {
            assert_eq!(
                validate_rom_read_bounds(0x8000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_write_bounds(0x0100_1000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_write_bounds(0x9000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_erase_sector(0x1001, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_erase_sector(9, oversized),
                Err(FlashError::OutOfBounds)
            );
        }
        assert_eq!(
            validate_rom_erase_sector(9, 0),
            Err(FlashError::OutOfBounds)
        );
    }

    #[test]
    fn test_next_program_chunk_len_bounds_and_page_split() {
        assert_eq!(next_program_chunk_len(0x18000, 32), 32);
        assert_eq!(next_program_chunk_len(0x18000, 64), 32);
        assert_eq!(next_program_chunk_len(0x180F0, 32), 16);
        assert_eq!(next_program_chunk_len(0x18100, 16), 16);
        assert_eq!(next_program_chunk_len(0x18000, 0), 0);
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CacheOp {
        Query(CpuId),
        Disable(CpuId),
        Flush(CpuId),
        Enable(CpuId),
        Body,
    }

    struct RecordingCacheOps {
        enabled: [bool; 2],
        log: [Option<CacheOp>; 16],
        len: usize,
    }

    impl RecordingCacheOps {
        const fn new(pro: bool, app: bool) -> Self {
            Self {
                enabled: [pro, app],
                log: [None; 16],
                len: 0,
            }
        }

        fn push(&mut self, op: CacheOp) {
            if self.len < self.log.len() {
                self.log[self.len] = Some(op);
                self.len += 1;
            }
        }

        fn ops(&self) -> &[Option<CacheOp>] {
            &self.log[..self.len]
        }
    }

    impl FlashCacheOps for RecordingCacheOps {
        fn cache_read_enabled(&mut self, cpu: CpuId) -> bool {
            self.push(CacheOp::Query(cpu));
            self.enabled[cpu.as_u32() as usize]
        }

        fn cache_read_disable(&mut self, cpu: CpuId) {
            self.push(CacheOp::Disable(cpu));
            self.enabled[cpu.as_u32() as usize] = false;
        }

        fn cache_flush(&mut self, cpu: CpuId) {
            self.push(CacheOp::Flush(cpu));
        }

        fn cache_read_enable(&mut self, cpu: CpuId) {
            self.push(CacheOp::Enable(cpu));
            self.enabled[cpu.as_u32() as usize] = true;
        }
    }

    fn run_guarded(
        ops: &mut RecordingCacheOps,
        result: Result<(), FlashError>,
    ) -> Result<(), FlashError> {
        with_flash_cache_suspended(ops, |o| {
            o.push(CacheOp::Body);
            // Both caches must be disabled while the ROM SPI1 op runs.
            assert_eq!(o.enabled, [false, false]);
            result
        })
    }

    #[test]
    fn test_flash_cache_guard_noop_when_caches_disabled() {
        let mut ops = RecordingCacheOps::new(false, false);
        assert_eq!(run_guarded(&mut ops, Ok(())), Ok(()));
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
            ]
        );
        assert_eq!(ops.enabled, [false, false]);
    }

    #[test]
    fn test_flash_cache_guard_pro_enabled_restores_only_pro() {
        let mut ops = RecordingCacheOps::new(true, false);
        assert_eq!(
            run_guarded(&mut ops, Err(FlashError::ReadFailed)),
            Err(FlashError::ReadFailed)
        );
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
            ]
        );
        assert_eq!(ops.enabled, [true, false]);
    }

    #[test]
    fn test_flash_cache_guard_both_enabled_restores_both() {
        let mut ops = RecordingCacheOps::new(true, true);
        assert_eq!(run_guarded(&mut ops, Ok(())), Ok(()));
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Disable(CpuId::App)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Enable(CpuId::App)),
            ]
        );
        assert_eq!(ops.enabled, [true, true]);
    }

    #[test]
    fn test_flash_cache_suspend_state_tracking() {
        let mut ops = RecordingCacheOps::new(false, true);
        let state = suspend_flash_cache(&mut ops);
        assert_eq!(
            state,
            FlashCacheState {
                pro: false,
                app: true
            }
        );
        assert_eq!(ops.enabled, [false, false]);
        restore_flash_cache(&mut ops, state);
        assert_eq!(ops.enabled, [false, true]);
    }

    #[test]
    fn test_dport_cache_ctrl_constants() {
        assert_eq!(DPORT_PRO_CACHE_CTRL_REG, 0x3FF0_0040);
        assert_eq!(DPORT_APP_CACHE_CTRL_REG, 0x3FF0_0058);
        assert_eq!(DPORT_CACHE_ENABLE, 1 << 3);
        assert_eq!(dport_cache_ctrl_reg(CpuId::Pro), DPORT_PRO_CACHE_CTRL_REG);
        assert_eq!(dport_cache_ctrl_reg(CpuId::App), DPORT_APP_CACHE_CTRL_REG);
    }

    #[test]
    fn test_esp32p4_cache_map_constants() {
        assert_eq!(ESP32P4_CACHE_MAP_L1_ICACHE_0, 1 << 0);
        assert_eq!(ESP32P4_CACHE_MAP_L1_ICACHE_1, 1 << 1);
        assert_eq!(ESP32P4_CACHE_MAP_L1_ICACHE_MASK, 0x03);
        assert_eq!(ESP32P4_CACHE_MAP_L1_DCACHE, 1 << 4);
        assert_eq!(ESP32P4_CACHE_MAP_L2_CACHE, 1 << 5);
        assert_eq!(
            ESP32P4_CACHE_MAP_MASK,
            ESP32P4_CACHE_MAP_L1_ICACHE_MASK
                | ESP32P4_CACHE_MAP_L1_DCACHE
                | ESP32P4_CACHE_MAP_L2_CACHE
        );
        assert_eq!(ESP32P4_CACHE_MAP_MASK, 0x33);
        assert_ne!(ESP32P4_CACHE_MAP_MASK, 0);
    }

    #[test]
    fn test_rom_mmu_map_pages_validation() {
        const CHIP_4M: u32 = 4 * 1024 * 1024;
        const CHIP_32M: u32 = 32 * 1024 * 1024;

        // CpuId signed conversion matches Mask ROM C `int cpu_no` ABI.
        assert_eq!(CpuId::Pro.as_i32(), 0);
        assert_eq!(CpuId::App.as_i32(), 1);

        // Valid full DROM0 (64 pages) and full IROM0 (192 pages) mappings.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 64, CHIP_4M),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(1, ROM_MMU_IROM0_START, 0x0, 192, ROM_MMU_MAX_FLASH_BYTES),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F7F_0000, 0x3F_0000, 1, CHIP_4M),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(1, 0x40BF_0000, 0xFF_0000, 1, CHIP_32M),
            Ok(())
        );

        // Invalid CPU IDs rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(2, ROM_MMU_DROM0_START, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(u32::MAX, ROM_MMU_DROM0_START, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Non-64 KiB aligned vaddr or paddr rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F40_1000, 0x0, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x1000, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x400D_0004, 0x2_0000, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );

        // Zero page count and signed i32 wraparound (> i32::MAX) rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 0, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, (i32::MAX as u32) + 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, u32::MAX, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Virtual aperture overflow and out-of-aperture addresses rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 65, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F7F_0000, 0x0, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_END, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3FFF_0000, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_IROM0_START, 0x0, 193, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x40BF_0000, 0x0, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_IROM0_END, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Physical flash capacity and 16 MiB hardware 8-bit page ceiling
        // enforced.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 1, 0),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x3F_0000, 2, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0xFF_0000, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x100_0000, 1, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0xFFFF_0000, 1, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );

        // MockCache enforces the same MMU bounds contract.
        let mut cache = MockCache::new();
        assert!(cache.mmu_map_pages(CpuId::Pro, 0x400D_0000, 0x1_0000, 4));
        assert!(!cache.mmu_map_pages(CpuId::Pro, 0x3F40_1000, 0x0, 1));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, 0));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, (i32::MAX as u32) + 1));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, 65));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x100_0000, 1));
    }

    #[test]
    fn test_flash_cache_checked_keeps_disabled_when_wip_uncertain() {
        let mut ops = RecordingCacheOps::new(true, true);
        let res = with_flash_cache_suspended_checked(&mut ops, |o| {
            o.push(CacheOp::Body);
            assert_eq!(o.enabled, [false, false]);
            (
                Err::<(), FlashError>(FlashError::WriteFailed),
                FlashCacheRestorePolicy::KeepDisabled,
            )
        });
        assert_eq!(res, Err(FlashError::WriteFailed));
        assert_eq!(ops.enabled, [false, false]);
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Disable(CpuId::App)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Body),
            ]
        );
    }

    #[test]
    fn test_flash_cache_checked_restores_when_idle_confirmed() {
        let mut ops = RecordingCacheOps::new(true, false);
        let res = with_flash_cache_suspended_checked(&mut ops, |o| {
            o.push(CacheOp::Body);
            (
                Err::<(), FlashError>(FlashError::EraseFailed),
                FlashCacheRestorePolicy::Restore,
            )
        });
        assert_eq!(res, Err(FlashError::EraseFailed));
        assert_eq!(ops.enabled, [true, false]);
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "simulated body panic")]
    fn test_with_flash_cache_suspended_restores_on_unwind() {
        struct UnwindAssert {
            ops: RecordingCacheOps,
        }

        impl Drop for UnwindAssert {
            fn drop(&mut self) {
                // If FlashCacheGuard did not restore on unwind, this panics
                // during unwind and aborts the test process.
                assert_eq!(self.ops.enabled, [true, true]);
            }
        }

        let mut holder = UnwindAssert {
            ops: RecordingCacheOps::new(true, true),
        };
        with_flash_cache_suspended(&mut holder.ops, |o| {
            assert_eq!(o.enabled, [false, false]);
            panic!("simulated body panic");
        });
    }

    #[test]
    fn test_poll_flash_idle_and_wip_bounds_wdt_and_floating_bus() {
        // 1. Bounded SPI_EXT2_REG idle timeout feeds WDT and returns Err.
        let mut idle_polls = 0u32;
        let mut wdt_feeds = 0u32;
        let res = poll_flash_idle_and_wip(
            FlashError::WriteFailed,
            || {
                idle_polls += 1;
                true
            },
            || Ok(0x00),
            |_| {},
            || wdt_feeds += 1,
        );
        assert_eq!(res, Err(FlashError::WriteFailed));
        assert_eq!(idle_polls, SPI_IDLE_MAX_POLLS);
        assert!(wdt_feeds > 0);

        // 2. Floating MISO bus (RDSR == 0xFF) aborts early at
        // FLASH_WIP_FLOATING_BUS_LIMIT.
        let mut rdsr_polls = 0u32;
        let res_float = poll_flash_idle_and_wip(
            FlashError::EraseFailed,
            || false,
            || {
                rdsr_polls += 1;
                Ok(0xFF)
            },
            |_| {},
            || {},
        );
        assert_eq!(res_float, Err(FlashError::EraseFailed));
        assert_eq!(rdsr_polls, FLASH_WIP_FLOATING_BUS_LIMIT);

        // 3. Transient 0xFF followed by busy (0x01) resets floating counter and
        // succeeds while feeding WDT.
        let mut step = 0u32;
        let mut feeds = 0u32;
        let res_ok = poll_flash_idle_and_wip(
            FlashError::WriteFailed,
            || false,
            || {
                step += 1;
                if step <= 5 {
                    Ok(0xFF)
                } else if step <= FLASH_WIP_WDT_FEED_INTERVAL + 10 {
                    Ok(0x01)
                } else {
                    Ok(0x00)
                }
            },
            |_| {},
            || feeds += 1,
        );
        assert_eq!(res_ok, Ok(()));
        assert_eq!(feeds, 1);

        // 4. Genuine WIP timeout (status 0x01) caps at FLASH_WIP_MAX_POLLS and
        // feeds WDT periodically.
        let mut busy_polls = 0u32;
        let mut busy_feeds = 0u32;
        let res_timeout = poll_flash_idle_and_wip(
            FlashError::ReadFailed,
            || false,
            || {
                busy_polls += 1;
                Ok(0x01)
            },
            |_| {},
            || busy_feeds += 1,
        );
        assert_eq!(res_timeout, Err(FlashError::ReadFailed));
        assert_eq!(busy_polls, FLASH_WIP_MAX_POLLS);
        assert_eq!(
            busy_feeds,
            FLASH_WIP_MAX_POLLS / FLASH_WIP_WDT_FEED_INTERVAL
        );
    }

    #[test]
    fn dynamic_write_floor_blocks_writes_and_erases_below_table_plus_4k() {
        assert_eq!(min_writable_flash_offset(0xD000), 0xE000);
        let mut flash = MockFlash::<16>::with_capacity_bytes(4 * 1024 * 1024);
        flash.set_write_floor(min_writable_flash_offset(0xD000));
        assert_eq!(
            flash.write(0xD000, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.erase_sector(0xD000 / FLASH_SECTOR_SIZE_U32),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(flash.erase_sector(0xE000 / FLASH_SECTOR_SIZE_U32), Ok(()));
        assert_eq!(flash.write(0xE000, &[0xAA, 0xBB, 0xCC, 0xDD]), Ok(()));
    }

    #[test]
    fn nine_soc_mmu_layouts_and_entry_encoding() {
        use crate::soc::{SocFamily, ALL_SOC_PROFILES, ESP32C6_PROFILE, ESP32P4_PROFILE};

        assert_eq!(DPORT_PRO_CACHE_CTRL1_REG, 0x3FF0_0044);
        assert_eq!(DPORT_PRO_CACHE_MASK_DROM0, 0x10);

        assert_eq!(
            mmu_layout_for_soc(SocFamily::Esp32S2).access,
            MmuAccessKind::DirectTable { base: 0x6180_1000 }
        );
        assert_eq!(encode_mmu_entry(SocFamily::Esp32S2, 5), Ok(5 | (1 << 15)));
        assert_eq!(mmu_layout_for_soc(SocFamily::Esp32S2).invalid_val, 1 << 14);

        assert_eq!(
            mmu_layout_for_soc(SocFamily::Esp32S3).access,
            MmuAccessKind::DirectTable { base: 0x600C_5000 }
        );
        assert_eq!(encode_mmu_entry(SocFamily::Esp32S3, 0x123), Ok(0x123));
        assert_eq!(mmu_layout_for_soc(SocFamily::Esp32S3).invalid_val, 1 << 14);

        assert_eq!(encode_mmu_entry(SocFamily::Esp32C2, 0x3F), Ok(0x3F));
        assert_eq!(
            encode_mmu_entry(SocFamily::Esp32C2, 0x40),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(mmu_layout_for_soc(SocFamily::Esp32C2).invalid_val, 1 << 6);

        assert_eq!(encode_mmu_entry(SocFamily::Esp32C3, 0xFF), Ok(0xFF));
        assert_eq!(mmu_layout_for_soc(SocFamily::Esp32C3).invalid_val, 1 << 8);

        assert_eq!(
            mmu_layout_for_soc(SocFamily::Esp32C5).access,
            MmuAccessKind::IndirectRegs {
                content_reg: 0x6000_237C,
                index_reg: 0x6000_2380
            }
        );
        assert_eq!(encode_mmu_entry(SocFamily::Esp32C5, 7), Ok(7 | (1 << 10)));
        assert_eq!(encode_mmu_entry(SocFamily::Esp32C6, 7), Ok(7 | (1 << 9)));
        assert_eq!(encode_mmu_entry(SocFamily::Esp32H2, 7), Ok(7 | (1 << 9)));

        assert_eq!(
            mmu_layout_for_soc(SocFamily::Esp32P4).access,
            MmuAccessKind::IndirectRegs {
                content_reg: 0x5008_C37C,
                index_reg: 0x5008_C380
            }
        );
        assert_eq!(
            encode_mmu_entry(SocFamily::Esp32P4, 0x7FF),
            Ok(0x7FF | (1 << 12))
        );
        assert_eq!(
            encode_mmu_entry(SocFamily::Esp32P4, 0x800),
            Err(FlashError::OutOfBounds)
        );

        for prof in &ALL_SOC_PROFILES {
            let layout = mmu_layout_for_soc(prof.family);
            assert!(layout.entries >= 64);
            assert!(encode_mmu_entry(prof.family, 0).is_ok());
            assert!(mmu_slot_index_for_soc(prof, prof.drom0_start).is_some());
        }

        // Verify per-SoC MMU bounds validator for C6 (32 KiB) and P4 (64 KiB).
        assert_eq!(
            validate_rom_mmu_map_pages_for_soc(
                0,
                0x4200_8000,
                0x8000,
                2,
                4 * 1024 * 1024,
                &ESP32C6_PROFILE
            ),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages_for_soc(
                0,
                0x4000_0000,
                0x0,
                4,
                16 * 1024 * 1024,
                &ESP32P4_PROFILE
            ),
            Ok(())
        );
    }

    #[test]
    fn nine_soc_efuse_layouts_key_purposes_and_lockouts() {
        use crate::efuse_ecc::FlashCryptScheme;
        use crate::soc::{SocFamily, ALL_SOC_PROFILES};

        // Verify exact ESP-IDF v5.5 base, cmd_off, crypt_cnt, secure_boot_en,
        // revoke, and secure_version fields for all 9 chips.
        for prof in &ALL_SOC_PROFILES {
            let l = efuse_layout_for_soc(prof.family);
            assert_eq!(l.base, prof.efuse_base, "base mismatch for {}", prof.name);
        }

        let esp32 = efuse_layout_for_soc(SocFamily::Esp32);
        assert_eq!(esp32.cmd_off, 0x104);
        assert_eq!(
            (
                esp32.crypt_cnt_off,
                esp32.crypt_cnt_mask,
                esp32.crypt_cnt_shift
            ),
            (0x00, 0x7F, 20)
        );
        assert_eq!(
            (
                esp32.secure_version_off,
                esp32.secure_version_max_bits,
                esp32.secure_version_shift
            ),
            (0x88, 32, 0)
        );
        assert_eq!(
            flash_crypt_scheme_for_soc(SocFamily::Esp32),
            FlashCryptScheme::Esp32Aes256Cnt7
        );

        let c2 = efuse_layout_for_soc(SocFamily::Esp32C2);
        assert_eq!(
            (c2.conf_off, c2.cmd_off, c2.blk_num_mask),
            (0x8C, 0x94, 0x3)
        );
        assert_eq!((c2.crypt_cnt_off, c2.crypt_cnt_shift), (0x30, 7));
        assert_eq!(
            (c2.secure_boot_en_off, c2.secure_boot_en_bit),
            (0x30, 1 << 21)
        );
        assert_eq!(
            (
                c2.secure_version_off,
                c2.secure_version_mask,
                c2.secure_version_shift
            ),
            (0x30, 0xF, 22)
        );
        assert_eq!(key_purpose_field_for_soc(SocFamily::Esp32C2, 0), None);

        let c5 = efuse_layout_for_soc(SocFamily::Esp32C5);
        assert_eq!((c5.conf_off, c5.cmd_off), (0x1CC, 0x1D8));
        assert_eq!((c5.crypt_cnt_off, c5.crypt_cnt_shift), (0x34, 16));
        assert_eq!(
            (c5.secure_boot_en_off, c5.secure_boot_en_bit),
            (0x38, 1 << 25)
        );
        assert_eq!((c5.revoke_off, c5.revoke_shift), (0x34, 19));
        assert_eq!(
            (
                c5.secure_version_off,
                c5.secure_version_mask,
                c5.secure_version_shift
            ),
            (0x3C, 0x1FF, 9)
        );
        assert_eq!(
            key_purpose_field_for_soc(SocFamily::Esp32C5, 0),
            Some((0x34, 0x1F, 22))
        );
        assert_eq!(
            key_purpose_field_for_soc(SocFamily::Esp32C5, 5),
            Some((0x38, 0x1F, 15))
        );
        assert_eq!(
            flash_crypt_scheme_for_soc(SocFamily::Esp32C5),
            FlashCryptScheme::KeyManagerXts
        );

        let s2 = efuse_layout_for_soc(SocFamily::Esp32S2);
        assert_eq!(
            (s2.secure_version_mask, s2.secure_version_shift),
            (0xFFFF, 11)
        );
        assert_eq!(
            key_purpose_field_for_soc(SocFamily::Esp32S2, 0),
            Some((0x34, 0xF, 24))
        );
        assert_eq!(
            key_purpose_field_for_soc(SocFamily::Esp32S2, 5),
            Some((0x38, 0xF, 12))
        );

        let h2 = efuse_layout_for_soc(SocFamily::Esp32H2);
        let p4 = efuse_layout_for_soc(SocFamily::Esp32P4);
        assert_eq!((h2.secure_version_shift, p4.secure_version_shift), (9, 9));
        assert_eq!(h2.dis_dl_icache_mask, 0);
        assert_eq!(p4.dis_dl_icache_mask, 0);
        assert_eq!(
            flash_crypt_scheme_for_soc(SocFamily::Esp32P4),
            FlashCryptScheme::KeyManagerXts
        );

        // S3 JTAG lockout spans DATA0 (DIS_PAD_JTAG) and DATA2 (DIS_USB_JTAG).
        let all_lockouts = EfuseSecurityLockouts { bits: u8::MAX };
        let s3_words = encode_lockout_words_for_soc(SocFamily::Esp32S3, all_lockouts);
        assert_eq!(s3_words[1], (1 << 10) | (1 << 19) | (1 << 20));
        assert_eq!(s3_words[2], 0x7 << 18);
        assert_eq!(s3_words[3], 1 << 22);
        assert_eq!(s3_words[4], (1 << 0) | (1 << 7));

        // Host wrappers compile and return safe defaults.
        rom_ets_delay_us(1);
        assert_eq!(rom_rtc_get_reset_reason(CpuId::Pro), 1);
        assert_eq!(rom_calc_rtc_memory_crc(0, 0), 0);
        assert_eq!(rom_efuse_get_spiconfig(), 0);
        rom_i2c_write_reg(0, 0, 0, 0);
    }

    #[test]
    fn nine_soc_resolve_rtc_fast_crc_span_and_floor_bounds() {
        use crate::soc::{
            SocFamily, ALL_SOC_PROFILES, ESP32C2_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE,
            ESP32H2_PROFILE, ESP32P4_PROFILE, ESP32S3_PROFILE,
        };

        for prof in &ALL_SOC_PROFILES {
            if let Some((low, high)) = prof.rtc_fast_iram {
                let max_words = (high - low) / 4;
                assert_ne!(low, 0);
                assert_eq!(
                    resolve_rtc_fast_crc_span(prof, 0, max_words - 1),
                    Some((low, (max_words - 1) * 4))
                );
                assert_eq!(
                    resolve_rtc_fast_crc_span(prof, 0, max_words),
                    Some((low, max_words * 4))
                );
                assert_eq!(resolve_rtc_fast_crc_span(prof, 0, max_words + 1), None);
                assert_eq!(resolve_rtc_fast_crc_span(prof, 1, max_words), None);
                assert_eq!(resolve_rtc_fast_crc_span(prof, u32::MAX, 1), None);
                assert_eq!(resolve_rtc_fast_crc_span(prof, 0, u32::MAX), None);
            } else {
                assert_eq!(prof.family, SocFamily::Esp32C2);
                assert_eq!(resolve_rtc_fast_crc_span(prof, 0, 0x7FF), None);
            }
            // Per-SoC bootloader floor permits journal/boot writes at
            // `bootloader_flash_offset` and rejects writes below it.
            let boot_off = prof.bootloader_flash_offset;
            assert_eq!(
                validate_rom_write_bounds_with_floor(boot_off, 4096, 4 * 1024 * 1024, boot_off, 3),
                Ok(())
            );
            if boot_off > 0 {
                assert_eq!(
                    validate_rom_write_bounds_with_floor(0, 4096, 4 * 1024 * 1024, boot_off, 3),
                    Err(FlashError::OutOfBounds)
                );
            }
        }

        // Exact word-to-byte RTC fast RAM spans on crc32_le fallback SoCs.
        assert_eq!(
            resolve_rtc_fast_crc_span(&ESP32S3_PROFILE, 0, 0x7FF),
            Some((0x600F_E000, 0x1FFC))
        );
        assert_eq!(resolve_rtc_fast_crc_span(&ESP32C2_PROFILE, 0, 0x7FF), None);
        assert_eq!(
            resolve_rtc_fast_crc_span(&ESP32C5_PROFILE, 0, 0x7FF),
            Some((0x5000_0000, 0x1FFC))
        );
        assert_eq!(
            resolve_rtc_fast_crc_span(&ESP32C6_PROFILE, 0, 0x7FF),
            Some((0x5000_0000, 0x1FFC))
        );
        assert_eq!(resolve_rtc_fast_crc_span(&ESP32H2_PROFILE, 0, 0x7FF), None);
        assert_eq!(
            resolve_rtc_fast_crc_span(&ESP32H2_PROFILE, 0, 0x3FF),
            Some((0x5000_0000, 0x0FFC))
        );
        assert_eq!(
            resolve_rtc_fast_crc_span(&ESP32P4_PROFILE, 0, 0x7FF),
            Some((0x5010_8000, 0x1FFC))
        );

        // Floor `0` allows Secure Boot v1 digest writes to sector 0.
        assert_eq!(
            validate_rom_write_bounds_with_floor(0, 192, 4 * 1024 * 1024, 0, 3),
            Ok(())
        );
    }

    #[test]
    fn gen2_efuse_program_words_match_espefuse_rs_register_order() {
        use crate::soc::SocFamily;

        let s3 = efuse_layout_for_soc(SocFamily::Esp32S3);
        let esp32 = efuse_layout_for_soc(SocFamily::Esp32);

        let mut iota = [0u8; 32];
        for (idx, slot) in iota.iter_mut().enumerate() {
            *slot = idx as u8;
        }

        // Non-zero block (e.g. KEY0 = BLK4) packs data in PGM_DATA0..7 and
        // RS(44, 32) parity in PGM_CHECK_VALUE0..2 in little-endian u32 order.
        let words = pack_gen2_efuse_program_words(4, s3.blk_num_mask, &iota).unwrap();
        assert_eq!(
            words,
            [
                0x0302_0100,
                0x0706_0504,
                0x0B0A_0908,
                0x0F0E_0D0C,
                0x1312_1110,
                0x1716_1514,
                0x1B1A_1918,
                0x1F1E_1D1C,
                0x0D47_4CA0,
                0x03B2_FC3F,
                0x13F4_E9DA,
            ]
        );

        // Re-serializing the 11 programmed register words back to 44 LE bytes
        // must evaluate to zero at all 12 RS roots (2^0..2^11) in GF(2^8, 0x11D).
        let mut codeword = [0u8; 44];
        for (idx, word) in words.iter().enumerate() {
            codeword[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let gf_mul = |mut a: u8, mut b: u8| -> u8 {
            let mut prod = 0u8;
            for _ in 0..8 {
                if (b & 1) != 0 {
                    prod ^= a;
                }
                let hi = a & 0x80;
                a <<= 1;
                if hi != 0 {
                    a ^= 0x1D;
                }
                b >>= 1;
            }
            prod
        };
        let mut root = 1u8;
        for _ in 0..12 {
            let mut acc = 0u8;
            for &byte in &codeword {
                acc = gf_mul(acc, root) ^ byte;
            }
            assert_eq!(acc, 0);
            root = gf_mul(root, 2);
        }

        // Block 0 uses repeat coding and must zero PGM_CHECK_VALUE0..2.
        let blk0 = pack_gen2_efuse_program_words(0, s3.blk_num_mask, &iota).unwrap();
        assert_eq!(&blk0[..8], &words[..8]);
        assert_eq!(&blk0[8..11], &[0u32; 3]);

        // Reject Gen1 (blk_num_mask == 0) and out-of-range block numbers.
        assert_eq!(
            pack_gen2_efuse_program_words(1, esp32.blk_num_mask, &iota),
            Err(FlashError::WriteFailed)
        );
        assert_eq!(
            pack_gen2_efuse_program_words(s3.blk_num_mask + 1, s3.blk_num_mask, &iota),
            Err(FlashError::WriteFailed)
        );
    }

    #[test]
    fn esp32_wdata_bank_validation_accepts_exact_banks_and_rejects_spills() {
        for count in 1..=7 {
            assert_eq!(validate_esp32_wdata_bank(0x1C, count), Ok(()));
        }
        for base in [0x98u32, 0xB8, 0xD8] {
            for count in 1..=8 {
                assert_eq!(validate_esp32_wdata_bank(base, count), Ok(()));
            }
        }

        // Zero-length writes and bank width overflows (including BLK0 8th word
        // spilling into BLK1_RDATA0 at 0x38) must be rejected.
        assert_eq!(
            validate_esp32_wdata_bank(0x1C, 0),
            Err(FlashError::WriteFailed)
        );
        assert_eq!(
            validate_esp32_wdata_bank(0x1C, 8),
            Err(FlashError::WriteFailed)
        );
        for base in [0x98u32, 0xB8, 0xD8] {
            assert_eq!(
                validate_esp32_wdata_bank(base, 0),
                Err(FlashError::WriteFailed)
            );
            assert_eq!(
                validate_esp32_wdata_bank(base, 9),
                Err(FlashError::WriteFailed)
            );
        }

        // Non-bank, mid-bank, RDATA, control, and unaligned offsets must fail.
        for bad_off in [0x00u32, 0x1D, 0x20, 0x38, 0x58, 0x94, 0xF8, 0xFC, 0x104] {
            assert_eq!(
                validate_esp32_wdata_bank(bad_off, 1),
                Err(FlashError::WriteFailed)
            );
        }

        // Invalid calls must neither write MMIO nor trigger PGM_CMD.
        let mut writes = 0usize;
        let mut triggers = 0usize;
        let eight_words = [0xAA55_AA55u32; 8];
        assert_eq!(
            burn_esp32_efuse_block_words_with(
                0x1C,
                &eight_words,
                |_, _| writes += 1,
                || {
                    triggers += 1;
                    Ok(())
                }
            ),
            Err(FlashError::WriteFailed)
        );
        assert_eq!(
            burn_esp32_efuse_block_words_with(
                0x38,
                &[1u32],
                |_, _| writes += 1,
                || {
                    triggers += 1;
                    Ok(())
                }
            ),
            Err(FlashError::WriteFailed)
        );
        assert_eq!(writes, 0);
        assert_eq!(triggers, 0);
    }

    #[test]
    fn esp32_wdata_burn_zeroes_all_31_regs_before_and_after_pgm_cmd() {
        use core::cell::RefCell;

        const SENTINEL: u32 = 0xDEAD_BEEF;
        const ALL_WDATA_OFFSETS: [u32; 31] = [
            0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x98, 0x9C, 0xA0, 0xA4, 0xA8, 0xAC, 0xB0,
            0xB4, 0xB8, 0xBC, 0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC, 0xE0, 0xE4, 0xE8,
            0xEC, 0xF0, 0xF4,
        ];
        const ADJACENT_NON_WDATA: [u32; 4] = [0x18, 0x38, 0x94, 0xF8];

        let regs = RefCell::new([SENTINEL; 64]);
        let secret_key = [
            0x1111_2222u32,
            0x3333_4444,
            0x5555_6666,
            0x7777_8888,
            0x9999_AAAA,
            0xBBBB_CCCC,
            0xDDDD_EEEE,
            0xF00D_CAFE,
        ];

        // 1. Burn SBv1 secret key into BLK2 (0xB8) while all 31 WDATA regs
        // start dirty.
        let mut pgm_snapshot = [0u32; 64];
        let res = burn_esp32_efuse_block_words_with(
            0xB8,
            &secret_key,
            |off, val| {
                regs.borrow_mut()[(off / 4) as usize] = val;
            },
            || {
                pgm_snapshot = *regs.borrow();
                Ok(())
            },
        );
        assert_eq!(res, Ok(()));

        // At PGM_CMD time: only BLK2_WDATA0..7 holds the key; all other 23
        // WDATA regs are 0.
        for &off in &ALL_WDATA_OFFSETS {
            let word = pgm_snapshot[(off / 4) as usize];
            if (0xB8..=0xD4).contains(&off) {
                let idx = ((off - 0xB8) / 4) as usize;
                assert_eq!(word, secret_key[idx]);
            } else {
                assert_eq!(word, 0, "stale non-target WDATA at 0x{off:02X}");
            }
        }
        // After completion: all 31 WDATA regs (including BLK2 key) are zeroed;
        // adjacent RDATA/control registers remain untouched.
        for &off in &ALL_WDATA_OFFSETS {
            assert_eq!(
                regs.borrow()[(off / 4) as usize],
                0,
                "WDATA not cleared after burn at 0x{off:02X}"
            );
        }
        for &off in &ADJACENT_NON_WDATA {
            assert_eq!(regs.borrow()[(off / 4) as usize], SENTINEL);
        }

        // 2. Follow immediately with BLK0 protection burn (0x1C, 7 words), even if
        // external code dirtied BLK1/BLK2/BLK3 WDATA before the call.
        regs.borrow_mut()[(0x98 / 4) as usize] = 0x1234_5678;
        regs.borrow_mut()[(0xB8 / 4) as usize] = 0xCAFE_BABE;
        regs.borrow_mut()[(0xD8 / 4) as usize] = 0x8765_4321;

        let blk0_prot = [(1u32 << 8) | (1u32 << 17), 0, 0, 0, 0, 0, 0];
        let res2 = burn_esp32_efuse_block_words_with(
            0x1C,
            &blk0_prot,
            |off, val| {
                regs.borrow_mut()[(off / 4) as usize] = val;
            },
            || {
                pgm_snapshot = *regs.borrow();
                Ok(())
            },
        );
        assert_eq!(res2, Ok(()));

        for &off in &ALL_WDATA_OFFSETS {
            let word = pgm_snapshot[(off / 4) as usize];
            if off == 0x1C {
                assert_eq!(word, blk0_prot[0]);
            } else {
                assert_eq!(
                    word, 0,
                    "cross-block WDATA leaked into PGM_CMD at 0x{off:02X}"
                );
            }
        }
        for &off in &ALL_WDATA_OFFSETS {
            assert_eq!(regs.borrow()[(off / 4) as usize], 0);
        }
        for &off in &ADJACENT_NON_WDATA {
            assert_eq!(regs.borrow()[(off / 4) as usize], SENTINEL);
        }
    }

    #[test]
    fn esp32_wdata_burn_zeroes_all_31_regs_on_trigger_error() {
        use core::cell::RefCell;

        const ALL_WDATA_OFFSETS: [u32; 31] = [
            0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x98, 0x9C, 0xA0, 0xA4, 0xA8, 0xAC, 0xB0,
            0xB4, 0xB8, 0xBC, 0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC, 0xE0, 0xE4, 0xE8,
            0xEC, 0xF0, 0xF4,
        ];

        for expected_err in [FlashError::WriteFailed, FlashError::ReadFailed] {
            let regs = RefCell::new([0xA5A5_A5A5u32; 64]);
            let key = [0xFEED_FACEu32; 8];
            let res = burn_esp32_efuse_block_words_with(
                0xB8,
                &key,
                |off, val| {
                    regs.borrow_mut()[(off / 4) as usize] = val;
                },
                || Err(expected_err),
            );
            assert_eq!(res, Err(expected_err));
            for &off in &ALL_WDATA_OFFSETS {
                assert_eq!(
                    regs.borrow()[(off / 4) as usize],
                    0,
                    "WDATA leaked on error path at 0x{off:02X}"
                );
            }
        }
    }
}
