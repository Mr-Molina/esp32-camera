//! Build script for `esp32-cam-bootloader`.
//!
//! Generates `linkall.x` with SRAM-only memory geometry and Mask ROM symbols
//! when targeting `xtensa-esp32-none-elf`.

use std::env;
use std::error::Error;
use std::fmt;
use std::fmt::Write as _;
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
const BOOTLOADER_STACK_SIZE: u32 = 0x2000;
const BOOTLOADER_STACK_GUARD_BYTES: u32 = 0x200;

const ROM_PROVIDES_ESP32: &str = r"PROVIDE(Cache_Read_Disable_rom = 0x40009ab8);
PROVIDE(Cache_Flush_rom = 0x40009a14);
PROVIDE(Cache_Read_Init_rom = 0x40009950);
PROVIDE(mmu_init = 0x400095a4);
PROVIDE(cache_flash_mmu_set_rom = 0x400095e0);
PROVIDE(Cache_Read_Enable_rom = 0x40009a84);
PROVIDE(uart_tx_flush = 0x40009258);
PROVIDE(ets_printf = 0x40007d54);
PROVIDE(ets_delay_us = 0x40008534);
PROVIDE(software_reset = 0x4000824c);
PROVIDE(crc32_le = 0x4005cfec);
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
";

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
PROVIDE(software_reset = 0x4000824c);
PROVIDE(crc32_le = 0x4005cfec);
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
     overflow catches any section encroaching on the stack, with an additional
     0x200-byte guard gap required between .dram.data/.bss and _stack_bottom.
     _start loads _stack_top into a1 before any Rust code runs and discards
     the ROM register-window frames, so nothing is ever written to the ROM
     stack once app segments are being copied. At least _stack_size bytes
     are guaranteed free below _stack_top. */
  _stack_top = 0x3FFF7FF0;
  _stack_size = 0x2000;
  _stack_guard = 0x200;
  _stack_bottom = _stack_top - _stack_size;
  ASSERT((_stack_top & 0xF) == 0, "_stack_top must be 16-byte aligned")
  ASSERT(_stack_top <= 0x3FFF8000, "_stack_top must stay inside bootloader DRAM")
  ASSERT(_data_start >= 0x3FFF0030, ".dram.data starts below reserved DRAM floor")
  ASSERT(_data_end <= _bss_start, ".dram.data overlaps .bss")
  ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom,
    "dram_seg overlaps the bootloader stack")
  ASSERT(_bss_end <= _stack_bottom - _stack_guard,
    ".bss encroaches on bootloader stack guard")
  ASSERT(_data_end <= _stack_bottom - _stack_guard,
    ".dram.data encroaches on bootloader stack guard")
  /* Non-allocatable compiler metadata and DWARF sections mapped explicitly
     so --orphan-handling=error rejects any unexpected allocatable section. */
  .comment 0 : { KEEP(*(.comment)) }
  .note.esp_boot_cfg 0 (INFO) : { KEEP(*(.note.esp_boot_cfg)) }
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

const ROM_PROVIDES_ESP32S2: &str = r"PROVIDE(Cache_Disable_ICache = 0x40018c2c);
PROVIDE(Cache_Enable_ICache = 0x40018cf8);
PROVIDE(Cache_Disable_DCache = 0x40018c68);
PROVIDE(Cache_Enable_DCache = 0x40018d58);
PROVIDE(Cache_Invalidate_ICache_All = 0x40018420);
PROVIDE(Cache_Invalidate_DCache_All = 0x4001842c);
PROVIDE(Cache_MMU_Init = 0x40018dd8);
PROVIDE(Cache_Ibus_MMU_Set = 0x40018df4);
PROVIDE(Cache_Dbus_MMU_Set = 0x40018eb0);
PROVIDE(gpio_matrix_in = 0x40019430);
PROVIDE(gpio_matrix_out = 0x40019460);
PROVIDE(uart_tx_flush = 0x40012b40);
PROVIDE(ets_printf = 0x4000fee0);
PROVIDE(ets_delay_us = 0x4000d888);
PROVIDE(software_reset = 0x40010068);
PROVIDE(crc32_le = 0x400119dc);
PROVIDE(calc_rtc_memory_crc = 0x4000ffa0);
PROVIDE(rom_i2c_writeReg = 0x4000a9a8);
PROVIDE(ets_update_cpu_frequency_rom = 0x4000d8a4);
PROVIDE(ets_efuse_get_spiconfig = 0x4000e4a0);
PROVIDE(rtc_get_reset_reason = 0x4000ff58);
PROVIDE(esp_rom_spiflash_attach = 0x40017004);
PROVIDE(esp_rom_spiflash_read = 0x4001728c);
PROVIDE(esp_rom_spiflash_write = 0x400171cc);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x400177e0);
PROVIDE(esp_rom_spiflash_erase_sector = 0x4001716c);
PROVIDE(esp_rom_spiflash_wait_idle = 0x40016680);
PROVIDE(esp_rom_spiflash_config_param = 0x40017500);
PROVIDE(esp_rom_spiflash_config_clk = 0x400170a0);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40016f1c);
PROVIDE(esp_rom_spiflash_read_status = 0x40016084);
PROVIDE(esp_rom_spiflash_write_status = 0x400162a4);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40015fc8);
PROVIDE(SPI_read_data = 0x40015ed8);
PROVIDE(SPI_flashchip_data = 0x3ffffd3c);
PROVIDE(dummy_len_plus = 0x3ffffd54);
";

const ROM_PROVIDES_ESP32S3: &str = r"PROVIDE(Cache_Disable_ICache = 0x4000186c);
PROVIDE(Cache_Enable_ICache = 0x40001878);
PROVIDE(Cache_Disable_DCache = 0x40001884);
PROVIDE(Cache_Enable_DCache = 0x40001890);
PROVIDE(Cache_Invalidate_ICache_All = 0x400016d4);
PROVIDE(Cache_Invalidate_DCache_All = 0x400016e0);
PROVIDE(Cache_MMU_Init = 0x40001998);
PROVIDE(Cache_Ibus_MMU_Set = 0x400019a4);
PROVIDE(Cache_Dbus_MMU_Set = 0x400019b0);
PROVIDE(gpio_matrix_in = 0x40001a94);
PROVIDE(gpio_matrix_out = 0x40001aa0);
PROVIDE(uart_tx_flush = 0x40000690);
PROVIDE(ets_printf = 0x400005d0);
PROVIDE(ets_delay_us = 0x40000600);
PROVIDE(software_reset = 0x400006d8);
PROVIDE(crc32_le = 0x40001c98);
PROVIDE(rom_i2c_writeReg = 0x40005d60);
PROVIDE(ets_update_cpu_frequency_rom = 0x40001a4c);
PROVIDE(ets_efuse_get_spiconfig = 0x40001f74);
PROVIDE(rtc_get_reset_reason = 0x4000057c);
PROVIDE(esp_rom_spiflash_attach = 0x40000aec);
PROVIDE(esp_rom_spiflash_read = 0x40000a20);
PROVIDE(esp_rom_spiflash_write = 0x40000a14);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x4000096c);
PROVIDE(esp_rom_spiflash_erase_sector = 0x400009fc);
PROVIDE(esp_rom_spiflash_wait_idle = 0x40000960);
PROVIDE(esp_rom_spiflash_config_param = 0x40000a50);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000a98);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40000aa4);
PROVIDE(esp_rom_spiflash_read_status = 0x40000ab0);
PROVIDE(esp_rom_spiflash_write_status = 0x40000ac8);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000a5c);
PROVIDE(SPI_read_data = 0x40000cd8);
PROVIDE(spi_flash_read_encrypted = 0x40000b88);
PROVIDE(rom_spiflash_legacy_data = 0x3fceffe4);
";

const ROM_PROVIDES_ESP32C2: &str = r"PROVIDE(Cache_Disable_ICache = 0x4000071c);
PROVIDE(Cache_Enable_ICache = 0x40000720);
PROVIDE(Cache_Invalidate_ICache_All = 0x40000710);
PROVIDE(Cache_MMU_Init = 0x40000748);
PROVIDE(Cache_Ibus_MMU_Set = 0x4000074c);
PROVIDE(Cache_Dbus_MMU_Set = 0x40000750);
PROVIDE(gpio_matrix_in = 0x4000078c);
PROVIDE(gpio_matrix_out = 0x40000790);
PROVIDE(uart_tx_flush = 0x40000070);
PROVIDE(ets_printf = 0x40000034);
PROVIDE(ets_delay_us = 0x40000044);
PROVIDE(software_reset = 0x40000088);
PROVIDE(crc32_le = 0x400007fc);
PROVIDE(rom_i2c_writeReg = 0x400022f4);
PROVIDE(ets_update_cpu_frequency_rom = 0x40000774);
PROVIDE(rtc_get_reset_reason = 0x40000018);
PROVIDE(esp_rom_spiflash_attach = 0x40000178);
PROVIDE(esp_rom_spiflash_read = 0x4000013c);
PROVIDE(esp_rom_spiflash_write = 0x40000138);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000100);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40000130);
PROVIDE(esp_rom_spiflash_wait_idle = 0x400000fc);
PROVIDE(esp_rom_spiflash_config_param = 0x4000014c);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000164);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40000168);
PROVIDE(esp_rom_spiflash_read_status = 0x4000016c);
PROVIDE(esp_rom_spiflash_write_status = 0x40000174);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000150);
PROVIDE(SPI_read_data = 0x400001f8);
PROVIDE(spi_flash_read_encrypted = 0x40000188);
PROVIDE(rom_spiflash_legacy_data = 0x3fcdfff0);
";

const ROM_PROVIDES_ESP32C3: &str = r"PROVIDE(Cache_Disable_ICache = 0x4000051c);
PROVIDE(Cache_Enable_ICache = 0x40000520);
PROVIDE(Cache_Invalidate_ICache_All = 0x400004d8);
PROVIDE(Cache_MMU_Init = 0x4000055c);
PROVIDE(Cache_Ibus_MMU_Set = 0x40000560);
PROVIDE(Cache_Dbus_MMU_Set = 0x40000564);
PROVIDE(gpio_matrix_in = 0x400005a0);
PROVIDE(gpio_matrix_out = 0x400005a4);
PROVIDE(uart_tx_flush = 0x40000080);
PROVIDE(ets_printf = 0x40000040);
PROVIDE(ets_delay_us = 0x40000050);
PROVIDE(software_reset = 0x40000090);
PROVIDE(crc32_le = 0x40000628);
PROVIDE(calc_rtc_memory_crc = 0x40000038);
PROVIDE(rom_i2c_writeReg = 0x4000195c);
PROVIDE(ets_update_cpu_frequency_rom = 0x40000588);
PROVIDE(ets_efuse_get_spiconfig = 0x4000071c);
PROVIDE(rtc_get_reset_reason = 0x40000018);
PROVIDE(esp_rom_spiflash_attach = 0x40000164);
PROVIDE(esp_rom_spiflash_read = 0x40000130);
PROVIDE(esp_rom_spiflash_write = 0x4000012c);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000110);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40000128);
PROVIDE(esp_rom_spiflash_wait_idle = 0x4000010c);
PROVIDE(esp_rom_spiflash_config_param = 0x40000134);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000150);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40000154);
PROVIDE(esp_rom_spiflash_read_status = 0x40000158);
PROVIDE(esp_rom_spiflash_write_status = 0x40000160);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000138);
PROVIDE(SPI_read_data = 0x40000208);
PROVIDE(spi_flash_read_encrypted = 0x40000198);
PROVIDE(rom_spiflash_legacy_data = 0x3fcdfff0);
";

const ROM_PROVIDES_ESP32C5: &str = r"PROVIDE(Cache_Disable_Cache = 0x400006ac);
PROVIDE(Cache_Enable_Cache = 0x400006b0);
PROVIDE(Cache_Invalidate_All = 0x40000660);
PROVIDE(Cache_MMU_Init = 0x400006d0);
PROVIDE(Cache_MSPI_MMU_Set = 0x400006d4);
PROVIDE(gpio_matrix_in = 0x40000710);
PROVIDE(gpio_matrix_out = 0x40000714);
PROVIDE(uart_tx_flush = 0x40000074);
PROVIDE(ets_printf = 0x40000024);
PROVIDE(ets_delay_us = 0x4000003c);
PROVIDE(software_reset = 0x40000094);
PROVIDE(crc32_le = 0x40000778);
PROVIDE(ets_update_cpu_frequency_rom = 0x40000044);
PROVIDE(rtc_get_reset_reason = 0x40000018);
PROVIDE(esp_rom_spiflash_attach = 0x400001f0);
PROVIDE(esp_rom_spiflash_read = 0x40000160);
PROVIDE(esp_rom_spiflash_write = 0x4000015c);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000124);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40000154);
PROVIDE(esp_rom_spiflash_wait_idle = 0x40000120);
PROVIDE(esp_rom_spiflash_config_param = 0x40000170);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000188);
PROVIDE(esp_rom_spiflash_config_readmode = 0x4000018c);
PROVIDE(esp_rom_spiflash_read_status = 0x40000190);
PROVIDE(esp_rom_spiflash_write_status = 0x40000198);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000174);
PROVIDE(SPI_read_data = 0x400001d0);
PROVIDE(spi_flash_read_encrypted = 0x40000200);
PROVIDE(rom_spiflash_legacy_data = 0x4085ffec);
";

const ROM_PROVIDES_ESP32C6: &str = r"PROVIDE(Cache_Disable_ICache = 0x40000690);
PROVIDE(Cache_Enable_ICache = 0x40000694);
PROVIDE(Cache_Invalidate_ICache_All = 0x4000064c);
PROVIDE(Cache_MMU_Init = 0x400006b4);
PROVIDE(Cache_MSPI_MMU_Set = 0x400006b8);
PROVIDE(gpio_matrix_in = 0x400006d8);
PROVIDE(gpio_matrix_out = 0x400006dc);
PROVIDE(uart_tx_flush = 0x40000074);
PROVIDE(ets_printf = 0x40000028);
PROVIDE(ets_delay_us = 0x40000040);
PROVIDE(software_reset = 0x40000090);
PROVIDE(crc32_le = 0x40000758);
PROVIDE(ets_update_cpu_frequency_rom = 0x40000048);
PROVIDE(rtc_get_reset_reason = 0x40000018);
PROVIDE(esp_rom_spiflash_attach = 0x400001dc);
PROVIDE(esp_rom_spiflash_read = 0x40000150);
PROVIDE(esp_rom_spiflash_write = 0x4000014c);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40000114);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40000144);
PROVIDE(esp_rom_spiflash_wait_idle = 0x40000110);
PROVIDE(esp_rom_spiflash_config_param = 0x40000160);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000178);
PROVIDE(esp_rom_spiflash_config_readmode = 0x4000017c);
PROVIDE(esp_rom_spiflash_read_status = 0x40000180);
PROVIDE(esp_rom_spiflash_write_status = 0x40000188);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x40000164);
PROVIDE(SPI_read_data = 0x400001bc);
PROVIDE(spi_flash_read_encrypted = 0x400001ec);
PROVIDE(rom_spiflash_legacy_data = 0x4087ffec);
";

const ROM_PROVIDES_ESP32H2: &str = r"PROVIDE(Cache_Disable_ICache = 0x40000664);
PROVIDE(Cache_Enable_ICache = 0x40000668);
PROVIDE(Cache_Invalidate_ICache_All = 0x40000620);
PROVIDE(Cache_MMU_Init = 0x40000688);
PROVIDE(Cache_MSPI_MMU_Set = 0x4000068c);
PROVIDE(gpio_matrix_in = 0x400006a4);
PROVIDE(gpio_matrix_out = 0x400006a8);
PROVIDE(uart_tx_flush = 0x40000074);
PROVIDE(ets_printf = 0x40000028);
PROVIDE(ets_delay_us = 0x40000040);
PROVIDE(software_reset = 0x40000090);
PROVIDE(crc32_le = 0x40000724);
PROVIDE(ets_update_cpu_frequency_rom = 0x40000048);
PROVIDE(rtc_get_reset_reason = 0x40000018);
PROVIDE(esp_rom_spiflash_attach = 0x400001d4);
PROVIDE(esp_rom_spiflash_read = 0x40000148);
PROVIDE(esp_rom_spiflash_write = 0x40000144);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x4000010c);
PROVIDE(esp_rom_spiflash_erase_sector = 0x4000013c);
PROVIDE(esp_rom_spiflash_wait_idle = 0x40000108);
PROVIDE(esp_rom_spiflash_config_param = 0x40000158);
PROVIDE(esp_rom_spiflash_config_clk = 0x40000170);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40000174);
PROVIDE(esp_rom_spiflash_read_status = 0x40000178);
PROVIDE(esp_rom_spiflash_write_status = 0x40000180);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x4000015c);
PROVIDE(SPI_read_data = 0x400001b4);
PROVIDE(spi_flash_read_encrypted = 0x400001e4);
PROVIDE(rom_spiflash_legacy_data = 0x4084ffec);
";

const ROM_PROVIDES_ESP32P4: &str = r"PROVIDE(Cache_Invalidate_All = 0x4fc00404);
PROVIDE(Cache_Disable_L1_CORE0_ICache = 0x4fc004d0);
PROVIDE(Cache_Enable_L1_CORE0_ICache = 0x4fc004d4);
PROVIDE(Cache_Disable_L1_DCache = 0x4fc004f0);
PROVIDE(Cache_Enable_L1_DCache = 0x4fc004f4);
PROVIDE(Cache_Disable_L2_Cache = 0x4fc00500);
PROVIDE(Cache_Enable_L2_Cache = 0x4fc00504);
PROVIDE(Cache_FLASH_MMU_Init = 0x4fc00510);
PROVIDE(Cache_FLASH_MMU_Set = 0x4fc00518);
PROVIDE(gpio_matrix_in = 0x4fc00560);
PROVIDE(gpio_matrix_out = 0x4fc00564);
PROVIDE(uart_tx_flush = 0x4fc00074);
PROVIDE(ets_printf = 0x4fc00024);
PROVIDE(ets_delay_us = 0x4fc0003c);
PROVIDE(software_reset = 0x4fc00094);
PROVIDE(crc32_le = 0x4fc005ec);
PROVIDE(ets_update_cpu_frequency_rom = 0x4fc00044);
PROVIDE(rtc_get_reset_reason = 0x4fc00018);
PROVIDE(esp_rom_spiflash_attach = 0x4fc001e8);
PROVIDE(esp_rom_spiflash_read = 0x4fc00158);
PROVIDE(esp_rom_spiflash_write = 0x4fc00154);
PROVIDE(esp_rom_spiflash_write_encrypted = 0x4fc0011c);
PROVIDE(esp_rom_spiflash_erase_sector = 0x4fc0014c);
PROVIDE(esp_rom_spiflash_wait_idle = 0x4fc00118);
PROVIDE(esp_rom_spiflash_config_param = 0x4fc00168);
PROVIDE(esp_rom_spiflash_config_clk = 0x4fc00180);
PROVIDE(esp_rom_spiflash_config_readmode = 0x4fc00184);
PROVIDE(esp_rom_spiflash_read_status = 0x4fc00188);
PROVIDE(esp_rom_spiflash_write_status = 0x4fc00190);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x4fc0016c);
PROVIDE(SPI_read_data = 0x4fc001c8);
PROVIDE(spi_flash_read_encrypted = 0x4fc001f8);
PROVIDE(rom_spiflash_legacy_data = 0x4ffbffe8);
";

const RISCV_EXTRA_SECTIONS: &str = "  .riscv.attributes 0 : { *(.riscv.attributes) }\n\
  .symtab 0 : { *(.symtab) }\n\
  .shstrtab 0 : { *(.shstrtab) }\n\
  .strtab 0 : { *(.strtab) }\n";

const XTENSA_EXTRA_SECTIONS: &str = "  .xtensa.info 0 : { *(.xtensa.info) }\n\
  .xt.lit 0 : { *(.xt.lit .xt.lit.* .gnu.linkonce.p.*) }\n\
  .xt.prop 0 : { *(.xt.prop .xt.prop.* .gnu.linkonce.prop.*) }\n";

const NON_ESP32_IRAM_SECTION: &str = "SECTIONS\n{\n\
  .iram.text : ALIGN(4)\n  {\n\
    _iram_start = ABSOLUTE(.);\n\
    *(.literal .text .literal.* .text.*)\n\
    . = ALIGN(4);\n\
    _iram_end = ABSOLUTE(.);\n\
  } > iram_seg\n";

const NON_ESP32_TAIL_SECTIONS: &str = "  .debug_abbrev 0 : { *(.debug_abbrev) }\n\
  .debug_frame 0 : { *(.debug_frame) }\n\
  .debug_info 0 : { *(.debug_info .gnu.linkonce.wi.*) }\n\
  .debug_line 0 : { *(.debug_line .debug_line.* .debug_line_end) }\n\
  .debug_str 0 : { *(.debug_str) }\n\
  /DISCARD/ :\n  {\n    *(.eh_frame*)\n    *(.note*)\n  }\n}\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocTarget {
    Esp32,
    Esp32S2,
    Esp32S3,
    Esp32C2,
    Esp32C3,
    Esp32C5,
    Esp32C6,
    Esp32H2,
    Esp32P4,
}

impl SocTarget {
    const fn is_riscv(self) -> bool {
        matches!(
            self,
            Self::Esp32C2
                | Self::Esp32C3
                | Self::Esp32C5
                | Self::Esp32C6
                | Self::Esp32H2
                | Self::Esp32P4
        )
    }

    const fn bootloader_flash_offset(self) -> u32 {
        match self {
            Self::Esp32 | Self::Esp32S2 => 0x1000,
            Self::Esp32S3 | Self::Esp32C2 | Self::Esp32C3 | Self::Esp32C6 | Self::Esp32H2 => 0x0000,
            Self::Esp32C5 | Self::Esp32P4 => 0x2000,
        }
    }

    const fn iram_origin(self) -> u32 {
        match self {
            Self::Esp32 => 0x4007_8000,
            Self::Esp32S2 => 0x4004_A000,
            Self::Esp32S3 => 0x403C_8700,
            Self::Esp32C2 => 0x403A_8370,
            Self::Esp32C3 => 0x403C_BF10,
            Self::Esp32C5 => 0x4084_ABA0,
            Self::Esp32C6 => 0x4086_B910,
            Self::Esp32H2 => 0x4083_D2D0,
            Self::Esp32P4 => 0x4FFA_B2C0,
        }
    }

    const fn iram_len(self) -> u32 {
        match self {
            Self::Esp32 => 0x8000,
            Self::Esp32S2 => 0xB000,
            Self::Esp32S3 => 0xA000,
            Self::Esp32C2 | Self::Esp32C3 => 0x9800,
            Self::Esp32C5 => 0xAA00,
            Self::Esp32C6 | Self::Esp32H2 => 0x9D00,
            Self::Esp32P4 => 0xAD00,
        }
    }

    const fn dram_origin(self) -> u32 {
        match self {
            Self::Esp32 => 0x3FFF_0030,
            Self::Esp32S2 => 0x3FFE_5000,
            Self::Esp32S3 => 0x3FCE_2700,
            Self::Esp32C2 => 0x3FCD_5B70,
            Self::Esp32C3 => 0x3FCD_5710,
            Self::Esp32C5 => 0x4085_55A0,
            Self::Esp32C6 => 0x4087_5610,
            Self::Esp32H2 => 0x4084_6FD0,
            Self::Esp32P4 => 0x4FFB_5FC0,
        }
    }

    const fn dram_len(self) -> u32 {
        match self {
            Self::Esp32 => 0x5FC0,
            Self::Esp32S2 => 0x5B00,
            Self::Esp32S3
            | Self::Esp32C2
            | Self::Esp32C3
            | Self::Esp32C5
            | Self::Esp32C6
            | Self::Esp32H2
            | Self::Esp32P4 => 0x5000,
        }
    }

    const fn stack_top(self) -> u32 {
        self.dram_origin() + self.dram_len() + BOOTLOADER_STACK_SIZE
    }

    const fn iram_to_dram_alias_offset(self) -> Option<u32> {
        match self {
            Self::Esp32S2 => Some(0x0007_0000),
            Self::Esp32S3 => Some(0x006F_0000),
            Self::Esp32C2 => Some(0x006D_C000),
            Self::Esp32C3 => Some(0x0070_0000),
            Self::Esp32 | Self::Esp32C5 | Self::Esp32C6 | Self::Esp32H2 | Self::Esp32P4 => None,
        }
    }

    const fn rom_provides(self) -> &'static str {
        match self {
            Self::Esp32 => ROM_PROVIDES_ESP32,
            Self::Esp32S2 => ROM_PROVIDES_ESP32S2,
            Self::Esp32S3 => ROM_PROVIDES_ESP32S3,
            Self::Esp32C2 => ROM_PROVIDES_ESP32C2,
            Self::Esp32C3 => ROM_PROVIDES_ESP32C3,
            Self::Esp32C5 => ROM_PROVIDES_ESP32C5,
            Self::Esp32C6 => ROM_PROVIDES_ESP32C6,
            Self::Esp32H2 => ROM_PROVIDES_ESP32H2,
            Self::Esp32P4 => ROM_PROVIDES_ESP32P4,
        }
    }

    const fn max_gpio_pin(self) -> u8 {
        match self {
            Self::Esp32 => 39,
            Self::Esp32S2 => 46,
            Self::Esp32S3 => 48,
            Self::Esp32C2 => 20,
            Self::Esp32C3 => 21,
            Self::Esp32C5 => 28,
            Self::Esp32C6 => 30,
            Self::Esp32H2 => 27,
            Self::Esp32P4 => 54,
        }
    }

    const fn spi_flash_gpio_mask(self) -> u64 {
        match self {
            Self::Esp32 => 0x3F << 6,
            Self::Esp32S2 | Self::Esp32S3 => 0x7F << 26,
            Self::Esp32C2 | Self::Esp32C3 => 0x3F << 12,
            Self::Esp32C5 => 0x7F << 16,
            Self::Esp32C6 => 0x7F << 24,
            Self::Esp32H2 => 0x7F << 15,
            Self::Esp32P4 => 0,
        }
    }

    const fn unbonded_gpio_mask(self) -> u64 {
        match self {
            Self::Esp32 => (1u64 << 20) | (1u64 << 24) | (0xFu64 << 28),
            Self::Esp32S2 | Self::Esp32S3 => 0xFu64 << 22,
            Self::Esp32C2
            | Self::Esp32C3
            | Self::Esp32C5
            | Self::Esp32C6
            | Self::Esp32H2
            | Self::Esp32P4 => 0,
        }
    }

    const fn input_only_gpio_mask(self) -> u64 {
        match self {
            Self::Esp32 => 0x3Fu64 << 34,
            Self::Esp32S2 => 1u64 << 46,
            Self::Esp32S3
            | Self::Esp32C2
            | Self::Esp32C3
            | Self::Esp32C5
            | Self::Esp32C6
            | Self::Esp32H2
            | Self::Esp32P4 => 0,
        }
    }

    const fn valid_gpio_mask(self) -> u64 {
        let count = (self.max_gpio_pin() as u32) + 1;
        let all_pins = (1u64 << count) - 1;
        all_pins & !self.spi_flash_gpio_mask() & !self.unbonded_gpio_mask()
    }

    const fn valid_output_gpio_mask(self) -> u64 {
        self.valid_gpio_mask() & !self.input_only_gpio_mask()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TargetAction {
    SkipHost,
    EmitLinkerScript(SocTarget),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct BootFeatures(u8);

impl BootFeatures {
    const FLASH_ENC: u8 = 1 << 0;
    const FACTORY_RESET: u8 = 1 << 1;
    const FAST_DEEPSLEEP: u8 = 1 << 2;
    const SECBOOT_V1: u8 = 1 << 3;

    const fn flash_enc(self) -> bool {
        (self.0 & Self::FLASH_ENC) != 0
    }

    const fn factory_reset(self) -> bool {
        (self.0 & Self::FACTORY_RESET) != 0
    }

    const fn fast_deepsleep(self) -> bool {
        (self.0 & Self::FAST_DEEPSLEEP) != 0
    }

    const fn secboot_v1(self) -> bool {
        (self.0 & Self::SECBOOT_V1) != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedBootEnv {
    part_offset: u32,
    md5_policy: &'static str,
    factory_gpio: Option<u8>,
    factory_level: &'static str,
    test_gpio: Option<u8>,
    test_level: &'static str,
    hold_time_sec: u8,
    erase_ota: &'static str,
    erase_labels: [[u8; 16]; 8],
    erase_label_count: u8,
    skip_validate: &'static str,
    enc_release_mode: &'static str,
    uart_num: u8,
    uart_tx_gpio: Option<u8>,
    uart_rx_gpio: Option<u8>,
    uart_baud: u32,
    sbv1_pubkey: Option<[u8; 64]>,
}

#[derive(Debug, PartialEq, Eq)]
enum BuildError {
    MissingTarget,
    UnsupportedTarget {
        arch: String,
        triple: String,
    },
    MultipleSocFeatures(usize),
    SocFeatureTargetMismatch {
        feature: &'static str,
        expected_arch: &'static str,
        expected_triple: &'static str,
        actual_arch: String,
        actual_triple: String,
    },
    MissingSocFeatureForTarget {
        triple: String,
        required_feature: &'static str,
    },
    MissingOutDir,
    InvalidOutDir,
    WritableIramSeg,
    UnboundedDramSeg,
    InvalidDramSectionOrder,
    MissingDramFloorAssert,
    MissingStackBoundAssert,
    MissingCommentSection,
    InvalidRomSymbols,
    InvalidBootEnv(String),
    WriteLinkerScript {
        path: PathBuf,
        detail: String,
    },
}

fn fmt_target_error(err: &BuildError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match err {
        BuildError::MissingTarget => write!(f, "TARGET environment variable is not set"),
        BuildError::UnsupportedTarget { arch, triple } => {
            write!(f, "unsupported target '{triple}' for arch '{arch}'")
        }
        BuildError::MultipleSocFeatures(count) => write!(
            f,
            "selected {count} SoC features; select at most one of esp32, esp32s2, esp32s3, \
             esp32c2, esp32c3, esp32c5, esp32c6, esp32h2, esp32p4"
        ),
        BuildError::SocFeatureTargetMismatch {
            feature,
            expected_arch,
            expected_triple,
            actual_arch,
            actual_triple,
        } => write!(
            f,
            "SoC feature '{feature}' requires arch '{expected_arch}' and triple \
             '{expected_triple}', got arch '{actual_arch}' and triple '{actual_triple}'"
        ),
        BuildError::MissingSocFeatureForTarget {
            triple,
            required_feature,
        } => write!(
            f,
            "target '{triple}' requires explicit SoC feature '{required_feature}' so linker, \
             HAL, and ACTIVE_SOC profiles match"
        ),
        _ => Ok(()),
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget
            | Self::UnsupportedTarget { .. }
            | Self::MultipleSocFeatures(_)
            | Self::SocFeatureTargetMismatch { .. }
            | Self::MissingSocFeatureForTarget { .. } => fmt_target_error(self, f),
            Self::MissingOutDir => write!(f, "OUT_DIR environment variable is not set"),
            Self::InvalidOutDir => write!(
                f,
                "OUT_DIR is empty, non-UTF-8, or contains forbidden control characters"
            ),
            Self::WritableIramSeg => write!(f, "iram_seg must be read/execute-only (RX), not RWX"),
            Self::UnboundedDramSeg => write!(
                f,
                "dram_seg must sit above _stack_top with checked non-overlapping bounds inside \
                 bootloader DRAM"
            ),
            Self::InvalidDramSectionOrder => write!(
                f,
                ".dram.data must precede .bss (NOLOAD) without a top-level MAX location assignment"
            ),
            Self::MissingDramFloorAssert => write!(
                f,
                "linker script is missing reserved DRAM floor, stack floor, or section order \
                 asserts"
            ),
            Self::MissingStackBoundAssert => {
                write!(f, "linker script is missing bootloader stack bound asserts")
            }
            Self::MissingCommentSection => write!(f, "linker script is missing .comment mapping"),
            Self::InvalidRomSymbols => write!(
                f,
                "linker script contains unverified Mask ROM aliases or missing ROM entrypoints"
            ),
            Self::InvalidBootEnv(msg) => write!(f, "invalid ESP_BOOT_* config: {msg}"),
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

struct SocFeatureSpec {
    env_var: &'static str,
    feature_name: &'static str,
    soc: SocTarget,
    expected_arch: &'static str,
    expected_triple: &'static str,
}

const SOC_FEATURE_SPECS: [SocFeatureSpec; 9] = [
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32",
        feature_name: "esp32",
        soc: SocTarget::Esp32,
        expected_arch: "xtensa",
        expected_triple: SUPPORTED_XTENSA_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32S2",
        feature_name: "esp32s2",
        soc: SocTarget::Esp32S2,
        expected_arch: "xtensa",
        expected_triple: SUPPORTED_ESP32S2_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32S3",
        feature_name: "esp32s3",
        soc: SocTarget::Esp32S3,
        expected_arch: "xtensa",
        expected_triple: SUPPORTED_ESP32S3_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32C2",
        feature_name: "esp32c2",
        soc: SocTarget::Esp32C2,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C3_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32C3",
        feature_name: "esp32c3",
        soc: SocTarget::Esp32C3,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C3_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32C5",
        feature_name: "esp32c5",
        soc: SocTarget::Esp32C5,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C6_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32C6",
        feature_name: "esp32c6",
        soc: SocTarget::Esp32C6,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C6_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32H2",
        feature_name: "esp32h2",
        soc: SocTarget::Esp32H2,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C6_TARGET,
    },
    SocFeatureSpec {
        env_var: "CARGO_FEATURE_ESP32P4",
        feature_name: "esp32p4",
        soc: SocTarget::Esp32P4,
        expected_arch: "riscv32",
        expected_triple: SUPPORTED_ESP32C6_TARGET,
    },
];

#[cfg(test)]
fn resolve_target_action(
    target_arch: &str,
    target_triple: Option<&str>,
) -> Result<TargetAction, BuildError> {
    resolve_target_action_with_features(target_arch, target_triple, |_: &str| false)
}

fn resolve_selected_soc_feature(
    has_feature: impl Fn(&str) -> bool,
) -> Result<Option<&'static SocFeatureSpec>, BuildError> {
    let mut selected: Option<&'static SocFeatureSpec> = None;
    let mut count = 0usize;
    for spec in &SOC_FEATURE_SPECS {
        if has_feature(spec.env_var) {
            count += 1;
            if selected.is_none() {
                selected = Some(spec);
            }
        }
    }
    ensure(count <= 1, BuildError::MultipleSocFeatures(count))?;
    ensure(
        selected.is_some() == (count == 1),
        BuildError::MultipleSocFeatures(count),
    )?;
    Ok(selected)
}

fn resolve_target_action_with_features(
    target_arch: &str,
    target_triple: Option<&str>,
    has_feature: impl Fn(&str) -> bool,
) -> Result<TargetAction, BuildError> {
    let selected_spec = resolve_selected_soc_feature(has_feature)?;
    if target_arch != "xtensa" && target_arch != "riscv32" {
        return Ok(TargetAction::SkipHost);
    }

    let Some(triple) = target_triple else {
        return Err(BuildError::MissingTarget);
    };
    ensure(!triple.is_empty(), BuildError::MissingTarget)?;

    if let Some(spec) = selected_spec {
        ensure(
            target_arch == spec.expected_arch && triple == spec.expected_triple,
            BuildError::SocFeatureTargetMismatch {
                feature: spec.feature_name,
                expected_arch: spec.expected_arch,
                expected_triple: spec.expected_triple,
                actual_arch: target_arch.to_owned(),
                actual_triple: triple.to_owned(),
            },
        )?;
        return Ok(TargetAction::EmitLinkerScript(spec.soc));
    }

    match (target_arch, triple) {
        ("xtensa", SUPPORTED_XTENSA_TARGET) => Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32)),
        ("xtensa", SUPPORTED_ESP32S2_TARGET) => Err(BuildError::MissingSocFeatureForTarget {
            triple: triple.to_owned(),
            required_feature: "esp32s2",
        }),
        ("xtensa", SUPPORTED_ESP32S3_TARGET) => Err(BuildError::MissingSocFeatureForTarget {
            triple: triple.to_owned(),
            required_feature: "esp32s3",
        }),
        ("riscv32", SUPPORTED_ESP32C3_TARGET) => {
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C3))
        }
        ("riscv32", SUPPORTED_ESP32C6_TARGET) => {
            Ok(TargetAction::EmitLinkerScript(SocTarget::Esp32C6))
        }
        _ => Err(BuildError::UnsupportedTarget {
            arch: target_arch.to_owned(),
            triple: triple.to_owned(),
        }),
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
        RISCV_EXTRA_SECTIONS
    } else {
        XTENSA_EXTRA_SECTIONS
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
         {rom_provides}{NON_ESP32_IRAM_SECTION}\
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
         \x20 _stack_size = 0x{BOOTLOADER_STACK_SIZE:X};\n\
         \x20 _stack_guard = 0x{BOOTLOADER_STACK_GUARD_BYTES:X};\n\
         \x20 _stack_bottom = _stack_top - _stack_size;\n\
         \x20 ASSERT((_stack_top & 0xF) == 0, \"_stack_top must be 16-byte aligned\")\n\
         \x20 ASSERT(_data_start >= 0x{dram_orig:08X}, \".dram.data below DRAM floor\")\n\
         \x20 ASSERT(_data_end <= _bss_start, \".dram.data overlaps .bss\")\n\
         \x20 ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom, \"dram_seg stack\")\n\
         \x20 ASSERT(_bss_end <= _stack_bottom - _stack_guard, \".bss encroaches stack guard\")\n\
         \x20 ASSERT(_data_end <= _stack_bottom - _stack_guard, \".dram.data encroaches guard\")\n\
         \x20 .comment 0 : {{ KEEP(*(.comment)) }}\n\
         \x20 .note.esp_boot_cfg 0 (INFO) : {{ KEEP(*(.note.esp_boot_cfg)) }}\n\
         {extra_arch}{NON_ESP32_TAIL_SECTIONS}"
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

fn ranges_overlap(a_start: u32, a_end: u32, b_start: u32, b_end: u32) -> bool {
    a_start < b_end && b_start < a_end
}

fn address_in_reserved_segments(soc: SocTarget, addr: u32) -> Result<bool, BuildError> {
    let iram_orig = soc.iram_origin();
    let iram_end = iram_orig
        .checked_add(soc.iram_len())
        .ok_or(BuildError::UnboundedDramSeg)?;
    let dram_orig = soc.dram_origin();
    let dram_end = dram_orig
        .checked_add(soc.dram_len())
        .ok_or(BuildError::UnboundedDramSeg)?;
    let stack_top = soc.stack_top();
    let stack_bottom = stack_top
        .checked_sub(BOOTLOADER_STACK_SIZE)
        .ok_or(BuildError::MissingStackBoundAssert)?;

    let addr_end = addr.saturating_add(1);
    if ranges_overlap(addr, addr_end, iram_orig, iram_end)
        || ranges_overlap(addr, addr_end, stack_bottom, stack_top)
        || ranges_overlap(addr, addr_end, dram_orig, dram_end)
    {
        return Ok(true);
    }
    if let Some(alias_offset) = soc.iram_to_dram_alias_offset() {
        let alias_start = iram_orig
            .checked_sub(alias_offset)
            .ok_or(BuildError::UnboundedDramSeg)?;
        let alias_end = iram_end
            .checked_sub(alias_offset)
            .ok_or(BuildError::UnboundedDramSeg)?;
        if ranges_overlap(addr, addr_end, alias_start, alias_end) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_soc_geometry(soc: SocTarget) -> Result<(), BuildError> {
    let iram_orig = soc.iram_origin();
    let iram_len = soc.iram_len();
    let iram_end = iram_orig
        .checked_add(iram_len)
        .ok_or(BuildError::UnboundedDramSeg)?;
    let dram_orig = soc.dram_origin();
    let dram_len = soc.dram_len();
    let dram_end = dram_orig
        .checked_add(dram_len)
        .ok_or(BuildError::UnboundedDramSeg)?;
    let stack_top = soc.stack_top();
    let stack_bottom = stack_top
        .checked_sub(BOOTLOADER_STACK_SIZE)
        .ok_or(BuildError::MissingStackBoundAssert)?;

    ensure((stack_top & 0xF) == 0, BuildError::MissingStackBoundAssert)?;
    ensure(dram_end <= stack_bottom, BuildError::UnboundedDramSeg)?;
    ensure(
        !ranges_overlap(iram_orig, iram_end, stack_bottom, stack_top),
        BuildError::UnboundedDramSeg,
    )?;
    ensure(
        !ranges_overlap(iram_orig, iram_end, dram_orig, dram_end),
        BuildError::UnboundedDramSeg,
    )?;

    if let Some(alias_offset) = soc.iram_to_dram_alias_offset() {
        let alias_start = iram_orig
            .checked_sub(alias_offset)
            .ok_or(BuildError::UnboundedDramSeg)?;
        let alias_end = iram_end
            .checked_sub(alias_offset)
            .ok_or(BuildError::UnboundedDramSeg)?;
        ensure(
            !ranges_overlap(alias_start, alias_end, stack_bottom, stack_top),
            BuildError::UnboundedDramSeg,
        )?;
        ensure(
            !ranges_overlap(alias_start, alias_end, dram_orig, dram_end),
            BuildError::UnboundedDramSeg,
        )?;
    }

    Ok(())
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let hex = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))?;
    u32::from_str_radix(hex, 16).ok()
}

fn parse_memory_segment(script: &str, name: &str, attrs: &str) -> Option<(u32, u32)> {
    for line in script.lines() {
        let trimmed = line.trim();
        let Some(after_name) = trimmed.strip_prefix(name) else {
            continue;
        };
        let rest = after_name.trim_start();
        let Some(after_attrs) = rest.strip_prefix(attrs) else {
            continue;
        };
        let Some((_, rhs)) = after_attrs.split_once(':') else {
            continue;
        };
        let Some((orig_part, len_part)) = rhs.split_once(',') else {
            continue;
        };
        let orig_val = orig_part
            .trim()
            .strip_prefix("ORIGIN")?
            .trim()
            .strip_prefix('=')?;
        let len_val = len_part
            .trim()
            .strip_prefix("LENGTH")?
            .trim()
            .strip_prefix('=')?;
        let origin = parse_hex_u32(orig_val)?;
        let length = parse_hex_u32(len_val)?;
        return Some((origin, length));
    }
    None
}

fn parse_linker_assignment_hex(script: &str, symbol: &str) -> Option<u32> {
    for line in script.lines() {
        let trimmed = line.trim();
        let Some(after_sym) = trimmed.strip_prefix(symbol) else {
            continue;
        };
        let Some(after_eq) = after_sym.trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(expr) = after_eq.trim().strip_suffix(';') else {
            continue;
        };
        if let Some(val) = parse_hex_u32(expr) {
            return Some(val);
        }
    }
    None
}

fn parse_provide_line(line: &str) -> Option<(&str, u32)> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix("PROVIDE(")?.strip_suffix(");")?;
    let (sym, addr_str) = inner.split_once('=')?;
    let sym = sym.trim();
    if sym.is_empty() {
        return None;
    }
    let addr = parse_hex_u32(addr_str)?;
    Some((sym, addr))
}

fn validate_rom_symbols(soc: SocTarget, script: &str) -> Result<(), BuildError> {
    if soc != SocTarget::Esp32 {
        const FORBIDDEN_ALIASES: [&str; 13] = [
            "Cache_Read_Disable_rom",
            "Cache_Read_Enable_rom",
            "Cache_Read_Init_rom",
            "Cache_Flush_rom",
            "mmu_init = Cache_MMU_Init",
            "cache_flash_mmu_set_rom",
            "calc_rtc_memory_crc = rtc_get_reset_reason",
            "rom_i2c_writeReg = ets_update_cpu_frequency_rom",
            "ets_efuse_get_spiconfig = rtc_get_reset_reason",
            "g_rom_flashchip",
            "g_rom_spiflash_dummy_len_plus",
            "0x3ffae270",
            "0x3ffae290",
        ];
        for forbidden in FORBIDDEN_ALIASES {
            ensure(!script.contains(forbidden), BuildError::InvalidRomSymbols)?;
        }
    }

    for expected_line in soc.rom_provides().lines() {
        let trimmed = expected_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (_sym, addr) = parse_provide_line(trimmed).ok_or(BuildError::InvalidRomSymbols)?;
        ensure(script.contains(trimmed), BuildError::InvalidRomSymbols)?;
        ensure(
            !address_in_reserved_segments(soc, addr)?,
            BuildError::InvalidRomSymbols,
        )?;
    }

    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("PROVIDE(") {
            let (_sym, addr) = parse_provide_line(trimmed).ok_or(BuildError::InvalidRomSymbols)?;
            ensure(
                !address_in_reserved_segments(soc, addr)?,
                BuildError::InvalidRomSymbols,
            )?;
        }
    }

    Ok(())
}

fn validate_soc_linker_script(soc: SocTarget, script: &str) -> Result<(), BuildError> {
    validate_soc_geometry(soc)?;

    ensure(
        !script.contains("iram_seg (RWX)"),
        BuildError::WritableIramSeg,
    )?;
    let (iram_orig, iram_len) =
        parse_memory_segment(script, "iram_seg", "(RX)").ok_or(BuildError::WritableIramSeg)?;
    ensure(
        iram_orig == soc.iram_origin() && iram_len == soc.iram_len(),
        BuildError::WritableIramSeg,
    )?;

    let (dram_orig, dram_len) =
        parse_memory_segment(script, "dram_seg", "(RW)").ok_or(BuildError::UnboundedDramSeg)?;
    let dram_end = dram_orig
        .checked_add(dram_len)
        .ok_or(BuildError::UnboundedDramSeg)?;
    let stack_top = parse_linker_assignment_hex(script, "_stack_top")
        .ok_or(BuildError::MissingStackBoundAssert)?;
    let stack_size = parse_linker_assignment_hex(script, "_stack_size")
        .ok_or(BuildError::MissingStackBoundAssert)?;
    let stack_guard = parse_linker_assignment_hex(script, "_stack_guard")
        .ok_or(BuildError::MissingStackBoundAssert)?;
    let stack_bottom = stack_top
        .checked_sub(stack_size)
        .ok_or(BuildError::MissingStackBoundAssert)?;
    ensure(
        dram_orig == soc.dram_origin() && dram_len == soc.dram_len() && dram_end <= stack_bottom,
        BuildError::UnboundedDramSeg,
    )?;

    ensure(
        script.lines().any(|line| line.trim() == "ENTRY(_start)"),
        BuildError::InvalidRomSymbols,
    )?;

    let data_pos = script.find(".dram.data : ALIGN(16)");
    let bss_pos = script.find(".bss (NOLOAD) : ALIGN(8)");
    let ordered = matches!((data_pos, bss_pos), (Some(d), Some(b)) if d < b);
    ensure(
        ordered && !script.contains(". = MAX(., "),
        BuildError::InvalidDramSectionOrder,
    )?;

    let dram_floor_assert = format!("ASSERT(_data_start >= 0x{dram_orig:08X}");
    ensure(
        script.contains(&dram_floor_assert) && script.contains("ASSERT(_data_end <= _bss_start"),
        BuildError::MissingDramFloorAssert,
    )?;

    ensure(
        stack_size == BOOTLOADER_STACK_SIZE
            && stack_guard >= BOOTLOADER_STACK_GUARD_BYTES
            && (stack_top & 0xF) == 0
            && stack_top == soc.stack_top()
            && script.contains("_stack_bottom = _stack_top - _stack_size;")
            && script.contains("ASSERT((_stack_top & 0xF) == 0")
            && script.contains("ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom")
            && script.contains("ASSERT(_bss_end <= _stack_bottom - _stack_guard")
            && script.contains("ASSERT(_data_end <= _stack_bottom - _stack_guard"),
        BuildError::MissingStackBoundAssert,
    )?;

    ensure(
        script.contains(".comment 0 : { KEEP(*(.comment)) }")
            && script.contains(".note.esp_boot_cfg 0 (INFO) : { KEEP(*(.note.esp_boot_cfg)) }"),
        BuildError::MissingCommentSection,
    )?;
    validate_rom_symbols(soc, script)
}

const BOOT_ENV_VARS: [&str; 14] = [
    "ESP_BOOT_PART_OFFSET",
    "ESP_BOOT_MD5_POLICY",
    "ESP_BOOT_FACTORY_GPIO",
    "ESP_BOOT_FACTORY_LEVEL",
    "ESP_BOOT_TEST_GPIO",
    "ESP_BOOT_TEST_LEVEL",
    "ESP_BOOT_HOLD_TIME_SEC",
    "ESP_BOOT_ERASE_OTA",
    "ESP_BOOT_ERASE_LABELS",
    "ESP_BOOT_SKIP_VALIDATE",
    "ESP_BOOT_ENC_RELEASE_MODE",
    "ESP_BOOT_UART_NUM",
    "ESP_BOOT_UART_TX_GPIO",
    "ESP_BOOT_SBV1_PUBKEY_PATH",
];

fn parse_u32_hex_or_dec(raw: &str, name: &str) -> Result<u32, BuildError> {
    let trimmed = raw.trim();
    ensure(
        !trimmed.is_empty(),
        BuildError::InvalidBootEnv(format!("{name} is empty")),
    )?;
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u32>()
    };
    val.map_err(|_| BuildError::InvalidBootEnv(format!("invalid {name}: '{trimmed}'")))
}

const MAX_ANY_SOC_GPIO_PIN: u8 = 54;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinCapability {
    InputOrStrap,
    OutputCapable,
}

fn validate_soc_gpio(
    soc: Option<SocTarget>,
    pin: u32,
    name: &str,
    capability: PinCapability,
) -> Result<u8, BuildError> {
    let max_pin = match soc {
        Some(target) => target.max_gpio_pin(),
        None => MAX_ANY_SOC_GPIO_PIN,
    };
    ensure(
        pin <= u32::from(max_pin),
        BuildError::InvalidBootEnv(format!("{name} pin {pin} > {max_pin}")),
    )?;
    let pin_u8 = u8::try_from(pin)
        .map_err(|_| BuildError::InvalidBootEnv(format!("{name} pin {pin} > {max_pin}")))?;
    let Some(target) = soc else {
        return Ok(pin_u8);
    };
    let bit = 1u64 << pin_u8;
    ensure(
        (target.spi_flash_gpio_mask() & bit) == 0,
        BuildError::InvalidBootEnv(format!(
            "{name} pin {pin_u8} is reserved for SPI0/SPI1 flash"
        )),
    )?;
    ensure(
        (target.valid_gpio_mask() & bit) != 0,
        BuildError::InvalidBootEnv(format!("{name} pin {pin_u8} does not exist on target SoC")),
    )?;
    if capability == PinCapability::OutputCapable {
        ensure(
            (target.valid_output_gpio_mask() & bit) != 0,
            BuildError::InvalidBootEnv(format!("{name} pin {pin_u8} is input-only on target SoC")),
        )?;
    }
    Ok(pin_u8)
}

fn parse_opt_gpio(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
    soc: Option<SocTarget>,
    factory_reset_enabled: bool,
) -> Result<Option<u8>, BuildError> {
    ensure(
        !name.is_empty(),
        BuildError::InvalidBootEnv("empty GPIO variable name".to_owned()),
    )?;
    let Some(raw) = get(name) else {
        return Ok(None);
    };
    ensure(
        factory_reset_enabled,
        BuildError::InvalidBootEnv(format!("{name} requires feature profile-factory-reset")),
    )?;
    let pin = parse_u32_hex_or_dec(&raw, name)?;
    Ok(Some(validate_soc_gpio(
        soc,
        pin,
        name,
        PinCapability::InputOrStrap,
    )?))
}

fn parse_opt_uart_gpio(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
    soc: Option<SocTarget>,
    capability: PinCapability,
) -> Result<Option<u8>, BuildError> {
    ensure(
        !name.is_empty(),
        BuildError::InvalidBootEnv("empty UART GPIO variable name".to_owned()),
    )?;
    let Some(raw) = get(name) else {
        return Ok(None);
    };
    let pin = parse_u32_hex_or_dec(&raw, name)?;
    Ok(Some(validate_soc_gpio(soc, pin, name, capability)?))
}

fn parse_trigger_level(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
    factory_reset_enabled: bool,
) -> Result<&'static str, BuildError> {
    ensure(
        !name.is_empty(),
        BuildError::InvalidBootEnv("empty trigger level variable name".to_owned()),
    )?;
    let Some(raw) = get(name) else {
        return Ok("PinTriggerLevel::ActiveLow");
    };
    ensure(
        factory_reset_enabled,
        BuildError::InvalidBootEnv(format!("{name} requires feature profile-factory-reset")),
    )?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "activelow" | "active_low" | "low" | "0" => Ok("PinTriggerLevel::ActiveLow"),
        "activehigh" | "active_high" | "high" | "1" => Ok("PinTriggerLevel::ActiveHigh"),
        other => Err(BuildError::InvalidBootEnv(format!(
            "invalid {name}: '{other}'"
        ))),
    }
}

fn parse_erase_labels(
    raw: Option<String>,
    factory_reset_enabled: bool,
) -> Result<([[u8; 16]; 8], u8), BuildError> {
    let mut labels = [[0u8; 16]; 8];
    let Some(text) = raw else {
        return Ok((labels, 0));
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok((labels, 0));
    }
    ensure(
        factory_reset_enabled,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_ERASE_LABELS requires feature profile-factory-reset".to_owned(),
        ),
    )?;
    let mut count = 0usize;
    for part in trimmed.split(',') {
        let item = part.trim();
        ensure(
            !item.is_empty(),
            BuildError::InvalidBootEnv("empty erase label".to_owned()),
        )?;
        ensure(
            count < 8,
            BuildError::InvalidBootEnv("more than 8 ESP_BOOT_ERASE_LABELS".to_owned()),
        )?;
        let bytes = item.as_bytes();
        ensure(
            bytes.len() <= 16,
            BuildError::InvalidBootEnv(format!("erase label '{item}' > 16 bytes")),
        )?;
        if let Some(dst) = labels.get_mut(count).and_then(|r| r.get_mut(..bytes.len())) {
            dst.copy_from_slice(bytes);
        }
        count += 1;
    }
    let count_u8 = u8::try_from(count)
        .map_err(|_| BuildError::InvalidBootEnv("more than 8 ESP_BOOT_ERASE_LABELS".to_owned()))?;
    Ok((labels, count_u8))
}

fn parse_part_offset(
    boot_offset: u32,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<u32, BuildError> {
    let part_offset = match get("ESP_BOOT_PART_OFFSET") {
        Some(raw) => parse_u32_hex_or_dec(&raw, "ESP_BOOT_PART_OFFSET")?,
        None => 0x8000,
    };
    let min_offset = boot_offset.saturating_add(0x2000);
    ensure(
        part_offset.is_multiple_of(0x1000),
        BuildError::InvalidBootEnv(format!(
            "ESP_BOOT_PART_OFFSET=0x{part_offset:X} out of range"
        )),
    )?;
    ensure(
        part_offset >= min_offset && part_offset <= 0x20000,
        BuildError::InvalidBootEnv(format!(
            "ESP_BOOT_PART_OFFSET=0x{part_offset:X} out of range"
        )),
    )?;
    Ok(part_offset)
}

fn validate_distinct_gpio_assignments(
    assignments: [(&str, Option<u8>); 4],
) -> Result<(), BuildError> {
    for i in 0..4 {
        let Some((name_a, Some(pin_a))) = assignments.get(i).copied() else {
            continue;
        };
        for j in 0..4 {
            if j <= i {
                continue;
            }
            let Some((name_b, Some(pin_b))) = assignments.get(j).copied() else {
                continue;
            };
            ensure(
                pin_a != pin_b,
                BuildError::InvalidBootEnv(format!(
                    "{name_a} and {name_b} cannot use the same GPIO {pin_a}"
                )),
            )?;
        }
    }
    Ok(())
}

fn parse_boot_env(
    boot_offset: u32,
    soc: Option<SocTarget>,
    feats: BootFeatures,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<ParsedBootEnv, BuildError> {
    let part_offset = parse_part_offset(boot_offset, get)?;
    let md5_policy = match get("ESP_BOOT_MD5_POLICY").as_deref().map(str::trim) {
        None => "Md5Policy::Mandatory",
        Some(s) if s.eq_ignore_ascii_case("mandatory") => "Md5Policy::Mandatory",
        Some(s) if s.eq_ignore_ascii_case("optional") => "Md5Policy::Optional",
        Some(other) => {
            return Err(BuildError::InvalidBootEnv(format!(
                "invalid MD5 policy '{other}'"
            )));
        }
    };
    let factory_gpio = parse_opt_gpio(get, "ESP_BOOT_FACTORY_GPIO", soc, feats.factory_reset())?;
    let test_gpio = parse_opt_gpio(get, "ESP_BOOT_TEST_GPIO", soc, feats.factory_reset())?;
    let factory_level = parse_trigger_level(get, "ESP_BOOT_FACTORY_LEVEL", feats.factory_reset())?;
    let test_level = parse_trigger_level(get, "ESP_BOOT_TEST_LEVEL", feats.factory_reset())?;
    let hold_time_sec = parse_hold_time_sec(get)?;
    let erase_ota = parse_erase_ota(get, feats.factory_reset())?;
    let (erase_labels, erase_label_count) =
        parse_erase_labels(get("ESP_BOOT_ERASE_LABELS"), feats.factory_reset())?;
    let skip_validate = parse_skip_validate(get, feats.fast_deepsleep())?;
    let enc_release_mode = parse_enc_release_mode(get, feats.flash_enc())?;
    let (uart_num, uart_transmit_pin, uart_receive_pin, uart_baud) = parse_uart_env(soc, get)?;
    validate_distinct_gpio_assignments([
        ("ESP_BOOT_FACTORY_GPIO", factory_gpio),
        ("ESP_BOOT_TEST_GPIO", test_gpio),
        ("ESP_BOOT_UART_TX_GPIO", uart_transmit_pin),
        ("ESP_BOOT_UART_RX_GPIO", uart_receive_pin),
    ])?;
    let sbv1_pubkey = parse_sbv1_pubkey_env(get, feats.secboot_v1())?;
    Ok(ParsedBootEnv {
        part_offset,
        md5_policy,
        factory_gpio,
        factory_level,
        test_gpio,
        test_level,
        hold_time_sec,
        erase_ota,
        erase_labels,
        erase_label_count,
        skip_validate,
        enc_release_mode,
        uart_num,
        uart_tx_gpio: uart_transmit_pin,
        uart_rx_gpio: uart_receive_pin,
        uart_baud,
        sbv1_pubkey,
    })
}

fn parse_hold_time_sec(get: &dyn Fn(&str) -> Option<String>) -> Result<u8, BuildError> {
    let Some(raw) = get("ESP_BOOT_HOLD_TIME_SEC") else {
        return Ok(5);
    };
    let sec = parse_u32_hex_or_dec(&raw, "ESP_BOOT_HOLD_TIME_SEC")?;
    ensure(
        (1..=60).contains(&sec),
        BuildError::InvalidBootEnv(format!("ESP_BOOT_HOLD_TIME_SEC={sec} not in 1..=60")),
    )?;
    let sec_u8 = u8::try_from(sec).map_err(|_| {
        BuildError::InvalidBootEnv(format!("ESP_BOOT_HOLD_TIME_SEC={sec} not in 1..=60"))
    })?;
    Ok(sec_u8)
}

fn parse_erase_ota(
    get: &dyn Fn(&str) -> Option<String>,
    factory_reset_enabled: bool,
) -> Result<&'static str, BuildError> {
    let Some(raw) = get("ESP_BOOT_ERASE_OTA") else {
        return Ok("EraseOtaPolicy::KeepOtadata");
    };
    ensure(
        factory_reset_enabled,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_ERASE_OTA requires feature profile-factory-reset".to_owned(),
        ),
    )?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "keepotadata" | "keep" | "0" => Ok("EraseOtaPolicy::KeepOtadata"),
        "eraseotadata" | "erase" | "1" => Ok("EraseOtaPolicy::EraseOtadata"),
        other => Err(BuildError::InvalidBootEnv(format!(
            "invalid ESP_BOOT_ERASE_OTA '{other}'"
        ))),
    }
}

fn parse_skip_validate(
    get: &dyn Fn(&str) -> Option<String>,
    fast_deepsleep_enabled: bool,
) -> Result<&'static str, BuildError> {
    let Some(raw) = get("ESP_BOOT_SKIP_VALIDATE") else {
        return Ok("SkipValidatePolicy::Never");
    };
    let policy = match raw.trim().to_ascii_lowercase().as_str() {
        "never" => "SkipValidatePolicy::Never",
        "deepsleep" | "deep_sleep" => "SkipValidatePolicy::DeepSleep",
        "poweron" | "power_on" => "SkipValidatePolicy::PowerOn",
        "always" => "SkipValidatePolicy::Always",
        other => {
            return Err(BuildError::InvalidBootEnv(format!(
                "invalid SKIP_VALIDATE '{other}'"
            )));
        }
    };
    ensure(
        policy == "SkipValidatePolicy::Never" || fast_deepsleep_enabled,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_SKIP_VALIDATE requires feature profile-fast-deepsleep".to_owned(),
        ),
    )?;
    Ok(policy)
}

fn parse_enc_release_mode(
    get: &dyn Fn(&str) -> Option<String>,
    flash_enc_enabled: bool,
) -> Result<&'static str, BuildError> {
    let Some(raw) = get("ESP_BOOT_ENC_RELEASE_MODE") else {
        return Ok("FlashEncReleaseMode::Disabled");
    };
    let mode = match raw.trim().to_ascii_lowercase().as_str() {
        "disabled" => "FlashEncReleaseMode::Disabled",
        "development" | "dev" => "FlashEncReleaseMode::Development",
        "release" => "FlashEncReleaseMode::Release",
        other => {
            return Err(BuildError::InvalidBootEnv(format!(
                "invalid ENC_RELEASE_MODE '{other}'"
            )));
        }
    };
    ensure(
        mode == "FlashEncReleaseMode::Disabled" || flash_enc_enabled,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_ENC_RELEASE_MODE requires feature profile-flash-enc".to_owned(),
        ),
    )?;
    Ok(mode)
}

fn parse_uart_env(
    soc: Option<SocTarget>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<(u8, Option<u8>, Option<u8>, u32), BuildError> {
    let uart_num = match get("ESP_BOOT_UART_NUM") {
        Some(raw) => parse_u32_hex_or_dec(&raw, "ESP_BOOT_UART_NUM")?,
        None => 0,
    };
    ensure(
        uart_num <= 1,
        BuildError::InvalidBootEnv(format!("UART num {uart_num} > 1")),
    )?;
    let tx = parse_opt_uart_gpio(
        get,
        "ESP_BOOT_UART_TX_GPIO",
        soc,
        PinCapability::OutputCapable,
    )?;
    let rx = parse_opt_uart_gpio(
        get,
        "ESP_BOOT_UART_RX_GPIO",
        soc,
        PinCapability::InputOrStrap,
    )?;
    let tx_rx_distinct = !matches!((tx, rx), (Some(tx_pin), Some(rx_pin)) if tx_pin == rx_pin);
    ensure(
        tx_rx_distinct,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_UART_TX_GPIO and ESP_BOOT_UART_RX_GPIO cannot use the same pin".to_owned(),
        ),
    )?;
    let baud = match get("ESP_BOOT_UART_BAUD") {
        Some(raw) => parse_u32_hex_or_dec(&raw, "ESP_BOOT_UART_BAUD")?,
        None => 115_200,
    };
    ensure(
        (9_600..=5_000_000).contains(&baud),
        BuildError::InvalidBootEnv(format!("UART baud {baud} out of range")),
    )?;
    let uart_u8 = u8::try_from(uart_num)
        .map_err(|_| BuildError::InvalidBootEnv(format!("UART num {uart_num} > 1")))?;
    Ok((uart_u8, tx, rx, baud))
}

const P256_SPKI_DER_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

fn parse_sbv1_pubkey_bytes(bytes: &[u8]) -> Result<[u8; 64], BuildError> {
    let raw = if bytes.len() == 64 {
        bytes
    } else if bytes.len() == 91 {
        let prefix = bytes
            .get(..27)
            .ok_or_else(|| BuildError::InvalidBootEnv("malformed SPKI DER header".to_owned()))?;
        ensure(
            prefix == P256_SPKI_DER_PREFIX,
            BuildError::InvalidBootEnv("invalid P-256 SPKI DER header".to_owned()),
        )?;
        bytes
            .get(27..91)
            .ok_or_else(|| BuildError::InvalidBootEnv("truncated P-256 SPKI DER key".to_owned()))?
    } else {
        return Err(BuildError::InvalidBootEnv(format!(
            "ESP_BOOT_SBV1_PUBKEY_PATH length {} is not 64 or 91",
            bytes.len()
        )));
    };
    let mut out = [0u8; 64];
    out.copy_from_slice(raw);
    Ok(out)
}

fn parse_sbv1_pubkey_env(
    get: &dyn Fn(&str) -> Option<String>,
    secboot_v1_enabled: bool,
) -> Result<Option<[u8; 64]>, BuildError> {
    let Some(path_raw) = get("ESP_BOOT_SBV1_PUBKEY_PATH") else {
        return Ok(None);
    };
    ensure(
        secboot_v1_enabled,
        BuildError::InvalidBootEnv(
            "ESP_BOOT_SBV1_PUBKEY_PATH requires feature profile-secboot-v1".to_owned(),
        ),
    )?;
    let trimmed = path_raw.trim();
    ensure(
        !trimmed.is_empty(),
        BuildError::InvalidBootEnv("ESP_BOOT_SBV1_PUBKEY_PATH is empty".to_owned()),
    )?;
    println!("cargo:rerun-if-changed={trimmed}");
    let bytes = fs::read(trimmed)
        .map_err(|err| BuildError::InvalidBootEnv(format!("failed to read '{trimmed}': {err}")))?;
    Ok(Some(parse_sbv1_pubkey_bytes(&bytes)?))
}

fn format_erase_labels_rs(rows: &[[u8; 16]; 8]) -> String {
    let mut out = String::from("[\n");
    for row in rows {
        out.push_str("        [");
        for (idx, b) in row.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{b}");
        }
        out.push_str("],\n");
    }
    out.push_str("    ]");
    out
}

fn format_opt_pubkey_rs(key_opt: Option<[u8; 64]>) -> String {
    let Some(key) = key_opt else {
        return String::from("None");
    };
    let mut out = String::from("Some([");
    for (idx, b) in key.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{b}");
    }
    out.push_str("])");
    out
}

fn format_u32_underscored(val: u32) -> String {
    let digits = val.to_string();
    let bytes = digits.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, &ch) in bytes.iter().enumerate().take(10) {
        let remaining = len.saturating_sub(idx);
        if idx > 0 && remaining.is_multiple_of(3) {
            out.push('_');
        }
        out.push(char::from(ch));
    }
    out
}

fn render_boot_cfg_rs(cfg: &ParsedBootEnv) -> String {
    let labels_src = format_erase_labels_rs(&cfg.erase_labels);
    let sbv1_src = format_opt_pubkey_rs(cfg.sbv1_pubkey);
    let baud_src = format_u32_underscored(cfg.uart_baud);
    format!(
        "BootCompileConfig {{\n\
         \x20   part_offset: 0x{:X},\n\
         \x20   md5_policy: {},\n\
         \x20   factory_gpio: {:?},\n\
         \x20   factory_level: {},\n\
         \x20   test_gpio: {:?},\n\
         \x20   test_level: {},\n\
         \x20   hold_time_sec: {},\n\
         \x20   erase_ota: {},\n\
         \x20   erase_labels: {labels_src},\n\
         \x20   erase_label_count: {},\n\
         \x20   skip_validate: {},\n\
         \x20   enc_release_mode: {},\n\
         \x20   uart_num: {},\n\
         \x20   uart_tx_gpio: {:?},\n\
         \x20   uart_rx_gpio: {:?},\n\
         \x20   uart_baud: {baud_src},\n\
         \x20   sbv1_pubkey: {sbv1_src},\n\
         }}\n",
        cfg.part_offset,
        cfg.md5_policy,
        cfg.factory_gpio,
        cfg.factory_level,
        cfg.test_gpio,
        cfg.test_level,
        cfg.hold_time_sec,
        cfg.erase_ota,
        cfg.erase_label_count,
        cfg.skip_validate,
        cfg.enc_release_mode,
        cfg.uart_num,
        cfg.uart_tx_gpio,
        cfg.uart_rx_gpio,
    )
}

fn write_boot_cfg_rs(out_dir: &Path, cfg: &ParsedBootEnv) -> Result<(), BuildError> {
    let cfg_path = out_dir.join("boot_cfg.rs");
    let body = render_boot_cfg_rs(cfg);
    fs::write(&cfg_path, body).map_err(|err| BuildError::WriteLinkerScript {
        path: cfg_path,
        detail: err.to_string(),
    })
}

fn active_boot_features() -> BootFeatures {
    let mut mask = 0u8;
    if env::var_os("CARGO_FEATURE_PROFILE_FLASH_ENC").is_some() {
        mask |= BootFeatures::FLASH_ENC;
    }
    if env::var_os("CARGO_FEATURE_PROFILE_FACTORY_RESET").is_some() {
        mask |= BootFeatures::FACTORY_RESET;
    }
    if env::var_os("CARGO_FEATURE_PROFILE_FAST_DEEPSLEEP").is_some() {
        mask |= BootFeatures::FAST_DEEPSLEEP;
    }
    if env::var_os("CARGO_FEATURE_PROFILE_SECBOOT_V1").is_some() {
        mask |= BootFeatures::SECBOOT_V1;
    }
    BootFeatures(mask)
}

fn run() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=TARGET");
    for key in BOOT_ENV_VARS {
        println!("cargo:rerun-if-env-changed={key}");
    }
    println!("cargo:rerun-if-env-changed=ESP_BOOT_UART_RX_GPIO");
    println!("cargo:rerun-if-env-changed=ESP_BOOT_UART_BAUD");

    let out_dir_raw = env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?;
    let out_dir = validate_out_dir(&out_dir_raw)?;
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_triple = env::var("TARGET").ok();
    let action =
        resolve_target_action_with_features(&target_arch, target_triple.as_deref(), |k: &str| {
            env::var_os(k).is_some()
        })?;
    let soc_target = match action {
        TargetAction::EmitLinkerScript(soc) => Some(soc),
        TargetAction::SkipHost => None,
    };
    let boot_offset = match soc_target {
        Some(soc) => soc.bootloader_flash_offset(),
        None => 0x1000,
    };
    let parsed_cfg = parse_boot_env(boot_offset, soc_target, active_boot_features(), &|k| {
        env::var(k).ok()
    })?;
    write_boot_cfg_rs(&out_dir, &parsed_cfg)?;
    write_active_hal_rs(&out_dir, &action)?;
    if let TargetAction::EmitLinkerScript(soc) = action {
        let script = render_linker_script(soc);
        validate_soc_linker_script(soc, &script)?;
        let _linkall_path = write_linker_script(&out_dir, &script)?;
        let search_directive = format_link_search_directive(&out_dir)?;
        println!("{search_directive}");
        emit_target_link_args(soc);
    }
    Ok(())
}

fn active_hal_spec(action: &TargetAction) -> (&'static str, &'static str, &'static str) {
    match action {
        TargetAction::SkipHost => ("hal_gen1_esp32", "Gen1", "None"),
        TargetAction::EmitLinkerScript(soc) => match soc {
            SocTarget::Esp32 => ("hal_gen1_esp32", "Gen1", "Some(SocFamily::Esp32)"),
            SocTarget::Esp32S2 => ("hal_gen2_extmem", "Gen2", "Some(SocFamily::Esp32S2)"),
            SocTarget::Esp32S3 => ("hal_gen2_extmem", "Gen2", "Some(SocFamily::Esp32S3)"),
            SocTarget::Esp32C2 => ("hal_gen2_extmem", "Gen2", "Some(SocFamily::Esp32C2)"),
            SocTarget::Esp32C3 => ("hal_gen2_extmem", "Gen2", "Some(SocFamily::Esp32C3)"),
            SocTarget::Esp32C5 => ("hal_gen3_pmu_lp", "Gen3", "Some(SocFamily::Esp32C5)"),
            SocTarget::Esp32C6 => ("hal_gen3_pmu_lp", "Gen3", "Some(SocFamily::Esp32C6)"),
            SocTarget::Esp32H2 => ("hal_gen3_pmu_lp", "Gen3", "Some(SocFamily::Esp32H2)"),
            SocTarget::Esp32P4 => ("hal_gen4_p4", "Gen4", "Some(SocFamily::Esp32P4)"),
        },
    }
}

fn write_active_hal_rs(out_dir: &Path, action: &TargetAction) -> Result<(), BuildError> {
    let out_dir_str = out_dir.to_str().ok_or(BuildError::InvalidOutDir)?;
    let _ = validate_out_dir(out_dir_str)?;
    let (mod_name, prefix, soc_family_expr) = active_hal_spec(action);
    let body = format!(
        "// Generated by build.rs; do not edit.\n\
         const BUILD_TARGET_SOC_FAMILY: Option<SocFamily> = {soc_family_expr};\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetWdtMmio = crate::{mod_name}::{prefix}WdtMmio;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetClockMmio = crate::{mod_name}::{prefix}ClockMmio;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetGpioMmio = crate::{mod_name}::{prefix}GpioMmio;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetCache = crate::rom_boundary::RomCache;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetCacheMask = crate::{mod_name}::{prefix}CacheMask;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetRamSink = crate::{mod_name}::{prefix}RamSink;\n\
         // DEVIATION R8-8: Bare-metal HAL aliases require target_arch cfg gating. \
         Approved by Jose Molina on 2026-12-13.\n\
         #[cfg(any(target_arch = \"xtensa\", target_arch = \"riscv32\"))]\n\
         pub type TargetEfuse = crate::rom_boundary::RomEfuse;\n"
    );
    let path = out_dir.join("active_hal.rs");
    fs::write(&path, body).map_err(|err| BuildError::WriteLinkerScript {
        path,
        detail: err.to_string(),
    })
}

fn emit_target_link_args(soc: SocTarget) {
    if soc.is_riscv() {
        println!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={LINKER_SCRIPT_LINK_ARG}");
        println!("cargo:rustc-link-arg={RISCV_ORPHAN_HANDLING_LINK_ARG}");
        println!("cargo:rustc-link-arg=-n");
    } else {
        // `.cargo/config.toml` already supplies `-nostartfiles` and
        // `-Tlinkall.x` for `xtensa-esp32-none-elf`.
        if !matches!(soc, SocTarget::Esp32) {
            for directive in bootloader_bin_link_arg_directives() {
                println!("{directive}");
            }
        }
        println!("cargo:rustc-link-arg={ORPHAN_HANDLING_LINK_ARG}");
        if soc != SocTarget::Esp32 {
            println!("cargo:rustc-link-arg=-Wl,-n");
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_script_bounds_dram_seg_with_stack_guard() {
        assert_eq!(validate_linker_script(LINKER_SCRIPT), Ok(()));
        assert!(LINKER_SCRIPT.contains("iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000"));
        assert!(LINKER_SCRIPT.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0"));
        assert!(LINKER_SCRIPT.contains("_stack_top = 0x3FFF7FF0;"));
        assert!(LINKER_SCRIPT.contains("_stack_size = 0x2000;"));
        assert!(LINKER_SCRIPT.contains("_stack_guard = 0x200;"));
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
            "ORIGIN = 0x3FFF0000, LENGTH = 0x5FC0",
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

        let unaligned_stack =
            LINKER_SCRIPT.replace("_stack_top = 0x3FFF7FF0;", "_stack_top = 0x3FFF7FF4;");
        assert_eq!(
            validate_linker_script(&unaligned_stack),
            Err(BuildError::MissingStackBoundAssert)
        );

        let zero_guard = LINKER_SCRIPT.replace("_stack_guard = 0x200;", "_stack_guard = 0x0;");
        assert_eq!(
            validate_linker_script(&zero_guard),
            Err(BuildError::MissingStackBoundAssert)
        );
    }

    #[test]
    fn validate_soc_linker_script_rejects_missing_entry_note_and_rom_symbols() {
        let s3 = render_linker_script(SocTarget::Esp32S3);
        let no_entry = s3.replace("ENTRY(_start)", "/* no entry */");
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32S3, &no_entry),
            Err(BuildError::InvalidRomSymbols)
        );

        let no_note = s3.replace(
            ".note.esp_boot_cfg 0 (INFO) : { KEEP(*(.note.esp_boot_cfg)) }",
            "/* no note */",
        );
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32S3, &no_note),
            Err(BuildError::MissingCommentSection)
        );

        let c3 = render_linker_script(SocTarget::Esp32C3);
        let missing_rom = c3.replace(
            "PROVIDE(esp_rom_spiflash_read = 0x40000130);",
            "/* missing */",
        );
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32C3, &missing_rom),
            Err(BuildError::InvalidRomSymbols)
        );

        let overlapping_rom = format!(
            "{c3}\nPROVIDE(bad_rom_sym = 0x{:08X});\n",
            SocTarget::Esp32C3.dram_origin()
        );
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32C3, &overlapping_rom),
            Err(BuildError::InvalidRomSymbols)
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
            Err(BuildError::MissingSocFeatureForTarget {
                triple: "xtensa-esp32s2-none-elf".to_owned(),
                required_feature: "esp32s2",
            })
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32s3-none-elf")),
            Err(BuildError::MissingSocFeatureForTarget {
                triple: "xtensa-esp32s3-none-elf".to_owned(),
                required_feature: "esp32s3",
            })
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
            Err(BuildError::UnsupportedTarget {
                arch: "xtensa".to_owned(),
                triple: "xtensa-esp8266-none-elf".to_owned(),
            })
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("riscv32imc-unknown-none-elf")),
            Err(BuildError::UnsupportedTarget {
                arch: "xtensa".to_owned(),
                triple: "riscv32imc-unknown-none-elf".to_owned(),
            })
        );
        assert_eq!(
            resolve_target_action("riscv32", Some("xtensa-esp32-none-elf")),
            Err(BuildError::UnsupportedTarget {
                arch: "riscv32".to_owned(),
                triple: "xtensa-esp32-none-elf".to_owned(),
            })
        );
        assert_eq!(
            resolve_target_action("xtensa", None),
            Err(BuildError::MissingTarget)
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("")),
            Err(BuildError::MissingTarget)
        );
        assert_eq!(
            resolve_target_action("x86_64", Some("x86_64-unknown-linux-gnu")),
            Ok(TargetAction::SkipHost)
        );
    }

    #[test]
    fn resolve_target_action_with_features_enforces_exclusivity_and_isa_parity() {
        let valid_cases = [
            (
                "CARGO_FEATURE_ESP32",
                "xtensa",
                "xtensa-esp32-none-elf",
                SocTarget::Esp32,
            ),
            (
                "CARGO_FEATURE_ESP32S2",
                "xtensa",
                "xtensa-esp32s2-none-elf",
                SocTarget::Esp32S2,
            ),
            (
                "CARGO_FEATURE_ESP32S3",
                "xtensa",
                "xtensa-esp32s3-none-elf",
                SocTarget::Esp32S3,
            ),
            (
                "CARGO_FEATURE_ESP32C2",
                "riscv32",
                "riscv32imc-unknown-none-elf",
                SocTarget::Esp32C2,
            ),
            (
                "CARGO_FEATURE_ESP32C3",
                "riscv32",
                "riscv32imc-unknown-none-elf",
                SocTarget::Esp32C3,
            ),
            (
                "CARGO_FEATURE_ESP32C5",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                SocTarget::Esp32C5,
            ),
            (
                "CARGO_FEATURE_ESP32C6",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                SocTarget::Esp32C6,
            ),
            (
                "CARGO_FEATURE_ESP32H2",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                SocTarget::Esp32H2,
            ),
            (
                "CARGO_FEATURE_ESP32P4",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                SocTarget::Esp32P4,
            ),
        ];
        for (feat, arch, triple, expected_soc) in valid_cases {
            assert_eq!(
                resolve_target_action_with_features(arch, Some(triple), |k| k == feat),
                Ok(TargetAction::EmitLinkerScript(expected_soc)),
                "expected {feat} on ({arch}, {triple}) to resolve to {expected_soc:?}"
            );
            assert_eq!(
                resolve_target_action_with_features(
                    "x86_64",
                    Some("x86_64-unknown-linux-gnu"),
                    |k| k == feat
                ),
                Ok(TargetAction::SkipHost)
            );
        }

        // Multiple SoC features must be rejected everywhere (including host).
        assert_eq!(
            resolve_target_action_with_features("xtensa", Some("xtensa-esp32-none-elf"), |k| {
                k == "CARGO_FEATURE_ESP32" || k == "CARGO_FEATURE_ESP32S3"
            }),
            Err(BuildError::MultipleSocFeatures(2))
        );
        assert_eq!(
            resolve_target_action_with_features(
                "riscv32",
                Some("riscv32imc-unknown-none-elf"),
                |k| k == "CARGO_FEATURE_ESP32C2" || k == "CARGO_FEATURE_ESP32C3"
            ),
            Err(BuildError::MultipleSocFeatures(2))
        );
        assert_eq!(
            resolve_target_action_with_features("x86_64", Some("x86_64-unknown-linux-gnu"), |k| {
                k == "CARGO_FEATURE_ESP32S2" || k == "CARGO_FEATURE_ESP32C6"
            }),
            Err(BuildError::MultipleSocFeatures(2))
        );

        // Feature-to-triple, cross-arch, and RISC-V ISA (+a vs no +a) mismatches.
        let mismatches = [
            (
                "CARGO_FEATURE_ESP32S3",
                "esp32s3",
                "xtensa",
                "xtensa-esp32s3-none-elf",
                "xtensa",
                "xtensa-esp32-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32",
                "esp32",
                "xtensa",
                "xtensa-esp32-none-elf",
                "xtensa",
                "xtensa-esp32s2-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32C2",
                "esp32c2",
                "riscv32",
                "riscv32imc-unknown-none-elf",
                "riscv32",
                "riscv32imac-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32C3",
                "esp32c3",
                "riscv32",
                "riscv32imc-unknown-none-elf",
                "riscv32",
                "riscv32imac-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32C5",
                "esp32c5",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                "riscv32",
                "riscv32imc-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32C6",
                "esp32c6",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                "riscv32",
                "riscv32imc-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32H2",
                "esp32h2",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                "riscv32",
                "riscv32imc-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32P4",
                "esp32p4",
                "riscv32",
                "riscv32imac-unknown-none-elf",
                "riscv32",
                "riscv32imc-unknown-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32C3",
                "esp32c3",
                "riscv32",
                "riscv32imc-unknown-none-elf",
                "xtensa",
                "xtensa-esp32-none-elf",
            ),
            (
                "CARGO_FEATURE_ESP32",
                "esp32",
                "xtensa",
                "xtensa-esp32-none-elf",
                "riscv32",
                "riscv32imc-unknown-none-elf",
            ),
        ];
        for (env_var, feature, exp_arch, exp_triple, act_arch, act_triple) in mismatches {
            assert_eq!(
                resolve_target_action_with_features(act_arch, Some(act_triple), |k| k == env_var),
                Err(BuildError::SocFeatureTargetMismatch {
                    feature,
                    expected_arch: exp_arch,
                    expected_triple: exp_triple,
                    actual_arch: act_arch.to_owned(),
                    actual_triple: act_triple.to_owned(),
                })
            );
        }

        assert_eq!(
            active_hal_spec(&TargetAction::SkipHost),
            ("hal_gen1_esp32", "Gen1", "None")
        );
        assert_eq!(
            active_hal_spec(&TargetAction::EmitLinkerScript(SocTarget::Esp32S3)),
            ("hal_gen2_extmem", "Gen2", "Some(SocFamily::Esp32S3)")
        );
    }

    #[test]
    fn all_soc_linker_scripts_pass_validation() {
        for soc in [
            SocTarget::Esp32,
            SocTarget::Esp32S2,
            SocTarget::Esp32S3,
            SocTarget::Esp32C2,
            SocTarget::Esp32C3,
            SocTarget::Esp32C5,
            SocTarget::Esp32C6,
            SocTarget::Esp32H2,
            SocTarget::Esp32P4,
        ] {
            let script = render_linker_script(soc);
            assert_eq!(validate_soc_linker_script(soc, &script), Ok(()));
        }
    }

    #[test]
    fn non_esp32_linker_scripts_reject_fake_aliases_and_verify_p4_symbols() {
        assert!(LINKER_SCRIPT.contains("PROVIDE(software_reset = 0x4000824c);"));
        assert!(LINKER_SCRIPT.contains("PROVIDE(crc32_le = 0x4005cfec);"));

        for soc in [
            SocTarget::Esp32S2,
            SocTarget::Esp32S3,
            SocTarget::Esp32C2,
            SocTarget::Esp32C3,
            SocTarget::Esp32C5,
            SocTarget::Esp32C6,
            SocTarget::Esp32H2,
            SocTarget::Esp32P4,
        ] {
            let script = render_linker_script(soc);
            assert!(!script.contains("cache_flash_mmu_set_rom"));
            assert!(!script.contains("mmu_init = Cache_MMU_Init"));
            assert!(!script.contains("Cache_Read_Disable_rom"));
            assert!(!script.contains("calc_rtc_memory_crc = rtc_get_reset_reason"));
            assert!(!script.contains("rom_i2c_writeReg = ets_update_cpu_frequency_rom"));
            assert!(!script.contains("ets_efuse_get_spiconfig = rtc_get_reset_reason"));
            assert!(!script.contains("0x3ffae270"));
            assert!(!script.contains("0x3ffae290"));
        }

        let p4 = render_linker_script(SocTarget::Esp32P4);
        assert!(p4.contains("PROVIDE(Cache_Disable_L1_CORE0_ICache = 0x4fc004d0);"));
        assert!(p4.contains("PROVIDE(Cache_Enable_L1_CORE0_ICache = 0x4fc004d4);"));
        assert!(p4.contains("PROVIDE(Cache_Invalidate_All = 0x4fc00404);"));
        assert!(p4.contains("PROVIDE(Cache_FLASH_MMU_Init = 0x4fc00510);"));
        assert!(p4.contains("PROVIDE(Cache_FLASH_MMU_Set = 0x4fc00518);"));

        let s3_fake_alias = format!(
            "{}\nPROVIDE(cache_flash_mmu_set_rom = Cache_MMU_Init);\n",
            render_linker_script(SocTarget::Esp32S3)
        );
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32S3, &s3_fake_alias),
            Err(BuildError::InvalidRomSymbols)
        );

        let c6_fake_flashchip = format!(
            "{}\nPROVIDE(g_rom_flashchip = 0x3ffae270);\n",
            render_linker_script(SocTarget::Esp32C6)
        );
        assert_eq!(
            validate_soc_linker_script(SocTarget::Esp32C6, &c6_fake_flashchip),
            Err(BuildError::InvalidRomSymbols)
        );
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

    #[test]
    fn config_parse_boot_env_defaults_and_rejects_invalid() {
        let empty = |_k: &str| -> Option<String> { None };
        let cfg = parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &empty,
        )
        .expect("default boot env should parse");
        assert_eq!(cfg.part_offset, 0x8000);
        assert_eq!(cfg.hold_time_sec, 5);
        assert_eq!(cfg.erase_label_count, 0);

        let unaligned = |k: &str| -> Option<String> {
            (k == "ESP_BOOT_PART_OFFSET").then(|| "0x8500".to_owned())
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &unaligned
        )
        .is_err());

        let too_low = |k: &str| -> Option<String> {
            (k == "ESP_BOOT_PART_OFFSET").then(|| "0x2000".to_owned())
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &too_low
        )
        .is_err());

        let too_high = |k: &str| -> Option<String> {
            (k == "ESP_BOOT_PART_OFFSET").then(|| "0x21000".to_owned())
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &too_high
        )
        .is_err());

        let too_many_labels = |k: &str| -> Option<String> {
            (k == "ESP_BOOT_ERASE_LABELS").then(|| "a,b,c,d,e,f,g,h,i".to_owned())
        };
        let reset_feats = BootFeatures(BootFeatures::FACTORY_RESET);
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            reset_feats,
            &too_many_labels
        )
        .is_err());

        let inactive_factory =
            |k: &str| -> Option<String> { (k == "ESP_BOOT_FACTORY_GPIO").then(|| "0".to_owned()) };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &inactive_factory
        )
        .is_err());
    }

    #[test]
    fn gpio_validation_enforces_per_soc_bounds_flash_pins_input_only_and_collisions() {
        let reset_feats = BootFeatures(BootFeatures::FACTORY_RESET);

        // Per-SoC upper bounds: rejected pin > max_gpio_pin, accepted valid pin.
        let invalid_bounds = [
            (SocTarget::Esp32C2, "21"),
            (SocTarget::Esp32C3, "22"),
            (SocTarget::Esp32H2, "28"),
            (SocTarget::Esp32C5, "29"),
            (SocTarget::Esp32C6, "31"),
            (SocTarget::Esp32, "40"),
            (SocTarget::Esp32S2, "47"),
            (SocTarget::Esp32S3, "49"),
            (SocTarget::Esp32P4, "55"),
        ];
        for (soc, pin) in invalid_bounds {
            let env = |k: &str| -> Option<String> {
                (k == "ESP_BOOT_UART_RX_GPIO").then(|| pin.to_owned())
            };
            assert!(
                parse_boot_env(soc.bootloader_flash_offset(), Some(soc), reset_feats, &env)
                    .is_err(),
                "expected {soc:?} to reject out-of-range pin {pin}"
            );
        }

        // ESP32-P4 permits pins 49..=54 for both UART TX/RX and strap GPIOs.
        for pin in ["49", "54"] {
            let env = |k: &str| -> Option<String> {
                match k {
                    "ESP_BOOT_UART_TX_GPIO" => Some(pin.to_owned()),
                    "ESP_BOOT_FACTORY_GPIO" => Some("0".to_owned()),
                    _ => None,
                }
            };
            let cfg = parse_boot_env(
                SocTarget::Esp32P4.bootloader_flash_offset(),
                Some(SocTarget::Esp32P4),
                reset_feats,
                &env,
            )
            .expect("ESP32-P4 should accept pins 49..=54");
            assert_eq!(cfg.uart_tx_gpio, Some(pin.parse::<u8>().unwrap()));
        }

        // Input-only pins: allowed for RX/strap, rejected for UART TX.
        for (soc, input_pin) in [
            (SocTarget::Esp32, "34"),
            (SocTarget::Esp32, "39"),
            (SocTarget::Esp32S2, "46"),
        ] {
            let rx_env = |k: &str| -> Option<String> {
                (k == "ESP_BOOT_UART_RX_GPIO").then(|| input_pin.to_owned())
            };
            assert!(parse_boot_env(
                soc.bootloader_flash_offset(),
                Some(soc),
                reset_feats,
                &rx_env
            )
            .is_ok());

            let tx_env = |k: &str| -> Option<String> {
                (k == "ESP_BOOT_UART_TX_GPIO").then(|| input_pin.to_owned())
            };
            assert!(
                parse_boot_env(
                    soc.bootloader_flash_offset(),
                    Some(soc),
                    reset_feats,
                    &tx_env
                )
                .is_err(),
                "expected {soc:?} to reject input-only TX pin {input_pin}"
            );
        }

        // Non-existent / unbonded pins and reserved SPI0/SPI1 flash pins.
        let forbidden_pins = [
            (SocTarget::Esp32, "6"),
            (SocTarget::Esp32, "11"),
            (SocTarget::Esp32, "20"),
            (SocTarget::Esp32, "24"),
            (SocTarget::Esp32, "28"),
            (SocTarget::Esp32S2, "22"),
            (SocTarget::Esp32S2, "26"),
            (SocTarget::Esp32S2, "32"),
            (SocTarget::Esp32S3, "22"),
            (SocTarget::Esp32S3, "25"),
            (SocTarget::Esp32S3, "26"),
            (SocTarget::Esp32S3, "32"),
            (SocTarget::Esp32C2, "12"),
            (SocTarget::Esp32C2, "17"),
            (SocTarget::Esp32C3, "12"),
            (SocTarget::Esp32C3, "17"),
            (SocTarget::Esp32C5, "16"),
            (SocTarget::Esp32C5, "22"),
            (SocTarget::Esp32C6, "24"),
            (SocTarget::Esp32C6, "30"),
            (SocTarget::Esp32H2, "15"),
            (SocTarget::Esp32H2, "21"),
        ];
        for (soc, pin) in forbidden_pins {
            let env = |k: &str| -> Option<String> {
                (k == "ESP_BOOT_FACTORY_GPIO").then(|| pin.to_owned())
            };
            assert!(
                parse_boot_env(soc.bootloader_flash_offset(), Some(soc), reset_feats, &env)
                    .is_err(),
                "expected {soc:?} to reject non-existent/flash pin {pin}"
            );
        }

        // Colliding pin assignments must be rejected.
        let tx_rx_collide = |k: &str| -> Option<String> {
            match k {
                "ESP_BOOT_UART_TX_GPIO" | "ESP_BOOT_UART_RX_GPIO" => Some("4".to_owned()),
                _ => None,
            }
        };
        assert!(
            parse_boot_env(0x1000, Some(SocTarget::Esp32), reset_feats, &tx_rx_collide).is_err()
        );

        let factory_test_collide = |k: &str| -> Option<String> {
            match k {
                "ESP_BOOT_FACTORY_GPIO" | "ESP_BOOT_TEST_GPIO" => Some("5".to_owned()),
                _ => None,
            }
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            reset_feats,
            &factory_test_collide
        )
        .is_err());

        let factory_tx_collide = |k: &str| -> Option<String> {
            match k {
                "ESP_BOOT_FACTORY_GPIO" | "ESP_BOOT_UART_TX_GPIO" => Some("13".to_owned()),
                _ => None,
            }
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            reset_feats,
            &factory_tx_collide
        )
        .is_err());

        // Trigger levels gated on profile-factory-reset.
        for var in ["ESP_BOOT_FACTORY_LEVEL", "ESP_BOOT_TEST_LEVEL"] {
            let env = |k: &str| -> Option<String> { (k == var).then(|| "high".to_owned()) };
            assert!(parse_boot_env(
                0x1000,
                Some(SocTarget::Esp32),
                BootFeatures::default(),
                &env
            )
            .is_err());
            assert!(parse_boot_env(0x1000, Some(SocTarget::Esp32), reset_feats, &env).is_ok());
        }
    }

    #[test]
    fn sbv1_pubkey_parser_accepts_raw_and_spki_der_and_rejects_malformed() {
        let mut raw = [0u8; 64];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        assert_eq!(parse_sbv1_pubkey_bytes(&raw).unwrap(), raw);

        let mut spki = [0u8; 91];
        spki[..27].copy_from_slice(&P256_SPKI_DER_PREFIX);
        spki[27..91].copy_from_slice(&raw);
        assert_eq!(parse_sbv1_pubkey_bytes(&spki).unwrap(), raw);

        let mut bad_spki = spki;
        bad_spki[0] = 0x31;
        assert!(parse_sbv1_pubkey_bytes(&bad_spki).is_err());
        assert!(parse_sbv1_pubkey_bytes(&[0u8; 63]).is_err());
        assert!(parse_sbv1_pubkey_bytes(&[0u8; 92]).is_err());

        let inactive_sbv1 = |k: &str| -> Option<String> {
            (k == "ESP_BOOT_SBV1_PUBKEY_PATH").then(|| "k.der".to_owned())
        };
        assert!(parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &inactive_sbv1
        )
        .is_err());
    }

    #[test]
    fn format_u32_underscored_and_render_boot_cfg_avoid_unreadable_literals() {
        assert_eq!(format_u32_underscored(0), "0");
        assert_eq!(format_u32_underscored(999), "999");
        assert_eq!(format_u32_underscored(9_600), "9_600");
        assert_eq!(format_u32_underscored(115_200), "115_200");
        assert_eq!(format_u32_underscored(921_600), "921_600");
        assert_eq!(format_u32_underscored(5_000_000), "5_000_000");
        assert_eq!(format_u32_underscored(u32::MAX), "4_294_967_295");

        let empty = |_k: &str| -> Option<String> { None };
        let cfg = parse_boot_env(
            0x1000,
            Some(SocTarget::Esp32),
            BootFeatures::default(),
            &empty,
        )
        .expect("default cfg");
        let rendered = render_boot_cfg_rs(&cfg);
        assert!(rendered.contains("uart_baud: 115_200,"));
        assert!(!rendered.contains("uart_baud: 115200,"));
    }
}
