//! Emits `esp32_classic` cfg when targeting `xtensa-esp32-none-elf`.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(esp32_classic)");
    println!("cargo:rerun-if-env-changed=TARGET");
    if std::env::var("TARGET").as_deref() == Ok("xtensa-esp32-none-elf") {
        println!("cargo:rustc-cfg=esp32_classic");
    }
}
