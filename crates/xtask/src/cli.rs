//! Top-level CLI subcommand dispatcher for `xtask`.

use crate::{
    bootstrap_env, certify_silicon, certify_silicon_io, elf_audit, elf_wrap, ota_deploy,
    pareto_check, pure_rust_audit, serial_passive, verify_invariants,
};

const AVAILABLE_SUBCOMMANDS: &str = "verify-invariants, ota-deploy, ensure-serial-passive, \
    bootstrap-env, wrap-esp-image-elf, build-bootloader, verify-pure-rust, elf-audit, \
    pareto-check, certify-silicon, recover-qpi";

/// Dispatches CLI commands to their respective submodules after validating
/// the command name and argument stream for control-byte injection.
///
/// # Errors
/// Returns an error message if no subcommand is given, an argument contains
/// NUL bytes, or the invoked subcommand returns a non-zero exit code.
pub fn run(args: &[String]) -> Result<(), String> {
    match run_with_exit_code(args)? {
        0 => Ok(()),
        code => Err(format!("Subcommand exited with code {code}")),
    }
}

/// Dispatches CLI commands and preserves structured verdict exit codes (for
/// example `pareto-check` codes `0`, `2..=6`).
///
/// # Errors
/// Returns an error message if no subcommand is given, an argument contains
/// NUL bytes, or the invoked subcommand encounters a CLI/IO/parse error.
pub fn run_with_exit_code(args: &[String]) -> Result<i32, String> {
    let Some(cmd) = args.first() else {
        return Err(format!(
            "No subcommand provided. Available: {AVAILABLE_SUBCOMMANDS}"
        ));
    };

    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("Invalid CLI argument containing NUL byte".to_string());
    }

    let rest = &args[1..];
    match cmd.as_str() {
        "verify-invariants" => verify_invariants::run(rest).map(|()| 0),
        "ota-deploy" => ota_deploy::run(rest).map(|()| 0),
        "ensure-serial-passive" => serial_passive::run(rest).map(|()| 0),
        "bootstrap-env" => bootstrap_env::run(rest).map(|()| 0),
        "wrap-esp-image-elf" => {
            let os_rest: Vec<std::ffi::OsString> =
                rest.iter().map(std::ffi::OsString::from).collect();
            elf_wrap::run(&os_rest).map(|()| 0)
        }
        "build-bootloader" => {
            let os_rest: Vec<std::ffi::OsString> =
                rest.iter().map(std::ffi::OsString::from).collect();
            elf_wrap::run_build_bootloader(&os_rest).map(|()| 0)
        }
        "verify-pure-rust" => pure_rust_audit::run(rest).map(|()| 0),
        "elf-audit" => elf_audit::run_with_exit_code(rest),
        "pareto-check" => pareto_check::run_with_exit_code(rest),
        "certify-silicon" => certify_silicon::run_with_exit_code(rest),
        "recover-qpi" => certify_silicon_io::run_recover_qpi(rest).map(|()| 0),
        other => Err(format!("Unknown subcommand '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_rejects_empty_and_unknown_and_nul_args() {
        assert!(run(&[]).is_err());
        assert!(run(&["no-such-cmd".to_string()]).is_err());
        assert!(run(&["verify-pure-rust".to_string(), "bad\0arg".to_string()]).is_err());
    }

    #[test]
    fn test_bench_subcommands_help_and_pareto_exit_codes() {
        for cmd in ["elf-audit", "pareto-check", "certify-silicon"] {
            let code = run_with_exit_code(&[cmd.to_string(), "--help".to_string()])
                .expect("help succeeds");
            assert_eq!(code, 0);
        }

        let root = crate::ota_deploy::repo_root();
        let silicon_floor = root
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json")
            .to_string_lossy()
            .to_string();
        let rc_sil = run_with_exit_code(&[
            "pareto-check".to_string(),
            "--baseline".to_string(),
            silicon_floor.clone(),
            "--candidate".to_string(),
            silicon_floor,
            "--require-paired-aba".to_string(),
            "--assert-no-degradation".to_string(),
        ])
        .expect("silicon pareto");
        assert_eq!(rc_sil, 0);

        let host_floor = root
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_host_glb046.json")
            .to_string_lossy()
            .to_string();
        let rc_host = run_with_exit_code(&[
            "pareto-check".to_string(),
            "--baseline".to_string(),
            host_floor.clone(),
            "--candidate".to_string(),
            host_floor,
        ])
        .expect("host pareto");
        assert_eq!(rc_host, 3);
    }

    #[test]
    fn test_recover_qpi_cli_help_and_arg_validation() {
        let rc = run_with_exit_code(&["recover-qpi".to_string(), "--help".to_string()])
            .expect("recover-qpi --help succeeds");
        assert_eq!(rc, 0);
        assert!(run_with_exit_code(&["recover-qpi".to_string(), "--port".to_string()]).is_err());
        assert!(
            run_with_exit_code(&["recover-qpi".to_string(), "--bad-flag".to_string()]).is_err()
        );
    }
}
