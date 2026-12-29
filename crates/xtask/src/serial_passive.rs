//! Serial port passivity controller.
//!
//! HW-06 (H2-BUS-001): Ensure host CH340 serial port passivity.
//! Disables HUPCL and clears DTR/RTS without pulsing EN to avoid unwanted
//! board resets.
//! Verifies camera HTTP status endpoint before and after to ensure device
//! uptime continuity.

use std::env;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_SERIAL_PORT: &str = "/dev/ttyUSB-esp32";

/// Parsed serial passivity options.
#[derive(Debug, Clone)]
pub struct SerialPassiveOptions {
    pub port: String,
    pub host: String,
    pub status_url: String,
    pub check_http: bool,
    pub timeout: Duration,
}

impl Default for SerialPassiveOptions {
    fn default() -> Self {
        let port = env::var("CAM_SERIAL_PORT").unwrap_or_else(|_| DEFAULT_SERIAL_PORT.to_string());
        let host = env::var("CAM_HOST").unwrap_or_default();
        let status_url = if !host.is_empty() {
            format!("http://{host}/status")
        } else {
            String::new()
        };

        Self {
            port,
            host,
            status_url,
            check_http: true,
            timeout: Duration::from_secs(3),
        }
    }
}

/// Runs the `ensure-serial-passive` subcommand.
///
/// # Errors
/// Returns an error message if argument parsing or serial configuration fails.
pub fn run(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }

    let mut opts = SerialPassiveOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --port".to_string());
                }
                opts.port = args[i].clone();
            }
            "--host" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --host".to_string());
                }
                opts.host = args[i].clone();
            }
            "--status-url" => {
                i += 1;
                if i >= args.len() {
                    return Err("Missing value for --status-url".to_string());
                }
                opts.status_url = args[i].clone();
            }
            "--no-http-check" => {
                opts.check_http = false;
            }
            other => return Err(format!("Unknown argument '{other}'")),
        }
        i += 1;
    }

    if opts.status_url.is_empty() && !opts.host.is_empty() {
        opts.status_url = format!("http://{}/status", opts.host);
    }

    if opts.check_http && opts.status_url.is_empty() {
        println!(
            "[WARN] No CAM_HOST or --status-url specified (<camera-ip>); skipping HTTP checks."
        );
        opts.check_http = false;
    }

    ensure_passive(&opts)
}

/// Helper to extract string values from simple flat JSON strings.
#[must_use]
pub fn extract_json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\"");
    let key_pos = json.find(&pattern)?;
    let rest = &json[key_pos + pattern.len()..];
    let colon_pos = rest.find(':')?;
    let after_colon = rest[colon_pos + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let str_content = &after_colon[1..];
    let end_quote = str_content.find('"')?;
    Some(&str_content[..end_quote])
}

/// Helper to extract integer values from simple flat JSON strings.
#[must_use]
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pattern = format!("\"{key}\"");
    let key_pos = json.find(&pattern)?;
    let rest = &json[key_pos + pattern.len()..];
    let colon_pos = rest.find(':')?;
    let after_colon = rest[colon_pos + 1..].trim_start();
    let end_idx = after_colon
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_colon.len());
    if end_idx == 0 {
        return None;
    }
    after_colon[..end_idx].parse::<u64>().ok()
}

/// Camera status snapshot parsed from GET `/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraStatusSnapshot {
    pub uptime_ms: u64,
    pub active_partition: String,
}

/// Parses simple JSON payload from `/status`.
#[must_use]
pub fn parse_camera_status(raw: &str) -> Option<CameraStatusSnapshot> {
    let uptime_ms = extract_json_u64(raw, "uptime_ms")?;
    let active_partition = extract_json_str(raw, "active_partition")
        .unwrap_or("")
        .to_string();
    Some(CameraStatusSnapshot {
        uptime_ms,
        active_partition,
    })
}

/// Queries GET `/status` over raw TCP.
pub fn get_camera_status(status_url: &str, timeout: Duration) -> Option<CameraStatusSnapshot> {
    if status_url.is_empty() {
        return None;
    }

    let url_without_proto = status_url.strip_prefix("http://").unwrap_or(status_url);
    let (host_port, path) = match url_without_proto.find('/') {
        Some(slash) => (&url_without_proto[..slash], &url_without_proto[slash..]),
        None => (url_without_proto, "/"),
    };

    let (host, port) = match host_port.find(':') {
        Some(colon) => {
            let p = host_port[colon + 1..].parse::<u16>().unwrap_or(80);
            (&host_port[..colon], p)
        }
        None => (host_port, 80),
    };

    let addrs = format!("{host}:{port}").to_socket_addrs().ok()?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let req = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(req.as_bytes()).is_err() {
                    continue;
                }
                let mut resp_buf = Vec::new();
                if stream.read_to_end(&mut resp_buf).is_err() {
                    continue;
                }
                let resp_str = String::from_utf8_lossy(&resp_buf);
                if let Some(body_start) = resp_str.find("\r\n\r\n") {
                    let body = &resp_str[body_start + 4..];
                    if let Some(status) = parse_camera_status(body) {
                        return Some(status);
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }

    if let Some(e) = last_err {
        println!("[WARN] Failed to read camera status from {status_url}: {e}");
    }
    None
}

#[cfg(target_os = "linux")]
/// Configures serial port passivity on Linux systems.
pub fn ensure_passive(opts: &SerialPassiveOptions) -> Result<(), String> {
    if !Path::new(&opts.port).exists() {
        return Err(format!("[ERROR] Serial port {} does not exist", opts.port));
    }

    let pre_status = if opts.check_http && !opts.status_url.is_empty() {
        let status = get_camera_status(&opts.status_url, opts.timeout);
        if let Some(ref st) = status {
            println!(
                "[STATUS-PRE] Camera online, uptime_ms={}, active_partition={}",
                st.uptime_ms, st.active_partition
            );
        }
        status
    } else {
        None
    };

    let c_port = std::ffi::CString::new(opts.port.as_str())
        .map_err(|e| format!("Invalid port string: {e}"))?;

    // JUSTIFICATION: Opening character device with O_RDWR | O_NONBLOCK |
    // O_NOCTTY avoids blocking or acquiring a controlling terminal.
    // SAFETY: The path is a valid NUL-terminated CString; fd >= 0 is checked
    // immediately.
    let fd = unsafe {
        libc::open(
            c_port.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    };
    if fd < 0 {
        return Err(format!(
            "Failed to open {}: {}",
            opts.port,
            std::io::Error::last_os_error()
        ));
    }

    // JUSTIFICATION: Query and modify terminal control flags to disable HUPCL.
    // SAFETY: fd is a valid open file descriptor; term is zero-initialized and
    // valid for tcgetattr/tcsetattr.
    let termios_res = unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        let get_ret = libc::tcgetattr(fd, &mut term);
        if get_ret == 0 {
            #[allow(clippy::unnecessary_cast)]
            let mask = !(libc::HUPCL as libc::tcflag_t);
            term.c_cflag &= mask;
            libc::tcsetattr(fd, libc::TCSANOW, &term)
        } else {
            -1
        }
    };
    if termios_res != 0 {
        // JUSTIFICATION: Closing fd after failure.
        // SAFETY: fd is valid.
        unsafe { libc::close(fd) };
        return Err(format!(
            "Failed to configure termios HUPCL on {}: {}",
            opts.port,
            std::io::Error::last_os_error()
        ));
    }
    println!("[PASSIVITY] Disabled HUPCL via termios on {}", opts.port);

    // 2. Clear DTR and RTS via TIOCMBIC
    let clear_bits: libc::c_int = libc::TIOCM_DTR | libc::TIOCM_RTS;
    // JUSTIFICATION: Clearing DTR and RTS modem control lines prevents board
    // reset pulses.
    // SAFETY: fd is valid; &clear_bits is a valid pointer to c_int.
    let bic_res = unsafe { libc::ioctl(fd, libc::TIOCMBIC, &clear_bits) };
    if bic_res != 0 {
        // JUSTIFICATION: Closing fd after failure.
        // SAFETY: fd is valid.
        unsafe { libc::close(fd) };
        return Err(format!(
            "Failed to clear DTR/RTS on {}: {}",
            opts.port,
            std::io::Error::last_os_error()
        ));
    }

    // 3. Read back modem bits via TIOCMGET
    let mut modem_bits: libc::c_int = 0;
    // JUSTIFICATION: Read back modem line state to verify DTR and RTS are
    // deasserted.
    // SAFETY: fd is valid; &mut modem_bits is a valid pointer to c_int.
    let get_modem_res = unsafe { libc::ioctl(fd, libc::TIOCMGET, &mut modem_bits) };
    if get_modem_res != 0 {
        // JUSTIFICATION: Closing fd after failure.
        // SAFETY: fd is valid.
        unsafe { libc::close(fd) };
        return Err(format!(
            "Failed to read modem status on {}: {}",
            opts.port,
            std::io::Error::last_os_error()
        ));
    }

    let dtr_active = (modem_bits & libc::TIOCM_DTR) != 0;
    let rts_active = (modem_bits & libc::TIOCM_RTS) != 0;
    println!(
        "[PASSIVITY] TIOCMGET modem status: 0x{:04X} (DTR={}, RTS={})",
        modem_bits,
        if dtr_active { "1" } else { "0" },
        if rts_active { "1" } else { "0" }
    );

    // JUSTIFICATION: Closing serial device descriptor after configuration.
    // SAFETY: fd is valid.
    unsafe { libc::close(fd) };

    if dtr_active || rts_active {
        eprintln!("[WARN] DTR or RTS is still asserted!");
        return Err("DTR or RTS is still asserted after TIOCMBIC".to_string());
    }

    // 4. Verify camera uptime continuity
    if opts.check_http && !opts.status_url.is_empty() {
        let post_status = get_camera_status(&opts.status_url, opts.timeout);
        if let Some(post) = post_status {
            println!(
                "[STATUS-POST] Camera online, uptime_ms={}, active_partition={}",
                post.uptime_ms, post.active_partition
            );
            if let Some(pre) = pre_status {
                if post.uptime_ms < pre.uptime_ms {
                    eprintln!("[ERROR] Camera uptime reset during serial configuration!");
                    return Err("Camera uptime reset during serial configuration!".to_string());
                }
            }
            println!("[PASSIVITY] Serial port passive and camera uptime preserved successfully.");
        } else {
            eprintln!("[WARN] Could not reach camera after serial configuration");
            return Err("Could not reach camera after serial configuration".to_string());
        }
    } else {
        println!("[PASSIVITY] Serial port passive (HTTP check skipped).");
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
/// Fallback for non-Linux platforms without serial passivity support.
pub fn ensure_passive(_opts: &SerialPassiveOptions) -> Result<(), String> {
    Err("Serial passivity control is only supported on Linux".to_string())
}

#[cfg(target_os = "linux")]
const MAX_RAW_SERIAL_WRITE_ITERS: usize = 64;

/// Raw 115200 8N1 serial handle for ESP32 ROM bootloader recovery.
///
/// Clears DTR/RTS and closes the descriptor automatically on drop.
#[cfg(target_os = "linux")]
pub struct RawSerial115200 {
    fd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl RawSerial115200 {
    /// Opens `port` in non-blocking raw 115200 8N1 mode with HUPCL disabled.
    ///
    /// # Errors
    /// Returns an error if the path is missing or `open`/`tcsetattr` fails.
    pub fn open(port: &str) -> Result<Self, String> {
        if port.is_empty() || !Path::new(port).exists() {
            return Err(format!("Serial port {port} does not exist"));
        }
        let c_port =
            std::ffi::CString::new(port).map_err(|e| format!("Invalid port string: {e}"))?;
        // JUSTIFICATION: Open character device non-blocking without acquiring a
        // controlling terminal so ROM sync cannot hang indefinitely.
        // SAFETY: `c_port` is a valid NUL-terminated CString; `fd >= 0` is
        // checked before wrapping in RAII `Self`.
        let fd = unsafe {
            libc::open(
                c_port.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(format!(
                "Failed to open {port}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let serial = Self { fd };
        serial.configure_raw_115200(port)?;
        Ok(serial)
    }

    fn configure_raw_115200(&self, port: &str) -> Result<(), String> {
        // JUSTIFICATION: Configure raw 115200 8N1 termios flags with HUPCL
        // cleared for deterministic ESP32 ROM SLIP framing.
        // SAFETY: `self.fd` is a valid open descriptor owned by `self`; `term`
        // is initialized via `zeroed` before `tcgetattr`/`tcsetattr`.
        let rc = unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(self.fd, &mut term) != 0 {
                -1
            } else {
                term.c_iflag = 0;
                term.c_oflag = 0;
                #[allow(clippy::unnecessary_cast)]
                let cflag = (libc::CS8 | libc::CREAD | libc::CLOCAL) as libc::tcflag_t;
                term.c_cflag = cflag;
                term.c_lflag = 0;
                let _ = libc::cfsetispeed(&mut term, libc::B115200);
                let _ = libc::cfsetospeed(&mut term, libc::B115200);
                libc::tcsetattr(self.fd, libc::TCSANOW, &term)
            }
        };
        if rc != 0 {
            return Err(format!(
                "Failed to configure 115200 8N1 on {port}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Sets the DTR and RTS modem control lines via `TIOCMSET`.
    ///
    /// # Errors
    /// Returns an error if the `ioctl` fails.
    pub fn set_dtr_rts(&mut self, dtr: bool, rts: bool) -> Result<(), String> {
        let mut bits: libc::c_int = 0;
        if dtr {
            bits |= libc::TIOCM_DTR;
        }
        if rts {
            bits |= libc::TIOCM_RTS;
        }
        // JUSTIFICATION: Explicit modem line control drives the CH340
        // auto-reset circuit into ESP32 ROM download mode and back to passive.
        // SAFETY: `self.fd` is valid and `&bits` points to a live `c_int`.
        let rc = unsafe { libc::ioctl(self.fd, libc::TIOCMSET, &bits) };
        if rc != 0 {
            return Err(format!(
                "TIOCMSET failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Discards unread bytes in the kernel serial receive queue.
    ///
    /// # Errors
    /// Returns an error if `tcflush` fails.
    pub fn flush_rx(&mut self) -> Result<(), String> {
        // JUSTIFICATION: Flush stale boot log bytes before sending ROM SYNC.
        // SAFETY: `self.fd` is a valid open serial descriptor.
        let rc = unsafe { libc::tcflush(self.fd, libc::TCIFLUSH) };
        if rc != 0 {
            return Err(format!(
                "tcflush failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Writes all bytes in `data` with bounded poll retries.
    ///
    /// # Errors
    /// Returns an error on OS write failure or if the port remains blocked.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0usize;
        for _ in 0..MAX_RAW_SERIAL_WRITE_ITERS {
            if offset >= data.len() {
                return Ok(());
            }
            let remaining = &data[offset..];
            // JUSTIFICATION: Non-blocking write of SLIP-encoded ROM command.
            // SAFETY: `self.fd` is valid; `remaining` slice pointer and length
            // stay valid for the duration of `libc::write`.
            let written = unsafe {
                libc::write(
                    self.fd,
                    remaining.as_ptr().cast::<libc::c_void>(),
                    remaining.len(),
                )
            };
            if written > 0 {
                let step = usize::try_from(written).unwrap_or(0);
                offset = offset.saturating_add(step);
                continue;
            }
            let err = std::io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            if code == libc::EINTR || code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                let mut pfd = libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // JUSTIFICATION: Wait briefly for UART TX buffer space.
                // SAFETY: `&mut pfd` points to one valid `pollfd` entry.
                let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                continue;
            }
            return Err(format!("Serial write failed: {err}"));
        }
        Err("Timed out writing serial ROM command".to_string())
    }

    /// Reads up to `buf.len()` bytes, waiting at most `timeout`.
    ///
    /// Returns `Ok(0)` when no bytes arrive before `timeout`.
    ///
    /// # Errors
    /// Returns an error on fatal `poll` or `read` OS errors.
    pub fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, String> {
        if buf.is_empty() {
            return Ok(0);
        }
        let timeout_ms = i32::try_from(timeout.as_millis())
            .unwrap_or(i32::MAX)
            .max(1);
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // JUSTIFICATION: Bound serial RX wait via `poll` on non-blocking fd.
        // SAFETY: `&mut pfd` points to one valid `pollfd` entry.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready == 0 {
            return Ok(0);
        }
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(0);
            }
            return Err(format!("Serial poll failed: {err}"));
        }
        // JUSTIFICATION: Read ready bytes from non-blocking serial descriptor.
        // SAFETY: `self.fd` is valid; `buf` is a live mutable byte slice.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            if code == libc::EINTR || code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                return Ok(0);
            }
            return Err(format!("Serial read failed: {err}"));
        }
        Ok(usize::try_from(n).unwrap_or(0))
    }
}

#[cfg(target_os = "linux")]
impl Drop for RawSerial115200 {
    fn drop(&mut self) {
        let passive_bits: libc::c_int = 0;
        // JUSTIFICATION: Always deassert DTR/RTS and release fd on exit so the
        // serial port stays electrically passive.
        // SAFETY: `self.fd` is owned exclusively by `self` and closed once.
        unsafe {
            let _ = libc::ioctl(self.fd, libc::TIOCMSET, &passive_bits);
            let _ = libc::close(self.fd);
        }
    }
}

/// Fallback raw serial handle for non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub struct RawSerial115200;

#[cfg(not(target_os = "linux"))]
impl RawSerial115200 {
    /// Returns an unsupported-platform error on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns an error outside Linux.
    pub fn open(_port: &str) -> Result<Self, String> {
        Err("Raw ROM serial recovery is only supported on Linux".to_string())
    }

    /// Returns an unsupported-platform error on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns an error outside Linux.
    pub fn set_dtr_rts(&mut self, _dtr: bool, _rts: bool) -> Result<(), String> {
        Err("Raw ROM serial recovery is only supported on Linux".to_string())
    }

    /// Returns an unsupported-platform error on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns an error outside Linux.
    pub fn flush_rx(&mut self) -> Result<(), String> {
        Err("Raw ROM serial recovery is only supported on Linux".to_string())
    }

    /// Returns an unsupported-platform error on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns an error outside Linux.
    pub fn write_all(&mut self, _data: &[u8]) -> Result<(), String> {
        Err("Raw ROM serial recovery is only supported on Linux".to_string())
    }

    /// Returns an unsupported-platform error on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns an error outside Linux.
    pub fn read_timeout(&mut self, _buf: &mut [u8], _timeout: Duration) -> Result<usize, String> {
        Err("Raw ROM serial recovery is only supported on Linux".to_string())
    }
}

fn print_help() {
    println!("Usage: xtask ensure-serial-passive [OPTIONS]");
    println!();
    println!("Ensure host CH340 serial port passivity (disable HUPCL and clear DTR/RTS).");
    println!();
    println!("Options:");
    println!(
        "  --port <PORT>        Serial port path (default: $CAM_SERIAL_PORT or /dev/ttyUSB-esp32)"
    );
    println!("  --host <HOST>        Camera IP address (default: $CAM_HOST)");
    println!("  --status-url <URL>   Camera HTTP status URL (default: http://<camera-ip>/status)");
    println!(
        "  --no-http-check      Skip camera HTTP status checks (verify serial passivity only)"
    );
    println!("  -h, --help           Print help information");
}
