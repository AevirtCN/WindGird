#![no_std]
#![no_main]

extern crate alloc;

mod gpt;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use uefi::boot::{self, LoadImageSource};
use uefi::proto::BootPolicy;
use uefi::proto::device_path::{build, LoadedImageDevicePath};
use uefi::prelude::*;
use uefi::Handle;
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::println;

const MAX_IMAGE: usize = 32 * 1024 * 1024;
const MAX_CFG: usize = 8192;

#[derive(Debug)]
struct Config {
    target: String,
    target_sha256: String,
    fallback: String,
    fallback_sha256: String,
    hash_policy: String,
    gpt_guard: String,
    timeout_ms: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            target: String::from("\\EFI\\Microsoft\\Boot\\bootmgfw.efi"),
            target_sha256: String::new(),
            fallback: String::from("\\EFI\\Microsoft\\Boot\\bootmgfw.efi.orig"),
            fallback_sha256: String::new(),
            hash_policy: String::from("warn"),
            gpt_guard: String::from("enforce"),
            timeout_ms: 1200,
        }
    }
}

fn read_file(device: Handle, path: &str, cap: usize) -> uefi::Result<Vec<u8>> {
    let mut fs = boot::open_protocol_exclusive::<SimpleFileSystem>(device)?;
    let mut root = fs.open_volume()?;
    let wide: Vec<u16> = path.encode_utf16().collect();
    let mut name = Vec::with_capacity(wide.len() + 1);
    name.extend_from_slice(&wide);
    name.push(0);
    let cpath = uefi::CStr16::from_u16_with_nul(&name).map_err(|_| uefi::Error::new(Status::INVALID_PARAMETER, ()))?;
    let mut file = root.open(cpath, FileMode::Read, FileAttribute::empty())?
        .into_regular_file()
        .ok_or_else(|| uefi::Error::new(Status::INVALID_PARAMETER, ()))?;
    let mut out = vec![0u8; cap];
    let mut total = 0usize;
    loop {
        if total >= cap {
            return Err(uefi::Error::new(Status::BUFFER_TOO_SMALL, ()));
        }
        let n = file.read(&mut out[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    out.truncate(total);
    Ok(out)
}


fn write_file(device: Handle, path: &str, data: &[u8]) -> bool {
    let Ok(mut fs) = boot::open_protocol_exclusive::<SimpleFileSystem>(device) else { return false; };
    let Ok(mut root) = fs.open_volume() else { return false; };
    let wide: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
    let Ok(cpath) = uefi::CStr16::from_u16_with_nul(&wide) else { return false; };
    let Ok(file) = root.open(cpath, FileMode::CreateReadWrite, FileAttribute::empty()) else { return false; };
    let Some(mut f) = file.into_regular_file() else { return false; };
    let mut off = 0usize;
    while off < data.len() {
        match f.write(&data[off..]) {
            Ok(()) => { off = data.len(); }
            Err(e) => {
                let (_, n) = e.split();
                if n == 0 { return false; }
                off += n;
            }
        }
    }
    f.flush().is_ok()
}

fn write_log(device: Handle, line: &str) {
    let _ = line;
}

fn parse_cfg(text: &str) -> Config {
    let mut cfg = Config::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "target" if v.starts_with('\\') => cfg.target = v.into(),
                "target_sha256" => cfg.target_sha256 = v.to_ascii_lowercase(),
                "fallback" if v.starts_with('\\') => cfg.fallback = v.into(),
                "fallback_sha256" => cfg.fallback_sha256 = v.to_ascii_lowercase(),
                "hash_policy" => cfg.hash_policy = v.to_ascii_lowercase(),
                "gpt_guard" => cfg.gpt_guard = v.to_ascii_lowercase(),
                "timeout_ms" => cfg.timeout_ms = v.parse().unwrap_or(cfg.timeout_ms).min(10000),
                _ => {}
            }
        }
    }
    cfg
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::new();
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex(&digest)
}

fn looks_like_pe(data: &[u8]) -> bool {
    data.len() >= 0x40 && &data[0..2] == b"MZ"
}

fn try_load(device: Handle, path: &str, expected: &str, policy: &str, label: &str) -> Option<Handle> {
    println!("WindGird Boot: checking {} -> {}", label, path);
    let data = match read_file(device, path, MAX_IMAGE) {
        Ok(d) => d,
        Err(e) => {
            println!("  [FAIL] cannot read: {:?}", e.status());
            return None;
        }
    };
    if !looks_like_pe(&data) {
        println!("  [FAIL] not a PE/COFF image ({} bytes)", data.len());
        return None;
    }
    let actual = sha256_hex(&data);
    println!("  size={} sha256={}", data.len(), actual);
    if !expected.is_empty() {
        if actual != expected {
            if policy == "enforce" {
                println!("  [FAIL] checksum mismatch (enforce), expected {}", expected);
                return None;
            }
            println!("  [WARN] checksum changed since install (warn mode), expected {}", expected);
            println!("  [WARN] target will still be launched so Windows updates are not blocked");
        } else {
            println!("  [OK] SHA-256 verified");
        }
    } else {
        println!("  [WARN] no pin configured; digest recorded");
    }
    // Prefer a full device path (parent volume + target file) so bootmgfw can find BCD.
    let mut path_buf: Vec<u8> = Vec::new();
    let dev_loaded = build_device_path(&mut path_buf, path);
    let result = if let Some(dp) = dev_loaded {
        boot::load_image(
            boot::image_handle(),
            LoadImageSource::FromDevicePath { device_path: dp, boot_policy: BootPolicy::BootSelection },
        )
    } else {
        println!("  [WARN] cannot build device path, falling back to source buffer");
        boot::load_image(
            boot::image_handle(),
            LoadImageSource::FromBuffer { buffer: &data, file_path: None },
        )
    };
    match result {
        Ok(handle) => Some(handle),
        Err(e) => {
            println!("  [FAIL] LoadImage: {:?}", e.status());
            None
        }
    }
}


fn build_device_path<'a>(buf: &'a mut Vec<u8>, target: &str) -> Option<&'a uefi::proto::device_path::DevicePath> {
    let dp = boot::open_protocol_exclusive::<LoadedImageDevicePath>(boot::image_handle()).ok()?;
    let nodes: Vec<_> = dp.node_iter().collect();
    if nodes.is_empty() {
        return None;
    }
    let wide: Vec<u16> = target.encode_utf16().chain(core::iter::once(0)).collect();
    let cpath = uefi::CStr16::from_u16_with_nul(&wide).ok()?;
    let mut builder = build::DevicePathBuilder::with_vec(buf);
    for node in nodes.iter().take(nodes.len() - 1) {
        builder = builder.push(node).ok()?;
    }
    builder = builder.push(&build::media::FilePath { path_name: cpath }).ok()?;
    builder.finalize().ok()
}

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();
    println!("WindGird Boot Guard v0.1");
    let loaded = match boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle()) {
        Ok(l) => l,
        Err(e) => {
            println!("cannot open LoadedImage: {:?}", e.status());
            return e.status();
        }
    };
    let device = match loaded.device() {
        Some(d) => d,
        None => {
            println!("cannot determine boot device");
            return Status::DEVICE_ERROR;
        }
    };
    drop(loaded);

    let cfg = match read_file(device, "\\EFI\\WindGird\\boot.cfg", MAX_CFG) {
        Ok(bytes) => {
            let text = core::str::from_utf8(&bytes).unwrap_or("");
            let c = parse_cfg(text);
            println!("config: target={} timeout={}ms", c.target, c.timeout_ms);
            c
        }
        Err(e) => {
            println!("boot.cfg not found ({:?}), using defaults", e.status());
            Config::default()
        }
    };

    write_log(device, "boot start");
    if cfg.gpt_guard != "off" {
        let gpt_enforce = cfg.gpt_guard == "enforce";
        match gpt::check_and_repair(device) {
            Ok(repaired) => { if repaired { println!("GPT guard: disk table repaired before boot"); } }
            Err(()) => {
                println!("GPT guard: unrecoverable partition table anomaly");
                if gpt_enforce {
                    println!("GPT guard: blocking Windows boot. Quarantine data kept in \\EFI\\WindGird.");
                    boot::stall(core::time::Duration::from_secs(10));
                    return Status::DEVICE_ERROR;
                }
            }
        }
    }
    let mut handle = try_load(device, &cfg.target, &cfg.target_sha256, &cfg.hash_policy, "primary");
    if handle.is_none() {
        println!("primary failed, trying fallback");
        let _ = cfg.fallback_sha256.as_str();
        handle = try_load(device, &cfg.fallback, &cfg.fallback_sha256, &cfg.hash_policy, "fallback");
    }
    let Some(handle) = handle else {
        println!("FATAL: no bootable target. Returning to firmware in 8s.");
        boot::stall(core::time::Duration::from_secs(8));
        return Status::NOT_FOUND;
    };
    println!("starting Windows boot manager...");
    match boot::start_image(handle) {
        Ok(()) => {
            println!("target exited normally; returning to firmware");
            Status::SUCCESS
        }
        Err(e) => {
            println!("StartImage failed: {:?}", e.status());
            let _ = boot::unload_image(handle);
            boot::stall(core::time::Duration::from_secs(8));
            e.status()
        }
    }
}
