//! Pre-OS GPT sanity guard: reads raw LBAs via UEFI Block I/O (never through Windows).
use alloc::vec;
use alloc::vec::Vec;
use alloc::alloc::{alloc_zeroed, dealloc};
use core::alloc::Layout;
use core::ptr::NonNull;
use uefi::boot;
use uefi::proto::media::block::BlockIO;
use uefi::proto::device_path::{DevicePath, LoadedImageDevicePath};
use uefi::boot::SearchType;
use uefi::proto::Protocol;
use uefi::Handle;
use uefi::println;

const MAX_ACTIVE: usize = 100;
const MAX_SCAN_ENTRIES: u32 = 4096;
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BACKUP_BYTES: usize = 4 * 1024 * 1024;
const GPT_SIG: &[u8; 8] = b"EFI PART";

const T_ESP: [u8; 16] = [0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b];
const T_MSR: [u8; 16] = [0x16,0xe3,0xc9,0xe3,0x5c,0x0b,0xb8,0x4d,0x81,0x7d,0xf9,0x2d,0xf0,0x02,0x15,0xae];
const T_BASIC: [u8; 16] = [0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7];
const T_RECOVERY: [u8; 16] = [0xa4,0xbb,0x94,0xde,0xd1,0x06,0x40,0x4d,0xa1,0x6a,0xbf,0xd5,0x01,0x79,0xd6,0xac];
const T_LDM_META: [u8; 16] = [0xaa,0xc8,0x08,0x58,0x8f,0x7e,0xe0,0x42,0x85,0xd2,0xe1,0xe9,0x04,0x34,0xcf,0xb3];
const T_LDM_DATA: [u8; 16] = [0xa0,0x60,0x9b,0xaf,0x31,0x14,0x62,0x4f,0xbc,0x68,0x33,0x11,0x71,0x4a,0x69,0xad];
const T_STORAGE_SPACES: [u8; 16] = [0x8f,0xaf,0x5c,0xe7,0x80,0xf6,0xee,0x4c,0xaf,0xa3,0xb0,0x01,0xe5,0x6e,0xfc,0x2d];

struct AlignedBuf { ptr: NonNull<u8>, len: usize, layout: Layout }
impl AlignedBuf {
    fn new(len: usize) -> Option<Self> {
        let layout = Layout::from_size_align(len.max(1), 4096).ok()?;
        let p = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(p)?;
        Some(Self { ptr, len, layout })
    }
    fn as_slice(&self) -> &[u8] { unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) } }
    fn as_mut_slice(&mut self) -> &mut [u8] { unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) } }
}
impl Drop for AlignedBuf {
    fn drop(&mut self) { unsafe { dealloc(self.ptr.as_ptr(), self.layout); } }
}

fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3]]) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3],b[o+4],b[o+5],b[o+6],b[o+7]]) }
fn wr_u32(b: &mut [u8], o: usize, v: u32) { b[o..o+4].copy_from_slice(&v.to_le_bytes()); }
fn wr_u64(b: &mut [u8], o: usize, v: u64) { b[o..o+8].copy_from_slice(&v.to_le_bytes()); }

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 { c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 }; }
        table[i as usize] = c;
    }
    let mut c = 0xFFFFFFFFu32;
    for &b in data { c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8); }
    c ^ 0xFFFFFFFF
}

fn all_zero(b: &[u8]) -> bool { b.iter().all(|&x| x == 0) }

#[derive(Clone)]
struct Header {
    raw: Vec<u8>,
    current: u64,
    backup: u64,
    first_usable: u64,
    last_usable: u64,
    entry_lba: u64,
    num: u32,
    esize: u32,
    entries_crc: u32,
    crc_ok: bool,
    schema_ok: bool,
}

fn parse_header(raw: &[u8], block_size: usize, last_block: u64, expect_current: u64) -> Option<Header> {
    if raw.len() < block_size || block_size < 512 { return None; }
    if &raw[0..8] != GPT_SIG { return None; }
    let hsize = rd_u32(raw, 12) as usize;
    if hsize < 92 || hsize > block_size { return None; }
    let saved_crc = rd_u32(raw, 16);
    let mut tmp = raw[0..hsize].to_vec();
    tmp[16..20].fill(0);
    let crc_ok = crc32(&tmp) == saved_crc;
    let current = rd_u64(raw, 24);
    let backup = rd_u64(raw, 32);
    let first_usable = rd_u64(raw, 40);
    let last_usable = rd_u64(raw, 48);
    let entry_lba = rd_u64(raw, 72);
    let num = rd_u32(raw, 80);
    let esize = rd_u32(raw, 84);
    let entries_crc = rd_u32(raw, 88);
    let esize_ok = esize >= 128 && esize <= 4096 && esize.is_power_of_two();
    let bounds_ok = current == expect_current && backup <= last_block && backup != current
        && first_usable >= 2 && last_usable > first_usable && last_usable < last_block
        && entry_lba >= 2 && entry_lba < last_block;
    let table_bytes = (num as u64).checked_mul(esize as u64);
    let table_floor = entry_lba.checked_mul(block_size as u64);
    let schema_ok = crc_ok && bounds_ok && num > 0 && esize_ok
        && table_bytes.map_or(false, |n| n > 0 && table_floor.and_then(|b| b.checked_add(n)).map_or(false, |e| e <= (last_block + 1).saturating_mul(block_size as u64)));
    Some(Header {
        raw: raw[0..block_size].to_vec(), current, backup, first_usable, last_usable,
        entry_lba, num, esize, entries_crc, crc_ok, schema_ok,
    })
}

struct TableInfo {
    raw: Vec<u8>,
    active: usize,
    bad_ranges: usize,
    crc_ok: bool,
}

fn read_blocks_aligned(io: &mut BlockIO, media_id: u32, lba: u64, byte_len: usize) -> Option<Vec<u8>> {
    let mut buf = AlignedBuf::new(byte_len)?;
    io.read_blocks(media_id, lba, buf.as_mut_slice()).ok()?;
    Some(buf.as_slice().to_vec())
}

fn write_blocks_aligned(io: &mut BlockIO, media_id: u32, lba: u64, data: &[u8]) -> bool {
    let Some(mut buf) = AlignedBuf::new(data.len()) else { return false; };
    buf.as_mut_slice().copy_from_slice(data);
    io.write_blocks(media_id, lba, buf.as_slice()).is_ok()
}

fn load_table(io: &mut BlockIO, media_id: u32, h: &Header, block_size: usize, last_block: u64) -> Option<TableInfo> {
    let full_bytes = (h.num as usize).checked_mul(h.esize as usize)?;
    let scan_entries = (h.num as usize).min(MAX_SCAN_ENTRIES as usize);
    let scan_bytes = scan_entries.checked_mul(h.esize as usize)?;
    let full_table_ok = full_bytes > 0 && full_bytes <= MAX_TABLE_BYTES && (h.num as usize) <= MAX_SCAN_ENTRIES as usize;
    let bytes = if full_table_ok { full_bytes } else { scan_bytes };
    let need = (bytes + block_size - 1) / block_size * block_size;
    let start_byte = h.entry_lba.checked_mul(block_size as u64)?;
    if start_byte.checked_add(need as u64)? > (last_block + 1) * block_size as u64 { return None; }
    let raw_all = read_blocks_aligned(io, media_id, h.entry_lba, need)?;
    let raw = raw_all[0..bytes].to_vec();
    let crc_ok = full_table_ok && crc32(&raw) == h.entries_crc;
    let mut active = 0usize;
    let mut bad = 0usize;
    for i in 0..scan_entries {
        let o = i * h.esize as usize;
        let e = &raw[o..o + 128];
        if all_zero(&e[0..16]) { continue; }
        active += 1;
        let st = rd_u64(e, 32);
        let en = rd_u64(e, 40);
        if st < h.first_usable || en > h.last_usable || st > en { bad += 1; }
    }
    Some(TableInfo { raw, active, bad_ranges: bad, crc_ok })
}

fn entry_size(h: &Header, block_size: usize) -> (usize, usize) { (h.num as usize * h.esize as usize, ((h.num as usize * h.esize as usize) + block_size - 1) / block_size * block_size) }

fn is_known_type(t: &[u8]) -> u8 {
    if t == T_ESP { 0 } else if t == T_MSR { 1 } else if t == T_BASIC { 2 }
    else if t == T_RECOVERY { 3 } else if t == T_LDM_META || t == T_LDM_DATA || t == T_STORAGE_SPACES { 2 } else { 9 }
}

fn select_entries(raw: &[u8], esize: usize, first_usable: u64, last_usable: u64) -> (Vec<Vec<u8>>, usize) {
    let mut cand: Vec<(u8, Vec<u8>, u64, u64)> = Vec::new();
    let num = raw.len() / esize.max(1);
    for i in 0..num.min(MAX_SCAN_ENTRIES as usize) {
        if i * esize + 128 > raw.len() { break; }
        let o = i * esize;
        let e = &raw[o..o + 128];
        if all_zero(&e[0..16]) { continue; }
        let s = rd_u64(e, 32);
        let en = rd_u64(e, 40);
        if s < first_usable || en > last_usable || s > en { continue; }
        cand.push((is_known_type(&e[0..16]), e.to_vec(), s, en));
    }
    // Known Windows/boot partition types first, then any valid entry as a last resort.
    let mut chosen: Vec<(Vec<u8>, u64, u64)> = Vec::new();
    let mut limits = [2usize, 2, 8, 4];
    for pass in 0..2 {
        for (kind, raw_e, s, en) in cand.iter() {
            if chosen.len() >= 16 { break; }
            if (*kind == 9) != (pass == 1) { continue; }
            if *kind < 4 && limits[*kind as usize] == 0 { continue; }
            if chosen.iter().any(|(_, a, b)| *s <= *b && *en >= *a) { continue; }
            if *kind < 4 { limits[*kind as usize] -= 1; }
            chosen.push((raw_e.clone(), *s, *en));
        }
    }
    let known = chosen.iter().filter(|(e, _, _)| is_known_type(&e[0..16]) < 9).count();
    (chosen.into_iter().map(|(e, _, _)| e).collect(), known)
}

fn build_gpt(block_size: usize, last_block: u64, first_usable_in: u64, last_usable_in: u64, disk_guid: &[u8], entries: &[Vec<u8>]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let esize = 128usize;
    let num = 128usize;
    let table = num * esize;
    let table_blocks = table / block_size;
    if table_blocks < 1 || table_blocks * block_size != table { return None; }
    let first_usable = first_usable_in.max(2 + table_blocks as u64);
    let last_usable = last_usable_in.min(last_block.saturating_sub(table_blocks as u64 + 1));
    if last_usable <= first_usable { return None; }
    let mut tbl = vec![0u8; table];
    for (i, e) in entries.iter().take(num).enumerate() { tbl[i * esize..i * esize + 128].copy_from_slice(e); }
    let entries_crc = crc32(&tbl);
    let mut h = vec![0u8; block_size];
    h[0..8].copy_from_slice(GPT_SIG);
    wr_u32(&mut h, 8, 0x00010000);
    wr_u32(&mut h, 12, 92);
    h[56..72].copy_from_slice(disk_guid);
    wr_u64(&mut h, 40, first_usable);
    wr_u64(&mut h, 48, last_usable);
    wr_u32(&mut h, 80, num as u32);
    wr_u32(&mut h, 84, esize as u32);
    wr_u32(&mut h, 88, entries_crc);
    let mut primary = h.clone();
    wr_u64(&mut primary, 24, 1);
    wr_u64(&mut primary, 32, last_block);
    wr_u64(&mut primary, 72, 2);
    let pcrc = crc32(&primary[0..92]);
    wr_u32(&mut primary, 16, pcrc);

    let backup_entry_lba = last_block + 1 - table_blocks as u64;
    let mut backup = h;
    wr_u64(&mut backup, 24, last_block);
    wr_u64(&mut backup, 32, 1);
    wr_u64(&mut backup, 72, backup_entry_lba);
    let bcrc = crc32(&backup[0..92]);
    wr_u32(&mut backup, 16, bcrc);
    Some((primary, tbl.clone(), backup, tbl))
}

fn write_quarantine(device: Handle, block_size: usize, last_block: u64, p_hdr: &[u8], b_hdr: &[u8], entries: &[u8]) -> bool {
    let mut blob = Vec::new();
    blob.extend_from_slice(b"WGQ1\0\0\0\0");
    blob.extend_from_slice(&(block_size as u32).to_le_bytes());
    blob.extend_from_slice(&last_block.to_le_bytes());
    blob.extend_from_slice(p_hdr);
    blob.extend_from_slice(b_hdr);
    let keep = entries.len().min(MAX_BACKUP_BYTES);
    blob.extend_from_slice(&(keep as u64).to_le_bytes());
    blob.extend_from_slice(&entries[0..keep]);
    crate::write_file(device, "\\EFI\\WindGird\\GPTQUAR.BIN", &blob)
}


fn find_parent_disk() -> Option<Handle> {
    let own = unsafe {
        boot::open_protocol::<LoadedImageDevicePath>(
            boot::OpenProtocolParams { handle: boot::image_handle(), agent: boot::image_handle(), controller: None },
            boot::OpenProtocolAttributes::GetProtocol,
        )
    }.ok()?;
    let own_bytes = own.as_bytes().to_vec();
    drop(own);
    let handles = boot::locate_handle_buffer(SearchType::ByProtocol(&uefi::proto::media::block::BlockIoProtocol::GUID)).ok()?;
    let mut best: Option<(Handle, usize)> = None;
    for &h in handles.iter() {
        let dp = unsafe {
            boot::open_protocol::<DevicePath>(
                boot::OpenProtocolParams { handle: h, agent: boot::image_handle(), controller: None },
                boot::OpenProtocolAttributes::GetProtocol,
            )
        };
        let Ok(dp) = dp else { continue; };
        let bytes = dp.as_bytes();
        if bytes.len() <= 4 || own_bytes.len() <= bytes.len() || !own_bytes.starts_with(&bytes[..bytes.len() - 4]) { continue; }
        let score = bytes.len();
        if best.map_or(true, |(_, s)| score < s) { best = Some((h, score)); }
    }
    best.map(|(h, _)| h)
}

/// Returns Ok(true) if a repair was performed, Ok(false) if healthy, Err(()) if unrecoverable.
pub fn check_and_repair(device: Handle) -> Result<bool, ()> {
    let disk = find_parent_disk().unwrap_or(device);
    let mut io = match unsafe {
        boot::open_protocol::<BlockIO>(
            boot::OpenProtocolParams { handle: disk, agent: boot::image_handle(), controller: None },
            boot::OpenProtocolAttributes::GetProtocol,
        )
    } {
        Ok(b) => b,
        Err(e) => { println!("GPT guard: BlockIO unavailable on boot device ({:?}); skipping", e.status()); return Ok(false); }
    };
    let media_id = io.media().media_id();
    let block_size = io.media().block_size() as usize;
    let last_block = io.media().last_block();
    if block_size < 512 || block_size > 4096 || last_block < 68 {
        println!("GPT guard: unusual block geometry (bs={}, last={})", block_size, last_block);
        return Err(());
    }
    let Some(lba0) = read_blocks_aligned(&mut io, media_id, 0, block_size) else { println!("GPT guard: cannot read LBA0"); return Err(()); };
    let Some(p_raw) = read_blocks_aligned(&mut io, media_id, 1, block_size) else { println!("GPT guard: cannot read primary header"); return Err(()); };
    let Some(b_raw) = read_blocks_aligned(&mut io, media_id, last_block, block_size) else { println!("GPT guard: cannot read backup header"); return Err(()); };

    let p = parse_header(&p_raw, block_size, last_block, 1);
    let b = parse_header(&b_raw, block_size, last_block, last_block);
    let p_table = p.as_ref().filter(|h| h.schema_ok).and_then(|h| load_table(&mut io, media_id, h, block_size, last_block));
    let b_table = b.as_ref().filter(|h| h.schema_ok).and_then(|h| load_table(&mut io, media_id, h, block_size, last_block));

    let standard = |h: &Header| h.schema_ok && (h.num as usize) <= MAX_SCAN_ENTRIES as usize && (h.num as usize * h.esize as usize) <= MAX_TABLE_BYTES;
    let p_ok = p.as_ref().map_or(false, standard) && p_table.as_ref().map_or(false, |t| t.crc_ok && t.active <= MAX_ACTIVE && t.bad_ranges == 0);
    let b_ok = b.as_ref().map_or(false, standard) && b_table.as_ref().map_or(false, |t| t.crc_ok && t.active <= MAX_ACTIVE && t.bad_ranges == 0);

    if p_ok && b_ok {
        let pt = p_table.as_ref().unwrap();
        let bt = b_table.as_ref().unwrap();
        println!("GPT guard: OK (entries={}, active={})", p.as_ref().unwrap().num, pt.active);
        return Ok(false);
    }

    let reason = if p.is_none() { "primary header invalid" }
        else if p.as_ref().map_or(false, |h| !h.schema_ok) { "primary schema/CRC/count abnormal" }
        else if p.as_ref().map_or(false, |h| (h.num as usize) > MAX_SCAN_ENTRIES as usize) { "partition entry array is absurdly large" }
        else if p_table.as_ref().map_or(false, |t| t.active > MAX_ACTIVE) { "partition count exceeds 100" }
        else if p_table.as_ref().map_or(false, |t| t.bad_ranges > 0) { "partition entries out of bounds/overlapping" }
        else { "partition table CRC mismatch or unreadable" };
    println!("GPT guard: ANOMALY DETECTED - {}", reason);

    // Raw backup of both headers and as many partition entries as we could read.
    let backup_entries = p_table.as_ref().map(|t| t.raw.as_slice())
        .or_else(|| b_table.as_ref().map(|t| t.raw.as_slice())).unwrap_or(&[]);
    let backed = write_quarantine(device, block_size, last_block, &p_raw, &b_raw, backup_entries);
    println!("GPT guard: quarantine backup {}", if backed { "saved to \\EFI\\WindGird\\GPTQUAR.BIN" } else { "FAILED (continuing repair)" });

    // Case A: backup GPT is healthy -> restore primary from backup.
    if b_ok {
        let bh = b.as_ref().unwrap();
        let bt = b_table.as_ref().unwrap();
        let mut newp = bh.raw[0..block_size].to_vec();
        wr_u64(&mut newp, 24, 1);
        wr_u64(&mut newp, 32, last_block);
        wr_u64(&mut newp, 72, 2);
        wr_u32(&mut newp, 16, 0);
        let crc = crc32(&newp[0..92]);
        wr_u32(&mut newp, 16, crc);
        let tbl = &bt.raw[0..(bh.num as usize * bh.esize as usize)];
        let mut padded = tbl.to_vec();
        let need = (padded.len() + block_size - 1) / block_size * block_size;
        padded.resize(need, 0);
        if write_blocks_aligned(&mut io, media_id, 2, &padded)
            && write_blocks_aligned(&mut io, media_id, 1, &newp)
            && io.flush_blocks().is_ok()
        {
            println!("GPT guard: primary GPT restored from healthy backup GPT");
            return Ok(true);
        }
        println!("GPT guard: restore from backup failed");
        return Err(());
    }

    // Case B: salvage known partitions from whichever entry table is readable, rebuild both GPTs.
    let src: Option<(&Header, &TableInfo)> = if let (Some(h), Some(t)) = (p.as_ref(), p_table.as_ref()) {
        if h.schema_ok || b.is_none() { Some((h, t)) } else { b.as_ref().zip(b_table.as_ref()) }
    } else if let (Some(h), Some(t)) = (b.as_ref(), b_table.as_ref()) { Some((h, t)) } else { None };
    let (mut first_u, mut last_u, mut disk_guid, mut esize, entries);
    if let Some((sh, st)) = src {
        disk_guid = [0u8; 16];
        if let Some(ph) = p.as_ref() { if ph.schema_ok { disk_guid.copy_from_slice(&ph.raw[56..72]); } }
        if all_zero(&disk_guid) {
            if let Some(bh) = b.as_ref() { if bh.schema_ok { disk_guid.copy_from_slice(&bh.raw[56..72]); } }
        }
        if all_zero(&disk_guid) { disk_guid.copy_from_slice(&[0x57,0x47,0x32,0x30,0x32,0x36,0x47,0x50,0x54,0x47,0x55,0x41,0x52,0x44,0,1]); }
        first_u = if sh.first_usable >= 2 && sh.first_usable < last_block { sh.first_usable } else { 34 };
        last_u = if sh.last_usable > first_u && sh.last_usable < last_block { sh.last_usable } else { last_block - 33 };
        esize = sh.esize as usize;
        let (sel, _known) = select_entries(&st.raw, esize, first_u, last_u);
        entries = sel;
    } else {
        // Last resort: both GPT headers destroyed. Read the conventional entry array at LBA2.
        println!("GPT guard: both GPT headers unreadable; probing conventional entry array at LBA2");
        first_u = 34;
        last_u = last_block.saturating_sub(33);
        disk_guid = [0x57,0x47,0x32,0x30,0x32,0x36,0x47,0x50,0x54,0x47,0x55,0x41,0x52,0x44,0,1];
        esize = 128;
        let need = 128 * 128;
        let raw = read_blocks_aligned(&mut io, media_id, 2, need).unwrap_or_default();
        let (sel, known) = select_entries(&raw, esize, first_u, last_u);
        let has_esp = sel.iter().any(|e| e[0..16] == T_ESP);
        if !has_esp || known == 0 {
            println!("GPT guard: no trustworthy partition signatures found");
            return Err(());
        }
        entries = sel;
    }
    println!("GPT guard: salvaging {} partition entries", entries.len());
    if entries.is_empty() {
        println!("GPT guard: no salvageable partitions");
        return Err(());
    }
    let Some((primary, p_tbl, backup, b_tbl)) = build_gpt(block_size, last_block, first_u, last_u, &disk_guid, &entries) else {
        println!("GPT guard: geometry too small to rebuild GPT");
        return Err(());
    };
    let table_blocks = (p_tbl.len() / block_size) as u64;
    let backup_entry_lba = last_block + 1 - table_blocks;
    // Backup first, then primary; primary header written last.
    let ok = write_blocks_aligned(&mut io, media_id, backup_entry_lba, &b_tbl)
        && write_blocks_aligned(&mut io, media_id, last_block, &backup)
        && io.flush_blocks().is_ok()
        && write_blocks_aligned(&mut io, media_id, 2, &p_tbl)
        && write_blocks_aligned(&mut io, media_id, 1, &primary)
        && write_blocks_aligned(&mut io, media_id, 0, &lba0_rewritten(&lba0))
        && io.flush_blocks().is_ok();
    if ok {
        println!("GPT guard: rebuilt primary+backup GPT with {} kept partitions", entries.len());
        Ok(true)
    } else {
        println!("GPT guard: failed writing rebuilt GPT");
        Err(())
    }
}

fn lba0_rewritten(lba0: &[u8]) -> Vec<u8> {
    // Keep the protective MBR but zero any legacy code/boot signature bytes that bootkits rely on.
    let mut out = lba0.to_vec();
    // Zero legacy MBR boot code but keep the protective partition entry and boot signature.
    for b in out[0..446].iter_mut() { *b = 0; }
    if out.len() > 512 { out.truncate(512); }
    out
}
