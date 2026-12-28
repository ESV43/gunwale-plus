//! Pure-Rust ZIP and Chrome CRX2/CRX3 archive reader and safe extractor.
//!
//! Uses only `miniz_oxide` (already in the dependency tree) with strict bounds
//! against zip bombs, path traversal, absolute paths, and symlinks.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// Maximum number of entries allowed inside an extension archive.
pub const MAX_ENTRIES: usize = 512;
/// Maximum uncompressed size of any single file (8 MiB).
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum total uncompressed size of an extension archive (32 MiB).
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum raw `.crx` / `.zip` file size read from disk (24 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 24 * 1024 * 1024;

const CRX_MAGIC: &[u8; 4] = b"Cr24";
const EOCD_SIG: u32 = 0x0605_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Unix symlink mode bit in ZIP external file attributes (`S_IFLNK = 0o120000`).
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
const UNIX_SYMLINK: u32 = 0o120_000;

/// Metadata about a validated archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: usize,
    pub uncompressed_size: usize,
    pub local_header_offset: usize,
    pub is_dir: bool,
}

/// Errors produced while validating or extracting a `.crx` / `.zip` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    TooLarge,
    InvalidHeader(&'static str),
    UnsupportedFormat(&'static str),
    TooManyEntries,
    UnsafePath(String),
    Corrupt(&'static str),
    DecompressFailed(String),
    Io(String),
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "archive exceeds maximum allowed size"),
            Self::InvalidHeader(msg) => write!(f, "invalid archive header: {msg}"),
            Self::UnsupportedFormat(msg) => write!(f, "unsupported archive format: {msg}"),
            Self::TooManyEntries => write!(f, "archive contains more than {MAX_ENTRIES} entries"),
            Self::UnsafePath(p) => write!(f, "unsafe path in archive: {p}"),
            Self::Corrupt(msg) => write!(f, "corrupt archive: {msg}"),
            Self::DecompressFailed(p) => write!(f, "failed to decompress entry: {p}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<io::Error> for ArchiveError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Strip a Chrome CRX2 or CRX3 header if present, returning `(zip_slice, crx_header_pubkey)`.
///
/// Plain `.zip` archives are returned unchanged with `None`.
pub fn unwrap_crx(data: &[u8]) -> Result<(&[u8], Option<&[u8]>), ArchiveError> {
    if !data.starts_with(CRX_MAGIC) {
        return Ok((data, None));
    }
    let version = read_u32(data, 4).ok_or(ArchiveError::InvalidHeader("truncated CRX version"))?;
    match version {
        2 => {
            let pubkey_len = read_u32(data, 8)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX2 key length"))? as usize;
            let sig_len = read_u32(data, 12)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX2 signature length"))? as usize;
            let key_start = 16usize;
            let key_end = key_start
                .checked_add(pubkey_len)
                .ok_or(ArchiveError::InvalidHeader("CRX2 key length overflow"))?;
            let zip_start = key_end
                .checked_add(sig_len)
                .ok_or(ArchiveError::InvalidHeader("CRX2 signature length overflow"))?;
            let pubkey = data
                .get(key_start..key_end)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX2 public key"))?;
            let zip = data
                .get(zip_start..)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX2 payload"))?;
            Ok((zip, Some(pubkey)))
        }
        3 => {
            let header_len = read_u32(data, 8)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX3 header length"))? as usize;
            let header_start = 12usize;
            let zip_start = header_start
                .checked_add(header_len)
                .ok_or(ArchiveError::InvalidHeader("CRX3 header length overflow"))?;
            let header = data
                .get(header_start..zip_start)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX3 header"))?;
            let zip = data
                .get(zip_start..)
                .ok_or(ArchiveError::InvalidHeader("truncated CRX3 payload"))?;
            Ok((zip, Some(header)))
        }
        _ => Err(ArchiveError::UnsupportedFormat("only CRX2, CRX3, and ZIP archives are supported")),
    }
}

/// Validate a relative path from an archive and return its normalized `PathBuf`.
pub fn sanitize_entry_path(raw: &str) -> Result<PathBuf, ArchiveError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }
    if raw.starts_with('/') {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }
    let path = Path::new(trimmed);
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(ArchiveError::UnsafePath(raw.to_string()));
                }
                clean.push(part);
            }
            _ => return Err(ArchiveError::UnsafePath(raw.to_string())),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ArchiveError::UnsafePath(raw.to_string()));
    }
    Ok(clean)
}

/// Locate the End-of-Central-Directory record at the tail of a ZIP buffer.
/// Verifies the trailing comment length matches the buffer end so random bytes
/// inside a comment cannot spoof the EOCD record.
fn find_eocd(zip: &[u8]) -> Result<usize, ArchiveError> {
    if zip.len() < 22 {
        return Err(ArchiveError::InvalidHeader("buffer smaller than EOCD"));
    }
    let min_pos = zip.len().saturating_sub(22 + u16::MAX as usize);
    let mut pos = zip.len() - 22;
    loop {
        if read_u32(zip, pos) == Some(EOCD_SIG) {
            if let Some(comment_len) = read_u16(zip, pos + 20)
                && pos.checked_add(22).and_then(|v| v.checked_add(comment_len as usize)) == Some(zip.len())
            {
                return Ok(pos);
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    Err(ArchiveError::InvalidHeader("missing ZIP end-of-central-directory record"))
}

/// Parse all Central Directory entries inside a ZIP slice.
pub fn parse_entries(zip: &[u8]) -> Result<Vec<ZipEntry>, ArchiveError> {
    let eocd = find_eocd(zip)?;
    let entry_count = read_u16(zip, eocd + 10).ok_or(ArchiveError::Corrupt("EOCD entry count"))? as usize;
    if entry_count > MAX_ENTRIES {
        return Err(ArchiveError::TooManyEntries);
    }
    let cd_size = read_u32(zip, eocd + 12).ok_or(ArchiveError::Corrupt("EOCD central dir size"))? as usize;
    let cd_offset = read_u32(zip, eocd + 16).ok_or(ArchiveError::Corrupt("EOCD central dir offset"))? as usize;
    let cd_end = cd_offset.checked_add(cd_size).ok_or(ArchiveError::Corrupt("central dir overflow"))?;
    if cd_end > zip.len() {
        return Err(ArchiveError::Corrupt("central dir extends past archive"));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut cursor = cd_offset;
    for _ in 0..entry_count {
        if cursor.checked_add(46).is_none_or(|end| end > cd_end) {
            return Err(ArchiveError::Corrupt("truncated central dir record"));
        }
        if read_u32(zip, cursor) != Some(CD_SIG) {
            return Err(ArchiveError::Corrupt("invalid central dir signature"));
        }
        let flags = read_u16(zip, cursor + 8).ok_or(ArchiveError::Corrupt("CD flags"))?;
        if (flags & 1) != 0 {
            return Err(ArchiveError::UnsupportedFormat("encrypted ZIP entries are not supported"));
        }
        let method = read_u16(zip, cursor + 10).ok_or(ArchiveError::Corrupt("CD method"))?;
        let compressed_size = read_u32(zip, cursor + 20).ok_or(ArchiveError::Corrupt("CD comp size"))? as usize;
        let uncompressed_size = read_u32(zip, cursor + 24).ok_or(ArchiveError::Corrupt("CD uncomp size"))? as usize;
        let name_len = read_u16(zip, cursor + 28).ok_or(ArchiveError::Corrupt("CD name len"))? as usize;
        let extra_len = read_u16(zip, cursor + 30).ok_or(ArchiveError::Corrupt("CD extra len"))? as usize;
        let comment_len = read_u16(zip, cursor + 32).ok_or(ArchiveError::Corrupt("CD comment len"))? as usize;
        let external_attrs = read_u32(zip, cursor + 38).ok_or(ArchiveError::Corrupt("CD attrs"))?;
        let local_header_offset = read_u32(zip, cursor + 42).ok_or(ArchiveError::Corrupt("CD offset"))? as usize;

        let name_start = cursor + 46;
        let name_end = name_start.checked_add(name_len).ok_or(ArchiveError::Corrupt("CD name overflow"))?;
        let name_bytes = zip.get(name_start..name_end).ok_or(ArchiveError::Corrupt("CD name truncated"))?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| ArchiveError::Corrupt("non-UTF-8 entry name"))?
            .to_string();

        // Reject Unix symlinks inside archives.
        let unix_mode = external_attrs >> 16;
        if (unix_mode & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK {
            return Err(ArchiveError::UnsafePath(name));
        }

        let is_dir = name.ends_with('/');
        if !is_dir {
            let _ = sanitize_entry_path(&name)?;
            if uncompressed_size > MAX_FILE_BYTES {
                return Err(ArchiveError::TooLarge);
            }
            if method != METHOD_STORED && method != METHOD_DEFLATE {
                return Err(ArchiveError::UnsupportedFormat("unsupported ZIP compression method"));
            }
        }

        entries.push(ZipEntry {
            name,
            method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            is_dir,
        });

        cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ArchiveError::Corrupt("CD record overflow"))?;
        if cursor > cd_end {
            return Err(ArchiveError::Corrupt("CD record extends past central dir"));
        }
    }

    Ok(entries)
}

/// Extract the raw uncompressed bytes of one ZIP entry with a strict size limit.
pub fn extract_entry_bytes(zip: &[u8], entry: &ZipEntry) -> Result<Vec<u8>, ArchiveError> {
    let lfh = entry.local_header_offset;
    if read_u32(zip, lfh) != Some(LFH_SIG) {
        return Err(ArchiveError::Corrupt("invalid local file header"));
    }
    let name_len = read_u16(zip, lfh + 26).ok_or(ArchiveError::Corrupt("LFH name len"))? as usize;
    let extra_len = read_u16(zip, lfh + 28).ok_or(ArchiveError::Corrupt("LFH extra len"))? as usize;
    let data_start = lfh
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or(ArchiveError::Corrupt("LFH offset overflow"))?;
    let data_end = data_start
        .checked_add(entry.compressed_size)
        .ok_or(ArchiveError::Corrupt("LFH data overflow"))?;
    let compressed = zip.get(data_start..data_end).ok_or(ArchiveError::Corrupt("LFH data truncated"))?;

    match entry.method {
        METHOD_STORED => {
            if compressed.len() > MAX_FILE_BYTES {
                return Err(ArchiveError::TooLarge);
            }
            Ok(compressed.to_vec())
        }
        METHOD_DEFLATE => miniz_oxide::inflate::decompress_to_vec_with_limit(compressed, MAX_FILE_BYTES)
            .map_err(|_| ArchiveError::DecompressFailed(entry.name.clone())),
        _ => Err(ArchiveError::UnsupportedFormat("unsupported ZIP compression method")),
    }
}

/// Safely extract a `.crx` or `.zip` archive file into `dest_dir`.
///
/// Creates `dest_dir` if missing and returns the number of extracted files.
pub fn extract_archive_file(archive_path: &Path, dest_dir: &Path) -> Result<usize, ArchiveError> {
    let meta = fs::metadata(archive_path)?;
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    let bytes = fs::read(archive_path)?;
    extract_archive_bytes(&bytes, dest_dir)
}

/// Safely extract raw `.crx` or `.zip` bytes into `dest_dir`.
/// On failure, removes partial output written to `dest_dir` so corrupt archives
/// never leave half-extracted files behind.
pub fn extract_archive_bytes(bytes: &[u8], dest_dir: &Path) -> Result<usize, ArchiveError> {
    let (zip, _) = unwrap_crx(bytes)?;
    let entries = parse_entries(zip)?;
    fs::create_dir_all(dest_dir)?;

    let result = (|| -> Result<usize, ArchiveError> {
        let mut total_written = 0usize;
        let mut file_count = 0usize;
        for entry in &entries {
            if entry.is_dir {
                continue;
            }
            let rel = sanitize_entry_path(&entry.name)?;
            let data = extract_entry_bytes(zip, entry)?;
            total_written = total_written
                .checked_add(data.len())
                .ok_or(ArchiveError::TooLarge)?;
            if total_written > MAX_TOTAL_BYTES {
                return Err(ArchiveError::TooLarge);
            }
            let target = dest_dir.join(&rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = File::create(&target)?;
            file.write_all(&data)?;
            file_count += 1;
        }
        Ok(file_count)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(dest_dir);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in files {
            let offset = buf.len() as u32;
            let name_bytes = name.as_bytes();
            let len = data.len() as u32;
            // Local file header
            buf.extend_from_slice(&LFH_SIG.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes()); // version
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&METHOD_STORED.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // time/date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(data);

            // Central directory header
            cd.extend_from_slice(&CD_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&METHOD_STORED.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = buf.len() as u32;
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);
        // EOCD
        buf.extend_from_slice(&EOCD_SIG.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(files.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(files.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn extracts_crx3_and_plain_zip() {
        let zip = build_stored_zip(&[
            ("manifest.json", br#"{"manifest_version":3,"name":"Test","version":"1.0"}"#),
            ("js/content.js", b"console.log('hi');"),
        ]);
        let mut crx3 = Vec::new();
        crx3.extend_from_slice(CRX_MAGIC);
        crx3.extend_from_slice(&3u32.to_le_bytes());
        crx3.extend_from_slice(&4u32.to_le_bytes());
        crx3.extend_from_slice(b"hdr!");
        crx3.extend_from_slice(&zip);

        let dir = tempfile::tempdir().unwrap();
        let count = extract_archive_bytes(&crx3, dir.path()).unwrap();
        assert_eq!(count, 2);
        assert!(dir.path().join("manifest.json").exists());
        assert_eq!(fs::read_to_string(dir.path().join("js/content.js")).unwrap(), "console.log('hi');");
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(sanitize_entry_path("../evil.js").is_err());
        assert!(sanitize_entry_path("/etc/passwd").is_err());
        assert!(sanitize_entry_path("a\\b.js").is_err());
        assert!(sanitize_entry_path("ok/nested/file.js").is_ok());

        let zip = build_stored_zip(&[("../escape.txt", b"bad")]);
        assert!(parse_entries(&zip).is_err());
    }
}
