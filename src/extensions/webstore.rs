//! Chrome Web Store downloads. Only a verified package can reach the review page.
use super::{ExtensionSource, ExtensionStore, InstalledExtension, Manifest, zip};
use ring::signature;
use std::{fs, path::Path, time::Duration};
use tempfile::TempDir;
use url::Url;

pub fn listing_id(address: &str) -> Option<String> {
    let url = Url::parse(address).ok()?;
    if url.scheme() != "https" || url.host_str()? != "chromewebstore.google.com" || url.port().is_some() {
        return None;
    }
    let path = url.path().strip_prefix("/detail/")?.trim_end_matches('/');
    let id = path.rsplit('/').next()?;
    (id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))).then(|| id.to_owned())
}

// CRX3 uses length-delimited protobuf fields for the proofs and signed data.
fn varint(input: &mut &[u8]) -> Option<u32> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        if shift == 28 && byte > 15 { return None; }
        value |= u32::from(byte & 127) << shift;
        if byte < 128 { return Some(value); }
    }
    None
}

fn fields(mut input: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        let tag = varint(&mut input)?;
        if tag & 7 != 2 || result.len() >= 64 { return None; }
        let size = varint(&mut input)? as usize;
        let (value, rest) = input.split_at_checked(size)?;
        result.push((tag >> 3, value));
        input = rest;
    }
    Some(result)
}

fn field<'a>(fields: &[(u32, &'a [u8])], key: u32) -> Option<&'a [u8]> {
    let mut found = fields.iter().filter(|(tag, _)| *tag == key);
    let first = found.next()?.1;
    found.next().is_none().then_some(first)
}

// Chrome Web Store production P-256 key (Chromium components/crx_file/crx_verifier.cc,
// kPublisherKeyHash), in uncompressed point format. Never trust a key supplied by the archive.
const PUBLISHER: &[u8] = &[
    0x04, 0xb4, 0x02, 0xf9, 0xa9, 0x1c, 0xae, 0xe1, 0x0c, 0x84, 0xf8, 0xdc, 0x9b,
    0x17, 0x72, 0x98, 0xa5, 0xe0, 0x32, 0xd5, 0xdb, 0x2b, 0x59, 0xd8, 0x49, 0xc0,
    0xef, 0xbe, 0xe8, 0x6b, 0xf9, 0xf8, 0x62, 0x52, 0xb8, 0x6a, 0x35, 0x53, 0x6c,
    0x07, 0x8b, 0x38, 0xd4, 0xff, 0x9a, 0xdd, 0xbc, 0xdd, 0xf9, 0xbc, 0x48, 0x22,
    0x69, 0xcc, 0x2d, 0x6c, 0xa1, 0x01, 0x60, 0xb4, 0x51, 0xe3, 0x7b, 0xd1, 0xcf,
];

fn verified(bytes: &[u8], id: &str) -> Option<()> {
    if !bytes.starts_with(b"Cr24\x03\0\0\0") { return None; }
    let (zip, header) = zip::unwrap_crx(bytes).ok()?;
    let header = fields(header.filter(|h| h.len() <= 1024 * 1024)?)?;
    let signed = field(&header, 10000)?;
    let raw_id = field(&fields(signed)?, 1)?;
    if raw_id.len() != 16 || super::encode_id(raw_id) != id { return None; }
    let message = [b"CRX3 SignedData\0".as_slice(), &(signed.len() as u32).to_le_bytes(), signed, zip].concat();
    let key = signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, PUBLISHER);
    for (_, proof) in header.iter().filter(|(tag, _)| *tag == 3) {
        let proof = fields(proof)?;
        if field(&proof, 1)?.ends_with(PUBLISHER) && key.verify(&message, field(&proof, 2)?).is_ok() {
            return Some(());
        }
    }
    None
}

#[derive(Debug)]
pub struct Package {
    staging: TempDir,
    pub entry: InstalledExtension,
    manifest: Manifest,
}

pub fn fetch(id: &str, root: &Path) -> Result<Package, String> {
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err("Invalid Chrome Web Store ID".into());
    }
    let url = format!("https://clients2.google.com/service/update2/crx?response=redirect&prodversion=150.0.0.0&acceptformat=crx3&x=id%3D{id}%26installsource%3Dondemand%26uc");
    let mut response = crate::updater::download_agent().get(&url)
        .config().https_only(true).timeout_global(Some(Duration::from_secs(90))).build()
        .call().map_err(crate::updater::format_transport_error)?;
    if response.status().as_u16() != 200 { return Err(format!("Store returned HTTP {}", response.status())); }
    let bytes = response.body_mut().with_config().limit(zip::MAX_ARCHIVE_BYTES)
        .read_to_vec().map_err(|e| e.to_string())?;
    prepare(id, root, &bytes)
}

fn prepare(id: &str, root: &Path, bytes: &[u8]) -> Result<Package, String> {
    verified(bytes, id).ok_or("Invalid Chrome Web Store signature or extension ID")?;
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let staging = tempfile::tempdir_in(root).map_err(|e| e.to_string())?;
    zip::extract_archive_bytes(bytes, staging.path()).map_err(|e| e.to_string())?;
    let raw = fs::read_to_string(staging.path().join("manifest.json")).map_err(|e| e.to_string())?;
    let mut manifest = Manifest::parse(&raw)?;
    if let Some(lang) = &manifest.default_locale
        && lang.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && let Ok(raw) = fs::read(staging.path().join("_locales").join(lang).join("messages.json"))
        && let Ok(messages) = serde_json::from_slice::<serde_json::Value>(&raw)
    {
        for text in [&mut manifest.name, &mut manifest.description] {
            if let Some(key) = text.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__"))
                && let Some(message) = messages[key]["message"].as_str()
            {
                *text = message.to_owned();
            }
        }
    }
    let mut entry = super::entry_for(&manifest, id.to_owned(), ExtensionSource::Crx);
    for script in &manifest.content_scripts {
        entry.permissions.extend(script.matches.iter().cloned());
    }
    entry.permissions.sort();
    entry.permissions.dedup();
    Ok(Package { staging, entry, manifest })
}

impl Package {
    pub fn install(&self, store: &mut ExtensionStore, root: &Path, config: &Path) -> Result<(), String> {
        let id = &self.entry.id;
        let dest = root.join(id);
        if store.get(id).is_some() || dest.exists() { return Err("Already installed".into()); }
        if store.extensions.len() >= super::MAX_EXTENSIONS { return Err("Extension limit reached".into()); }
        fs::rename(self.staging.path(), &dest).map_err(|e| e.to_string())?;
        store.extensions.push(self.entry.clone());
        if let Err(e) = store.save(config) {
            store.extensions.pop();
            let _ = fs::remove_dir_all(dest);
            return Err(e.to_string());
        }
        store.manifests.insert(id.clone(), self.manifest.clone());
        store.cache_toolbar_icon(root, id);
        Ok(())
    }
}
