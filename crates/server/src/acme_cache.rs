//! The ACME cache: the certificate bundle and the account key, kept in a
//! directory only the service user can read.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest::{Context, SHA256};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rustls_acme::{AccountCache, CertCache};

/// The most a cache file may hold. A certificate bundle and an account key
/// are each a few kB.
const MAX_CACHE_BYTES: usize = 64 * 1024;

/// What the cache directory is created with, and each file in it: the
/// service user's alone.
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// How many temporary names one write tries, in case a crash left one
/// behind.
const TEMP_NAME_ATTEMPTS: u32 = 8;

/// The certificate and account cache: `DirCache`'s file names, written
/// atomically and readable by the service user alone.
pub struct AcmeCache {
    dir: PathBuf,
}

impl AcmeCache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    async fn load(&self, name: String) -> io::Result<Option<Vec<u8>>> {
        let path = self.dir.join(name);
        background(move || read_capped(&path)).await
    }

    async fn store(&self, name: String, bytes: Vec<u8>) -> io::Result<()> {
        let dir = self.dir.clone();
        background(move || write_atomically(&dir, &name, &bytes)).await
    }
}

#[async_trait::async_trait]
impl CertCache for AcmeCache {
    type EC = io::Error;

    async fn load_cert(
        &self,
        domains: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EC> {
        self.load(cert_file_name(domains, directory_url)).await
    }

    async fn store_cert(
        &self,
        domains: &[String],
        directory_url: &str,
        cert: &[u8],
    ) -> Result<(), Self::EC> {
        self.store(cert_file_name(domains, directory_url), cert.to_vec())
            .await
    }
}

#[async_trait::async_trait]
impl AccountCache for AcmeCache {
    type EA = io::Error;

    async fn load_account(
        &self,
        contact: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EA> {
        self.load(account_file_name(contact, directory_url)).await
    }

    async fn store_account(
        &self,
        contact: &[String],
        directory_url: &str,
        account: &[u8],
    ) -> Result<(), Self::EA> {
        self.store(account_file_name(contact, directory_url), account.to_vec())
            .await
    }
}

/// Runs a file operation off the runtime's threads; the cache's reads and
/// writes are blocking.
async fn background<T: Send + 'static>(
    op: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(op)
        .await
        .map_err(io::Error::other)?
}

/// The name `DirCache` gives a certificate bundle.
fn cert_file_name(domains: &[String], directory_url: &str) -> String {
    format!("cached_cert_{}", name_hash(domains, directory_url))
}

/// The name `DirCache` gives an account key.
fn account_file_name(contact: &[String], directory_url: &str) -> String {
    format!("cached_account_{}", name_hash(contact, directory_url))
}

/// `DirCache`'s hash of the names an entry covers and the directory URL,
/// so the files `DirCache` wrote are read under the same names.
fn name_hash(parts: &[String], directory_url: &str) -> String {
    let mut context = Context::new(&SHA256);
    for part in parts {
        context.update(part.as_bytes());
        context.update(&[0]);
    }
    context.update(directory_url.as_bytes());
    URL_SAFE_NO_PAD.encode(context.finish())
}

/// Creates `dir` and any missing parent. A directory that already exists
/// keeps its mode.
pub fn ensure_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(DIR_MODE);
    }
    builder.create(dir)
}

/// A cache file's bytes, or `None` when there is none. Past
/// `MAX_CACHE_BYTES` it is not a file this cache wrote.
fn read_capped(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CACHE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CACHE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cache file is over {MAX_CACHE_BYTES} bytes"),
        ));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` as `name` in `dir`: a temporary file beside it, flushed to
/// disk, renamed over the target, then the directory flushed. A crash leaves
/// the old file or the new one, never a torn one.
fn write_atomically(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    ensure_dir(dir)?;
    let (file, tmp) = create_temp(dir)?;
    let target = dir.join(name);
    if let Err(err) = write_and_rename(file, &tmp, &target, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    sync_dir(dir)
}

/// Fills `file` with `bytes`, flushes it to disk, closes it, and renames it
/// over `target`.
fn write_and_rename(mut file: fs::File, tmp: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()?;
    // Windows refuses to rename an open file.
    drop(file);
    fs::rename(tmp, target)
}

/// A new temporary file in `dir` and its path.
fn create_temp(dir: &Path) -> io::Result<(fs::File, PathBuf)> {
    for _ in 0..TEMP_NAME_ATTEMPTS {
        let path = dir.join(temp_name());
        match create_private(&path) {
            Ok(file) => return Ok((file, path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name in the cache directory",
    ))
}

/// A name no other write in this process uses.
fn temp_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".tmp-{}-{seq}", std::process::id())
}

/// A new file at `path`, readable by the service user alone from its first
/// byte.
fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(FILE_MODE);
    }
    options.open(path)
}

/// Flushes the rename itself, so the new file survives a crash too.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// A directory has no handle to flush here; the rename is atomic still.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_acme::caches::DirCache;

    const DOMAINS: [&str; 1] = ["relay.test"];
    const CONTACT: [&str; 1] = ["mailto:admin@example.com"];
    const DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

    fn domains() -> Vec<String> {
        DOMAINS.map(String::from).to_vec()
    }

    fn contact() -> Vec<String> {
        CONTACT.map(String::from).to_vec()
    }

    #[tokio::test]
    async fn a_stored_certificate_reads_back() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AcmeCache::new(tmp.path());
        assert_eq!(cache.load_cert(&domains(), DIRECTORY).await.unwrap(), None);
        cache
            .store_cert(&domains(), DIRECTORY, b"bundle")
            .await
            .unwrap();
        assert_eq!(
            cache.load_cert(&domains(), DIRECTORY).await.unwrap(),
            Some(b"bundle".to_vec())
        );
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_file_is_readable_by_the_service_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let cache = AcmeCache::new(tmp.path());
        cache
            .store_account(&contact(), DIRECTORY, b"account")
            .await
            .unwrap();
        let path = tmp.path().join(account_file_name(&contact(), DIRECTORY));
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_directory_is_created_readable_by_the_service_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("acme/cache");
        AcmeCache::new(&dir)
            .store_cert(&domains(), DIRECTORY, b"bundle")
            .await
            .unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_write_that_fails_leaves_the_previous_file_intact() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let cache = AcmeCache::new(tmp.path());
        cache
            .store_cert(&domains(), DIRECTORY, b"whole")
            .await
            .unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(tmp.path().join("root-probe"), b"").is_ok() {
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            return; // root ignores permissions; nothing to observe
        }
        let failed = cache.store_cert(&domains(), DIRECTORY, b"torn").await;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(failed.is_err());
        assert_eq!(
            cache.load_cert(&domains(), DIRECTORY).await.unwrap(),
            Some(b"whole".to_vec())
        );
    }

    #[tokio::test]
    async fn a_cache_file_over_the_cap_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AcmeCache::new(tmp.path());
        let path = tmp.path().join(cert_file_name(&domains(), DIRECTORY));
        std::fs::write(&path, vec![b'x'; MAX_CACHE_BYTES + 1]).unwrap();
        let err = cache.load_cert(&domains(), DIRECTORY).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn the_file_names_are_dir_caches_own() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_cache = DirCache::new(tmp.path().to_path_buf());
        dir_cache
            .store_cert(&domains(), DIRECTORY, b"dir bundle")
            .await
            .unwrap();
        dir_cache
            .store_account(&contact(), DIRECTORY, b"dir account")
            .await
            .unwrap();
        let cache = AcmeCache::new(tmp.path());
        assert_eq!(
            cache.load_cert(&domains(), DIRECTORY).await.unwrap(),
            Some(b"dir bundle".to_vec())
        );
        assert_eq!(
            cache.load_account(&contact(), DIRECTORY).await.unwrap(),
            Some(b"dir account".to_vec())
        );
    }
}
