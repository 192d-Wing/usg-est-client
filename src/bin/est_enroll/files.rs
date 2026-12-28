// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! The private key and certificate files of `est-enroll`.
//!
//! A new key is saved as `<key file>.new` before the request is sent, so that no certificate
//! is ever issued for a key that is lost. Until the certificate is there, the old key and
//! certificate stay in place, and the next run uses the saved key again. The certificate is
//! written to `<certificate file>.new` before anything is replaced. A run that is interrupted
//! after that is finished by the next one (NIST SP 800-53 Rev 5: SC-12, AC-3).

use rcgen::{KeyPair, PublicKeyData};
use std::error::Error;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use x509_cert::Certificate;
use x509_cert::der::Encode;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Limit for a key or certificate file.
const MAX_FILE_SIZE: u64 = 1024 * 1024;

pub struct CertificateFiles {
    key: PathBuf,
    certificate: PathBuf,
    new_key: PathBuf,
    new_certificate: PathBuf,
    /// Held until the end, so that two runs do not mix their files.
    _lock: File,
}

impl CertificateFiles {
    /// Lock these files for this run. Returns true with them if this finished an installation
    /// that was interrupted.
    pub fn open(key: &Path, certificate: &Path) -> Result<(Self, bool)> {
        let (key, certificate) = (resolve(key)?, resolve(certificate)?);
        let lock = with(&key, ".lock");
        let (new_key, new_certificate) = (with(&key, ".new"), with(&certificate, ".new"));
        let paths = [&key, &certificate, &new_key, &new_certificate, &lock];
        for (i, path) in paths.iter().enumerate() {
            if paths[..i].contains(path) {
                return Err("The key and the certificate need different files".into());
            }
            if path.is_dir() {
                return Err(format!("{} is a folder", path.display()).into());
            }
        }

        // Nobody else may open the lock file: whoever can read it can hold the lock.
        if !exists(&lock) {
            NewFile::create(lock.clone(), true)?.finish(b"")?;
        }
        let lock_file = open_own(&lock, 0o077)?;
        lock_file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => format!("Another est-enroll uses {}", key.display()),
            TryLockError::Error(e) => at(&lock, e),
        })?;
        let files = Self {
            key,
            certificate,
            new_key,
            new_certificate,
            _lock: lock_file,
        };
        let is_finished = files.finish_interrupted()?;
        // Find a folder without write access before the request.
        NewFile::create(files.new_certificate.clone(), false)?;
        Ok((files, is_finished))
    }

    /// Whether the key or the certificate file exists.
    pub fn exist(&self) -> bool {
        exists(&self.key) || exists(&self.certificate)
    }

    /// The new certificate of an interrupted run is installed if its key is there. Otherwise it
    /// was not written completely, and is deleted.
    fn finish_interrupted(&self) -> Result<bool> {
        if !exists(&self.new_certificate) {
            return Ok(false);
        }
        let file = open_own(&self.new_certificate, 0o022)?;
        if let Ok(certificate) = read_certificate(&self.new_certificate, file) {
            let is_valid = super::seconds_left(&certificate).is_ok_and(|seconds| seconds > 0);
            if is_valid && exists(&self.new_key) && is_pair(&certificate, &self.saved_key()?) {
                self.replace(true)?;
                return Ok(true);
            }
            // The key was already replaced, so the old certificate is of no use.
            if load_key(&self.key).is_ok_and(|key| is_pair(&certificate, &key)) {
                self.replace(false)?;
                return Ok(true);
            }
        }
        std::fs::remove_file(&self.new_certificate).map_err(|e| at(&self.new_certificate, e))?;
        Ok(false)
    }

    /// The key that the last run saved without getting a certificate, or a new one that is
    /// saved now.
    pub fn new_key(&self) -> Result<KeyPair> {
        if exists(&self.new_key) {
            println!(
                "Using the key of the last request: {}",
                self.new_key.display()
            );
            return self.saved_key();
        }
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .map_err(|e| format!("Failed to generate a key: {e}"))?;
        let pem = Zeroizing::new(key.serialize_pem());
        NewFile::create(self.new_key.clone(), true)?.finish(pem.as_bytes())?;
        println!("Private key saved: {}", self.new_key.display());
        Ok(key)
    }

    fn saved_key(&self) -> Result<KeyPair> {
        read_key(&self.new_key, open_own(&self.new_key, 0o077)?)
    }

    /// Install these certificates. Without `is_new_key`, the key file stays as it is.
    pub fn install(&self, certificates: &str, is_new_key: bool) -> Result<()> {
        NewFile::create(self.new_certificate.clone(), false)?.finish(certificates.as_bytes())?;
        self.replace(is_new_key).map_err(|e| {
            format!("{e}. The new key and certificate are saved: run the command again").into()
        })
    }

    fn replace(&self, is_new_key: bool) -> Result<()> {
        if is_new_key {
            std::fs::rename(&self.new_key, &self.key).map_err(|e| at(&self.key, e))?;
            sync_folder(&self.key)?;
        }
        std::fs::rename(&self.new_certificate, &self.certificate)
            .map_err(|e| at(&self.certificate, e))?;
        sync_folder(&self.certificate)
    }
}

pub fn is_pair(certificate: &Certificate, key: &KeyPair) -> bool {
    let info = certificate.tbs_certificate().subject_public_key_info();
    info.to_der()
        .is_ok_and(|info| info == key.subject_public_key_info())
}

/// Open a file that an earlier run left behind. Someone who can write to the folder could have
/// put their own file there. So it must be a regular file of this user, without the access
/// rights in `forbidden`.
fn open_own(path: &Path, forbidden: u32) -> Result<File> {
    let entry = std::fs::symlink_metadata(path).map_err(|e| at(path, e))?;
    if !entry.is_file() {
        return Err(format!("{} is not a regular file", path.display()).into());
    }
    let file = File::open(path).map_err(|e| at(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let probe = with(path, &format!(".{}.tmp", std::process::id()));
        let own = NewFile::create(probe, true)?.file.metadata()?.uid();
        let opened = file.metadata()?;
        // Not replaced, for example by a link, since the check above
        let is_same = (opened.dev(), opened.ino()) == (entry.dev(), entry.ino());
        if !is_same || opened.uid() != own || opened.mode() & forbidden != 0 {
            return Err(format!(
                "{} belongs to another user or is open to others: check it and delete it",
                path.display()
            )
            .into());
        }
    }
    #[cfg(not(unix))]
    let _ = forbidden;
    Ok(file)
}

/// Whether other users have access to this file. Always false where this is unknown.
pub fn is_open_to_others(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).is_ok_and(|metadata| metadata.mode() & 0o077 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Read the private key in this file.
pub fn load_key(path: &Path) -> Result<KeyPair> {
    read_key(path, File::open(path).map_err(|e| at(path, e))?)
}

fn read_key(path: &Path, file: File) -> Result<KeyPair> {
    let pem = Zeroizing::new(read(path, file)?);
    let pem = std::str::from_utf8(&pem).map_err(|_| format!("{} is not PEM", path.display()))?;
    KeyPair::from_pem(pem)
        .map_err(|_| format!("{} has no usable private key", path.display()).into())
}

/// Read the first certificate in this file.
pub fn load_certificate(path: &Path) -> Result<Certificate> {
    read_certificate(path, File::open(path).map_err(|e| at(path, e))?)
}

fn read_certificate(path: &Path, file: File) -> Result<Certificate> {
    let pem = read(path, file)?;
    Certificate::load_pem_chain(&pem)
        .ok()
        .and_then(|chain| chain.into_iter().next())
        .ok_or_else(|| format!("{} has no usable certificate", path.display()).into())
}

fn read(path: &Path, file: File) -> Result<Vec<u8>> {
    let size = file.metadata()?.len();
    if size > MAX_FILE_SIZE {
        return Err(format!("{} is too large", path.display()).into());
    }
    // With the whole capacity from the start, no copy of a key is left behind by growing.
    let mut content = Vec::with_capacity(usize::try_from(size)? + 1);
    file.take(size)
        .read_to_end(&mut content)
        .map_err(|e| at(path, e))?;
    Ok(content)
}

/// Whether there is anything at this path, also a broken link.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The path with its folder resolved, so that one file has one path.
fn resolve(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} is not a file", path.display()))?;
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    Ok(folder.canonicalize().map_err(|e| at(folder, e))?.join(name))
}

fn with(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// Write the names in the folder of this file to the disk too.
fn sync_folder(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        File::open(folder)
            .and_then(|folder| folder.sync_all())
            .map_err(|e| at(folder, e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn at(path: &Path, error: std::io::Error) -> String {
    format!("{}: {error}", path.display())
}

/// A file that did not exist before. It is deleted again unless it is finished.
struct NewFile {
    path: PathBuf,
    file: File,
    keep: bool,
}

impl NewFile {
    fn create(path: PathBuf, is_private: bool) -> Result<Self> {
        let mut options = OpenOptions::new();
        // Fails if the file exists, and does not follow a link.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if is_private { 0o600 } else { 0o644 });
        }
        #[cfg(not(unix))]
        let _ = is_private;
        let file = options.open(&path).map_err(|e| at(&path, e))?;
        Ok(Self {
            path,
            file,
            keep: false,
        })
    }

    /// Write the content to the disk and keep the file.
    fn finish(mut self, content: &[u8]) -> Result<()> {
        self.file
            .write_all(content)
            .and_then(|()| self.file.sync_all())
            .map_err(|e| at(&self.path, e))?;
        self.keep = true;
        sync_folder(&self.path)
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(directory: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        (
            directory.path().join("key.pem"),
            directory.path().join("cert.pem"),
        )
    }

    fn open(key: &Path, certificate: &Path) -> CertificateFiles {
        let (files, is_finished) = CertificateFiles::open(key, certificate).unwrap();
        assert!(!is_finished);
        files
    }

    /// A certificate for this key, in PEM.
    fn certificate_for(key: &KeyPair) -> String {
        let params = rcgen::CertificateParams::new(vec!["test.example.com".to_string()]);
        params.unwrap().self_signed(key).unwrap().pem()
    }

    #[test]
    fn saved_key_is_private_and_used_again() {
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let first = open(&key, &certificate).new_key().unwrap();
        assert!(!exists(&key) && !exists(&certificate));
        assert!(!exists(&with(&certificate, ".new")));
        assert!(!is_open_to_others(&with(&key, ".new")));

        let files = open(&key, &certificate);
        let second = files.new_key().unwrap();
        assert_eq!(first.serialize_der(), second.serialize_der());
        files.install("certificate", true).unwrap();
        assert_eq!(
            load_key(&key).unwrap().serialize_der(),
            first.serialize_der()
        );
        assert_eq!(std::fs::read(&certificate).unwrap(), b"certificate");
        // And the lock
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 3);
    }

    #[test]
    fn interrupted_installation_is_finished() {
        // Interrupted before or after the key was moved
        for is_key_moved in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let (key, certificate) = paths(&directory);
            std::fs::write(&key, "old").unwrap();
            std::fs::write(&certificate, "old").unwrap();
            let pair = open(&key, &certificate).new_key().unwrap();
            let pem = certificate_for(&pair);
            std::fs::write(with(&certificate, ".new"), &pem).unwrap();
            if is_key_moved {
                std::fs::rename(with(&key, ".new"), &key).unwrap();
            }

            let (_, is_finished) = CertificateFiles::open(&key, &certificate).unwrap();
            assert!(is_finished);
            assert!(is_pair(
                &load_certificate(&certificate).unwrap(),
                &load_key(&key).unwrap()
            ));
            assert!(!exists(&with(&key, ".new")) && !exists(&with(&certificate, ".new")));
        }
    }

    #[test]
    fn incomplete_or_foreign_certificate_is_not_installed() {
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let pair = open(&key, &certificate).new_key().unwrap();
        let saved = std::fs::read(with(&key, ".new")).unwrap();
        let whole = certificate_for(&pair);
        let foreign = certificate_for(&KeyPair::generate().unwrap());
        for content in ["", &whole[..whole.len() / 2], &foreign] {
            std::fs::write(with(&certificate, ".new"), content).unwrap();
            open(&key, &certificate);
            assert!(!exists(&key) && !exists(&certificate));
            assert!(!exists(&with(&certificate, ".new")));
            assert_eq!(std::fs::read(with(&key, ".new")).unwrap(), saved);
        }
    }

    #[test]
    fn two_runs_exclude_each_other() {
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let first = open(&key, &certificate);
        assert!(CertificateFiles::open(&key, &certificate).is_err());
        drop(first);
        open(&key, &certificate);
    }

    #[cfg(unix)]
    #[test]
    fn key_that_others_could_have_placed_is_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let files = open(&key, &certificate);
        files.new_key().unwrap();
        let new_key = with(&key, ".new");

        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&new_key, mode(0o640)).unwrap();
        assert!(files.new_key().is_err());

        let elsewhere = directory.path().join("elsewhere");
        std::fs::set_permissions(&new_key, mode(0o600)).unwrap();
        files.new_key().unwrap();
        std::fs::rename(&new_key, &elsewhere).unwrap();
        symlink(&elsewhere, &new_key).unwrap();
        assert!(files.new_key().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn lock_and_certificate_of_others_are_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let pair = open(&key, &certificate).new_key().unwrap();
        let (lock, new) = (with(&key, ".lock"), with(&certificate, ".new"));
        assert!(!is_open_to_others(&lock));

        let set = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set(&lock, 0o644);
        assert!(CertificateFiles::open(&key, &certificate).is_err());
        std::fs::remove_file(&lock).unwrap();
        let target = directory.path().join("target");
        symlink(&target, &lock).unwrap();
        assert!(CertificateFiles::open(&key, &certificate).is_err());
        assert!(!exists(&target));
        std::fs::remove_file(&lock).unwrap();

        std::fs::write(&new, certificate_for(&pair)).unwrap();
        set(&new, 0o666);
        assert!(CertificateFiles::open(&key, &certificate).is_err());
        assert!(!exists(&certificate) && !exists(&key));
        set(&new, 0o644);
        assert!(CertificateFiles::open(&key, &certificate).unwrap().1);
    }

    #[test]
    fn unusable_paths_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        let (key, certificate) = paths(&directory);
        let refused = |key: &Path, certificate: &Path| {
            assert!(CertificateFiles::open(key, certificate).is_err());
        };
        refused(&key, &key);
        refused(&key, &directory.path().join(".").join("key.pem"));
        refused(&with(&key, ".new"), &key);
        refused(&key, &with(&key, ".new"));
        refused(&key, &with(&key, ".lock"));
        refused(&key, &directory.path().join("missing").join("c.pem"));
        refused(directory.path(), &certificate);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn errors_do_not_show_the_key() {
        let directory = tempfile::tempdir().unwrap();
        let (key, _) = paths(&directory);
        std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n").unwrap();
        let error = load_key(&key).unwrap_err().to_string();
        assert!(!error.contains("c2VjcmV0"), "{error}");
    }
}
