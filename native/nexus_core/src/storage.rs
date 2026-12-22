use crate::{Identity, StorageError};
use rand::{rngs::OsRng, RngCore};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Save an encrypted identity using an atomic file replacement.
pub fn save_identity(identity: &Identity, path: &Path, password: &str) -> Result<(), StorageError> {
    let encrypted = identity.export_encrypted(password)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    let mut random = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| StorageError::RandomGenerationFailed)?;

    let suffix: String = random.iter().map(|b| format!("{:02x}", b)).collect();

    let temp_path = parent.join(format!(".nexus-identity-{}.tmp", suffix));

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options
            .open(&temp_path)
            .map_err(|_| StorageError::IoError)?;

        file.write_all(&encrypted)
            .map_err(|_| StorageError::IoError)?;

        file.sync_all().map_err(|_| StorageError::IoError)?;

        drop(file);

        fs::rename(&temp_path, path).map_err(|_| StorageError::IoError)?;

        // Best-effort durability of the directory entry.
        if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
            let _ = directory.sync_all();
        }

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    result
}

/// Load and decrypt an identity from a file.
pub fn load_identity(path: &Path, password: &str) -> Result<Identity, StorageError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| StorageError::IoError)?;

    if !metadata.file_type().is_file() {
        return Err(StorageError::InvalidFormat);
    }

    // The encrypted identity format has a fixed size.
    if metadata.len() != 96 {
        return Err(StorageError::InvalidFormat);
    }

    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| StorageError::IoError)?;

    let mut encrypted = Vec::with_capacity(96);

    file.read_to_end(&mut encrypted)
        .map_err(|_| StorageError::IoError)?;

    if encrypted.len() != 96 {
        return Err(StorageError::InvalidFormat);
    }

    Identity::import_encrypted(&encrypted, password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn test_path() -> std::path::PathBuf {
        let mut random = [0u8; 16];
        OsRng.fill_bytes(&mut random);

        let suffix: String = random.iter().map(|b| format!("{:02x}", b)).collect();

        std::env::temp_dir().join(format!("nexus-test-{}.identity", suffix))
    }

    #[test]
    fn identity_is_saved_and_restored_from_disk() {
        let identity = Identity::generate();
        let original = identity.public_identity();
        let path = test_path();

        save_identity(&identity, &path, "NexusStrongPassword2026").unwrap();

        assert!(path.exists());

        let restored = load_identity(&path, "NexusStrongPassword2026").unwrap();

        assert_eq!(original, restored.public_identity());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn disk_restore_rejects_wrong_password() {
        let identity = Identity::generate();
        let path = test_path();

        save_identity(&identity, &path, "NexusStrongPassword2026").unwrap();

        let result = load_identity(&path, "WrongPassword2026");

        assert!(matches!(result, Err(StorageError::AuthenticationFailed)));

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn disk_restore_rejects_corrupted_file() {
        let identity = Identity::generate();
        let path = test_path();

        save_identity(&identity, &path, "NexusStrongPassword2026").unwrap();

        let mut bytes = fs::read(&path).unwrap();
        bytes[40] ^= 0x01;
        fs::write(&path, bytes).unwrap();

        let result = load_identity(&path, "NexusStrongPassword2026");

        assert!(matches!(result, Err(StorageError::AuthenticationFailed)));

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn truncated_identity_file_is_rejected() {
        let identity = Identity::generate();
        let encrypted = identity.export_encrypted("StrongPassword123!").unwrap();
        let truncated = &encrypted[..encrypted.len() - 1];

        assert!(Identity::import_encrypted(truncated, "StrongPassword123!").is_err());
    }

    #[test]
    fn oversized_identity_file_is_rejected() {
        let identity = Identity::generate();
        let mut encrypted = identity.export_encrypted("StrongPassword123!").unwrap();
        encrypted.push(0);

        assert!(Identity::import_encrypted(&encrypted, "StrongPassword123!").is_err());
    }

    #[test]
    fn unknown_identity_format_is_rejected() {
        let identity = Identity::generate();
        let mut encrypted = identity.export_encrypted("StrongPassword123!").unwrap();
        encrypted[0] ^= 0xFF;

        assert!(Identity::import_encrypted(&encrypted, "StrongPassword123!").is_err());
    }
}
