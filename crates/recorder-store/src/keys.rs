use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use recorder_core::hex::{decode_lower_hex, lower_hex};
use recorder_crypto::key::{AnchorKey, SigAlg, key_id_for_public_key};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::fs::{
    Durability, check_private_dir, open_private_read, read_private, read_private_if_present,
    replace_private, write_private_new,
};

const KEY_ID_LEN: usize = 16;
const PRIVATE_SUFFIX: &str = ".pk8";
const PUBLIC_SUFFIX: &str = ".pub.json";
const ACTIVE_FILE: &str = "active";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyRecord {
    pub key_id: String,
    pub sig_alg: SigAlg,
    pub public_key_hex: String,
}

pub trait KeyStore {
    fn generate(&self, sig_alg: SigAlg) -> Result<PublicKeyRecord, StoreError>;
    fn active(&self) -> Result<Option<PublicKeyRecord>, StoreError>;
    fn public_keys(&self) -> Result<Vec<PublicKeyRecord>, StoreError>;
    fn signer(&self, record: &PublicKeyRecord) -> Result<AnchorKey, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn private_path(&self, key_id: &str) -> PathBuf {
        self.dir.join(format!("{key_id}{PRIVATE_SUFFIX}"))
    }

    fn public_path(&self, key_id: &str) -> PathBuf {
        self.dir.join(format!("{key_id}{PUBLIC_SUFFIX}"))
    }

    fn dir_is_present(&self) -> Result<bool, StoreError> {
        match check_private_dir(&self.dir) {
            Ok(()) => Ok(true),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn public_record(&self, key_id: &str) -> Result<PublicKeyRecord, StoreError> {
        let path = self.public_path(key_id);
        let invalid = |reason| StoreError::KeyFile {
            path: path.clone(),
            reason,
        };
        let record: PublicKeyRecord = serde_json::from_slice(&read_private(&path)?)
            .map_err(|_| invalid("it is not a public key record"))?;
        let public_key = decode_lower_hex(&record.public_key_hex)
            .ok_or_else(|| invalid("the public key is not lower-case hex"))?;
        if record.key_id != key_id || key_id_for_public_key(&public_key) != key_id {
            return Err(invalid("the key id does not match the public key"));
        }
        Ok(record)
    }
}

impl KeyStore for FileKeyStore {
    fn generate(&self, sig_alg: SigAlg) -> Result<PublicKeyRecord, StoreError> {
        check_private_dir(&self.dir)?;
        let key = AnchorKey::generate(sig_alg)?;
        let record = PublicKeyRecord {
            key_id: key.key_id(),
            sig_alg,
            public_key_hex: lower_hex(&key.public_key()),
        };
        write_private_new(&self.private_path(&record.key_id), &key.to_pkcs8()?)?;
        write_private_new(
            &self.public_path(&record.key_id),
            &serde_json::to_vec(&record)?,
        )?;
        replace_private(
            &self.dir.join(ACTIVE_FILE),
            record.key_id.as_bytes(),
            Durability::Synced,
        )?;
        Ok(record)
    }

    fn active(&self) -> Result<Option<PublicKeyRecord>, StoreError> {
        if !self.dir_is_present()? {
            return Ok(None);
        }
        let path = self.dir.join(ACTIVE_FILE);
        let Some(contents) = read_private_if_present(&path)? else {
            return Ok(None);
        };
        let key_id = std::str::from_utf8(&contents)
            .ok()
            .map(str::trim)
            .filter(|candidate| is_key_id(candidate))
            .ok_or(StoreError::KeyFile {
                path,
                reason: "it does not hold a key id",
            })?;
        self.public_record(key_id).map(Some)
    }

    fn public_keys(&self) -> Result<Vec<PublicKeyRecord>, StoreError> {
        if !self.dir_is_present()? {
            return Ok(Vec::new());
        }
        let mut key_ids = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(StoreError::io("list", &self.dir))? {
            let name = entry
                .map_err(StoreError::io("list", &self.dir))?
                .file_name();
            let key_id = name
                .to_str()
                .and_then(|name| name.strip_suffix(PUBLIC_SUFFIX));
            if let Some(key_id) = key_id.filter(|candidate| is_key_id(candidate)) {
                key_ids.push(key_id.to_owned());
            }
        }
        key_ids.sort();
        key_ids
            .iter()
            .map(|key_id| self.public_record(key_id))
            .collect()
    }

    fn signer(&self, record: &PublicKeyRecord) -> Result<AnchorKey, StoreError> {
        check_private_dir(&self.dir)?;
        if !is_key_id(&record.key_id) {
            return Err(StoreError::KeyFile {
                path: self.dir.clone(),
                reason: "the record does not hold a key id",
            });
        }
        let path = self.private_path(&record.key_id);
        let key = AnchorKey::from_pkcs8(record.sig_alg, &read_secret(&path)?)?;
        if key.key_id() != record.key_id {
            return Err(StoreError::KeyFile {
                path,
                reason: "the private key does not match its public record",
            });
        }
        Ok(key)
    }
}

fn is_key_id(candidate: &str) -> bool {
    candidate.len() == KEY_ID_LEN
        && candidate
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut file = open_private_read(path)?;
    let length = file
        .metadata()
        .map_err(StoreError::io("inspect", path))?
        .len();
    let length = usize::try_from(length).map_err(|_| StoreError::KeyFile {
        path: path.to_path_buf(),
        reason: "it is too large",
    })?;
    let mut secret = Zeroizing::new(vec![0u8; length]);
    file.read_exact(&mut secret)
        .map_err(StoreError::io("read", path))?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use recorder_crypto::key::SigAlg;

    use super::{FileKeyStore, KeyStore};
    use crate::error::StoreError;
    use crate::fs::create_private_dir;
    use crate::testing::TestDir;

    fn store(scratch: &TestDir) -> FileKeyStore {
        let dir = scratch.path().join("keys");
        create_private_dir(&dir).unwrap();
        FileKeyStore::new(dir)
    }

    #[test]
    fn a_generated_key_becomes_the_active_one_and_signs() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        for (sig_alg, signature_len) in [(SigAlg::Ed25519, 64), (SigAlg::MlDsa87, 4_627)] {
            let record = keys.generate(sig_alg).unwrap();
            assert_eq!(keys.active().unwrap().unwrap(), record);
            let signer = keys.signer(&record).unwrap();
            assert_eq!(signer.sig_alg(), sig_alg);
            assert_eq!(signer.key_id(), record.key_id);
            assert_eq!(signer.sign(&[1u8; 32]).unwrap().len(), signature_len);
            let private_path = keys.private_path(&record.key_id);
            assert_eq!(
                fs::metadata(private_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(keys.public_keys().unwrap().len(), 2);
    }

    #[test]
    fn nothing_is_active_before_a_key_exists() {
        let scratch = TestDir::new();
        assert!(
            FileKeyStore::new(scratch.path().join("absent"))
                .active()
                .unwrap()
                .is_none()
        );
        assert_eq!(
            FileKeyStore::new(scratch.path().join("absent"))
                .public_keys()
                .unwrap(),
            []
        );
        assert!(store(&scratch).active().unwrap().is_none());
    }

    #[test]
    fn a_private_key_open_to_others_is_refused() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        let record = keys.generate(SigAlg::Ed25519).unwrap();
        let path = keys.private_path(&record.key_id);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            keys.signer(&record),
            Err(StoreError::Unsafe { .. })
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(keys.signer(&record).is_ok());
    }

    #[test]
    fn a_private_key_behind_a_symbolic_link_is_refused() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        let record = keys.generate(SigAlg::Ed25519).unwrap();
        let path = keys.private_path(&record.key_id);
        let moved = scratch.path().join("moved.pk8");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(matches!(
            keys.signer(&record),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn a_key_directory_open_to_others_is_refused() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        let record = keys.generate(SigAlg::Ed25519).unwrap();
        fs::set_permissions(&keys.dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            keys.signer(&record),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(keys.active(), Err(StoreError::Unsafe { .. })));
        assert!(matches!(
            keys.generate(SigAlg::Ed25519),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn an_active_file_that_points_outside_the_directory_is_refused() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        keys.generate(SigAlg::Ed25519).unwrap();
        fs::write(keys.dir.join("active"), "../../etc/passwd").unwrap();
        assert!(matches!(keys.active(), Err(StoreError::KeyFile { .. })));
    }

    #[test]
    fn swapped_key_files_are_refused() {
        let scratch = TestDir::new();
        let keys = store(&scratch);
        let first = keys.generate(SigAlg::Ed25519).unwrap();
        let second = keys.generate(SigAlg::Ed25519).unwrap();
        fs::copy(
            keys.private_path(&second.key_id),
            keys.private_path(&first.key_id),
        )
        .unwrap();
        assert!(matches!(
            keys.signer(&first),
            Err(StoreError::KeyFile { .. })
        ));
        fs::copy(
            keys.public_path(&first.key_id),
            keys.public_path(&second.key_id),
        )
        .unwrap();
        assert!(matches!(keys.active(), Err(StoreError::KeyFile { .. })));
    }
}
