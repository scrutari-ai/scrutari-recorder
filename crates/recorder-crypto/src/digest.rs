use std::io::{self, Read};

use aws_lc_rs::digest::{Context, SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
use aws_lc_rs::rand::fill;
use recorder_core::hash::{
    Digest, FINGERPRINT_KEY_LEN, FingerprintKey, HmacSha256, SHA256_LEN, Sha256,
};

const READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcSha256;

impl Sha256 for AwsLcSha256 {
    fn sha256(&self, bytes: &[u8]) -> Digest {
        to_digest(digest(&SHA256, bytes).as_ref())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcHmacSha256;

impl HmacSha256 for AwsLcHmacSha256 {
    fn hmac_sha256(&self, key: &[u8], bytes: &[u8]) -> Digest {
        to_digest(sign(&Key::new(HMAC_SHA256, key), bytes).as_ref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the system gave no random bytes")]
pub struct NoRandomBytes;

pub fn random_bytes<const LENGTH: usize>() -> Result<[u8; LENGTH], NoRandomBytes> {
    let mut bytes = [0u8; LENGTH];
    fill(&mut bytes).map_err(|_| NoRandomBytes)?;
    Ok(bytes)
}

pub fn new_fingerprint_key() -> Result<FingerprintKey, NoRandomBytes> {
    random_bytes::<FINGERPRINT_KEY_LEN>()
}

fn to_digest(output: &[u8]) -> Digest {
    let mut result = [0u8; SHA256_LEN];
    for (target, source) in result.iter_mut().zip(output) {
        *target = *source;
    }
    result
}

pub fn sha256_of_reader(reader: &mut impl Read) -> io::Result<(Digest, u64)> {
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0u8; READ_BUFFER_BYTES];
    let mut total: u64 = 0;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        context.update(buffer.get(..read).unwrap_or(&buffer));
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok((to_digest(context.finish().as_ref()), total))
}

pub fn fips_module_active() -> bool {
    aws_lc_rs::try_fips_mode().is_ok()
}

#[cfg(test)]
mod tests {
    use recorder_core::hash::{HmacSha256, Sha256};
    use recorder_core::hex::lower_hex;

    use super::{AwsLcHmacSha256, AwsLcSha256, new_fingerprint_key, sha256_of_reader};

    #[test]
    fn matches_the_published_test_vectors() {
        assert_eq!(
            lower_hex(&AwsLcSha256.sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            lower_hex(&AwsLcSha256.sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hmac_matches_the_rfc_4231_test_vectors() {
        assert_eq!(
            lower_hex(&AwsLcHmacSha256.hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            lower_hex(&AwsLcHmacSha256.hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn each_fingerprint_key_is_new() {
        let first = new_fingerprint_key().unwrap();
        let second = new_fingerprint_key().unwrap();
        assert_ne!(first, second);
        assert_ne!(first, [0u8; 32]);
    }

    #[test]
    fn a_stream_hashes_to_the_same_value_as_one_buffer() {
        let data = vec![0x5au8; 200_000];
        let (streamed, length) = sha256_of_reader(&mut data.as_slice()).unwrap();
        assert_eq!(streamed, AwsLcSha256.sha256(&data));
        assert_eq!(length, 200_000);
    }
}
