pub const SHA256_LEN: usize = 32;
pub const FINGERPRINT_KEY_LEN: usize = 32;

pub type Digest = [u8; SHA256_LEN];
pub type FingerprintKey = [u8; FINGERPRINT_KEY_LEN];

pub trait Sha256 {
    fn sha256(&self, bytes: &[u8]) -> Digest;
}

impl<F> Sha256 for F
where
    F: Fn(&[u8]) -> Digest,
{
    fn sha256(&self, bytes: &[u8]) -> Digest {
        self(bytes)
    }
}

pub trait HmacSha256 {
    fn hmac_sha256(&self, key: &[u8], bytes: &[u8]) -> Digest;
}

impl<F> HmacSha256 for F
where
    F: Fn(&[u8], &[u8]) -> Digest,
{
    fn hmac_sha256(&self, key: &[u8], bytes: &[u8]) -> Digest {
        self(key, bytes)
    }
}
