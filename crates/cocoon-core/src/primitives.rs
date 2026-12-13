use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{Keypair as MlDsaKeypair, MlDsa87, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024};
use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest as Sha2Digest, Sha384};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CocoonError, Result};

pub const ML_DSA_87_SEED_BYTES: usize = 32;
pub const ML_DSA_87_PUB_BYTES: usize = 2592;
pub const ML_DSA_87_SIG_BYTES: usize = 4627;

pub const ML_KEM_1024_SEED_BYTES: usize = 64;
pub const ML_KEM_1024_PUB_BYTES: usize = 1568;
pub const ML_KEM_1024_CT_BYTES: usize = 1568;

pub const X25519_KEY_BYTES: usize = 32;
pub const XCHACHA_KEY_BYTES: usize = 32;
pub const XCHACHA_NONCE_BYTES: usize = 24;
pub const POLY1305_TAG_BYTES: usize = 16;

const HYBRID_KEM_DOMAIN: &[u8] = b"cocoon/v4/hybrid-kem/x25519-mlkem1024";

/// OS / WebCrypto CSPRNG adapter implementing `rand_core 0.10` `TryRng` + `TryCryptoRng`.
#[derive(Default, Clone, Copy)]
pub struct OsCsprng;

impl TryRng for OsCsprng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
        getrandom::fill(dest)
    }
}

impl TryCryptoRng for OsCsprng {}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| CocoonError::Rng(e.to_string()))?;
    Ok(out)
}

pub fn random_vec(len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out).map_err(|e| CocoonError::Rng(e.to_string()))?;
    Ok(out)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    bool::from(acc.ct_eq(&0u8))
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let digest = Sha384::digest(data);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

pub fn sha384_hex(data: &[u8]) -> String {
    hex::encode(sha384(data))
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let digest = Sha3_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn hkdf_sha384<const N: usize>(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Zeroizing<[u8; N]> {
    let hk = Hkdf::<Sha384>::new(salt, ikm);
    let mut okm = Zeroizing::new([0u8; N]);
    hk.expand(info, okm.as_mut())
        .expect("HKDF-SHA-384 output length is always within 255*48 bytes");
    okm
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    type HmacSha384 = Hmac<Sha384>;
    let mut mac = <HmacSha384 as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts keys of any size");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 48];
    out.copy_from_slice(&res);
    out
}

pub fn verify_hmac_sha384(key: &[u8], data: &[u8], expected: &[u8]) -> bool {
    let computed = hmac_sha384(key, data);
    ct_eq(&computed, expected)
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64_STD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64_STD
        .decode(s.trim())
        .map_err(|_| CocoonError::MalformedInput("invalid base64".into()))
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    B64_URL.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    B64_URL
        .decode(s.trim())
        .map_err(|_| CocoonError::MalformedInput("invalid base64url".into()))
}

/// Canonical length-prefixed transcript builder preventing field-boundary ambiguity.
#[derive(Default)]
pub struct TranscriptBuilder {
    buf: Vec<u8>,
}

impl TranscriptBuilder {
    pub fn new(domain: &[u8]) -> Self {
        let mut this = Self {
            buf: Vec::with_capacity(256),
        };
        this.push_bytes(domain);
        this
    }

    pub fn push_u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn push_u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn push_u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u32::try_from(bytes.len()).expect("transcript field < 4 GiB");
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn push_str(&mut self, s: &str) -> &mut Self {
        self.push_bytes(s.as_bytes())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn hash_sha384(self) -> [u8; 48] {
        sha384(&self.buf)
    }
}

// ============================================================================
// ML-DSA-87 (NIST FIPS 204)
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DsaKeypair {
    seed: [u8; ML_DSA_87_SEED_BYTES],
    #[zeroize(skip)]
    public_key: Vec<u8>,
}

impl DsaKeypair {
    pub fn generate() -> Result<Self> {
        let seed = random_bytes::<ML_DSA_87_SEED_BYTES>()?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; ML_DSA_87_SEED_BYTES]) -> Self {
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed.into());
        let pk = sk.verifying_key().encode().as_slice().to_vec();
        Self {
            seed,
            public_key: pk,
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn seed_bytes(&self) -> &[u8; ML_DSA_87_SEED_BYTES] {
        &self.seed
    }

    /// Hedged ML-DSA-87 signature with FIPS 204 native context string `ctx` (<=255 bytes).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&self.seed.into());
        let mut rng = OsCsprng;
        let sig = sk
            .expanded_key()
            .sign_randomized(msg, ctx, &mut rng)
            .map_err(|_| CocoonError::InvalidSignature("ML-DSA-87 signing failed".into()))?;
        Ok(sig.encode().as_slice().to_vec())
    }

    /// Deterministic ML-DSA-87 signature (used for reproducible KATs).
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&self.seed.into());
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| CocoonError::InvalidSignature("ML-DSA-87 deterministic signing failed".into()))?;
        Ok(sig.encode().as_slice().to_vec())
    }
}

pub fn ml_dsa87_verify(public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8]) -> Result<()> {
    if public_key.len() != ML_DSA_87_PUB_BYTES {
        return Err(CocoonError::InvalidKey(format!(
            "expected {ML_DSA_87_PUB_BYTES}-byte ML-DSA-87 public key, got {}",
            public_key.len()
        )));
    }
    if signature.len() != ML_DSA_87_SIG_BYTES {
        return Err(CocoonError::InvalidSignature(format!(
            "expected {ML_DSA_87_SIG_BYTES}-byte ML-DSA-87 signature, got {}",
            signature.len()
        )));
    }
    let pk_arr = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key)
        .map_err(|_| CocoonError::InvalidKey("malformed ML-DSA-87 public key".into()))?;
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&pk_arr);
    let sig_arr = ml_dsa::EncodedSignature::<MlDsa87>::try_from(signature)
        .map_err(|_| CocoonError::InvalidSignature("malformed ML-DSA-87 signature".into()))?;
    let sig = MlDsaSignature::<MlDsa87>::decode(&sig_arr)
        .ok_or_else(|| CocoonError::InvalidSignature("invalid ML-DSA-87 signature encoding".into()))?;
    if vk.verify_with_context(msg, ctx, &sig) {
        Ok(())
    } else {
        Err(CocoonError::InvalidSignature("ML-DSA-87 verification failed".into()))
    }
}

// ============================================================================
// X25519 Ephemeral / Ratchet Keypair
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519Keypair {
    secret: [u8; X25519_KEY_BYTES],
    #[zeroize(skip)]
    public: [u8; X25519_KEY_BYTES],
}

impl X25519Keypair {
    pub fn generate() -> Result<Self> {
        let secret = random_bytes::<X25519_KEY_BYTES>()?;
        Ok(Self::from_secret(secret))
    }

    pub fn from_secret(secret: [u8; X25519_KEY_BYTES]) -> Self {
        let sk = X25519StaticSecret::from(secret);
        let pk = X25519PublicKey::from(&sk);
        Self {
            secret,
            public: pk.to_bytes(),
        }
    }

    pub fn public_bytes(&self) -> [u8; X25519_KEY_BYTES] {
        self.public
    }

    pub fn secret_bytes(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.secret
    }

    pub fn dh(&self, peer_public: &[u8; X25519_KEY_BYTES]) -> Result<Zeroizing<[u8; 32]>> {
        let sk = X25519StaticSecret::from(self.secret);
        let pk = X25519PublicKey::from(*peer_public);
        let shared = sk.diffie_hellman(&pk);
        if !shared.was_contributory() || is_all_zero(shared.as_bytes()) {
            return Err(CocoonError::LowOrderPoint);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

// ============================================================================
// ML-KEM-1024 (NIST FIPS 203) Ephemeral Keypair
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemKeypair {
    seed: [u8; ML_KEM_1024_SEED_BYTES],
    #[zeroize(skip)]
    public_key: Vec<u8>,
}

impl MlKemKeypair {
    pub fn generate() -> Result<Self> {
        let seed = random_bytes::<ML_KEM_1024_SEED_BYTES>()?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; ML_KEM_1024_SEED_BYTES]) -> Self {
        let dk = DecapsulationKey::<MlKem1024>::from_seed(seed.into());
        let ek_bytes = dk.encapsulation_key().to_bytes();
        Self {
            seed,
            public_key: ek_bytes.as_slice().to_vec(),
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn seed_bytes(&self) -> &[u8; ML_KEM_1024_SEED_BYTES] {
        &self.seed
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ct.len() != ML_KEM_1024_CT_BYTES {
            return Err(CocoonError::InvalidKey(format!(
                "expected {ML_KEM_1024_CT_BYTES}-byte ML-KEM-1024 ciphertext, got {}",
                ct.len()
            )));
        }
        let dk = DecapsulationKey::<MlKem1024>::from_seed(self.seed.into());
        let ct_arr = Ciphertext::<MlKem1024>::try_from(ct)
            .map_err(|_| CocoonError::InvalidKey("malformed ML-KEM-1024 ciphertext".into()))?;
        let ss = dk.decapsulate(&ct_arr);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

pub fn validate_hybrid_public_keys(x25519_pub: &[u8], ml_kem_pub: &[u8]) -> Result<()> {
    if x25519_pub.len() != X25519_KEY_BYTES {
        return Err(CocoonError::InvalidKey(format!(
            "expected {X25519_KEY_BYTES}-byte X25519 public key, got {}",
            x25519_pub.len()
        )));
    }
    let mut x_arr = [0u8; X25519_KEY_BYTES];
    x_arr.copy_from_slice(x25519_pub);
    // Reject low-order / non-contributory X25519 points via deterministic non-zero scalar DH
    let test_sk = X25519StaticSecret::from([0x42u8; X25519_KEY_BYTES]);
    let shared = test_sk.diffie_hellman(&X25519PublicKey::from(x_arr));
    if !shared.was_contributory() || is_all_zero(shared.as_bytes()) {
        return Err(CocoonError::LowOrderPoint);
    }
    if ml_kem_pub.len() != ML_KEM_1024_PUB_BYTES {
        return Err(CocoonError::InvalidKey(format!(
            "expected {ML_KEM_1024_PUB_BYTES}-byte ML-KEM-1024 public key, got {}",
            ml_kem_pub.len()
        )));
    }
    let ek_arr = ml_kem::Key::<EncapsulationKey<MlKem1024>>::try_from(ml_kem_pub)
        .map_err(|_| CocoonError::InvalidKey("malformed ML-KEM-1024 public key length".into()))?;
    EncapsulationKey::<MlKem1024>::new(&ek_arr).map_err(|_| {
        CocoonError::InvalidKey("ML-KEM-1024 encapsulation key failed FIPS 203 modulus check".into())
    })?;
    Ok(())
}

pub fn ml_kem1024_encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let m = Zeroizing::new(random_bytes::<32>()?);
    ml_kem1024_encapsulate_deterministic(ek_bytes, &m)
}

pub fn ml_kem1024_encapsulate_deterministic(
    ek_bytes: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    if ek_bytes.len() != ML_KEM_1024_PUB_BYTES {
        return Err(CocoonError::InvalidKey(format!(
            "expected {ML_KEM_1024_PUB_BYTES}-byte ML-KEM-1024 public key, got {}",
            ek_bytes.len()
        )));
    }
    let ek_arr = ml_kem::Key::<EncapsulationKey<MlKem1024>>::try_from(ek_bytes)
        .map_err(|_| CocoonError::InvalidKey("malformed ML-KEM-1024 public key length".into()))?;
    let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr)
        .map_err(|_| CocoonError::InvalidKey("ML-KEM-1024 encapsulation key failed FIPS 203 modulus check".into()))?;
    let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
    let mut ss_out = Zeroizing::new([0u8; 32]);
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), ss_out))
}

// ============================================================================
// Hybrid KEM Combiner: X25519 + ML-KEM-1024 (X-Wing-style SHA3-256 Combiner)
// ============================================================================

/// Combines PQ and classical shared secrets with both ciphertexts and public keys
/// following the X-Wing IND-CCA2 hybrid combiner structure:
/// `SHA3-256(domain || ss_pq || ss_cl || ct_cl || pk_cl || sha3_256(ct_pq) || sha3_256(pk_pq))`
fn combine_hybrid_kem(
    ss_pq: &[u8; 32],
    ss_cl: &[u8; 32],
    ct_cl: &[u8; 32],
    pk_cl: &[u8; 32],
    ct_pq: &[u8],
    pk_pq: &[u8],
) -> Zeroizing<[u8; 32]> {
    let ct_pq_hash = sha3_256(ct_pq);
    let pk_pq_hash = sha3_256(pk_pq);
    let mut hasher = Sha3_256::new();
    hasher.update(HYBRID_KEM_DOMAIN);
    hasher.update(ss_pq);
    hasher.update(ss_cl);
    hasher.update(ct_cl);
    hasher.update(pk_cl);
    hasher.update(ct_pq_hash);
    hasher.update(pk_pq_hash);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

pub struct HybridEncapsulation {
    pub shared_secret: Zeroizing<[u8; 32]>,
    pub ephemeral_x25519_pub: [u8; X25519_KEY_BYTES],
    pub ml_kem_ciphertext: Vec<u8>,
}

pub fn hybrid_encapsulate(
    recipient_x25519_pub: &[u8; X25519_KEY_BYTES],
    recipient_ml_kem_pub: &[u8],
) -> Result<HybridEncapsulation> {
    let eph = X25519Keypair::generate()?;
    let ss_cl = eph.dh(recipient_x25519_pub)?;
    let (ct_pq, ss_pq) = ml_kem1024_encapsulate(recipient_ml_kem_pub)?;
    let shared_secret = combine_hybrid_kem(
        &ss_pq,
        &ss_cl,
        &eph.public_bytes(),
        recipient_x25519_pub,
        &ct_pq,
        recipient_ml_kem_pub,
    );
    Ok(HybridEncapsulation {
        shared_secret,
        ephemeral_x25519_pub: eph.public_bytes(),
        ml_kem_ciphertext: ct_pq,
    })
}

pub fn hybrid_decapsulate(
    ephemeral_x25519_pub: &[u8; X25519_KEY_BYTES],
    ml_kem_ciphertext: &[u8],
    recipient_x25519: &X25519Keypair,
    recipient_ml_kem: &MlKemKeypair,
) -> Result<Zeroizing<[u8; 32]>> {
    let ss_cl = recipient_x25519.dh(ephemeral_x25519_pub)?;
    let ss_pq = recipient_ml_kem.decapsulate(ml_kem_ciphertext)?;
    Ok(combine_hybrid_kem(
        &ss_pq,
        &ss_cl,
        ephemeral_x25519_pub,
        &recipient_x25519.public_bytes(),
        ml_kem_ciphertext,
        recipient_ml_kem.public_key(),
    ))
}

// ============================================================================
// XChaCha20-Poly1305 AEAD
// ============================================================================

pub fn aead_encrypt(
    key: &[u8; XCHACHA_KEY_BYTES],
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CocoonError::AeadFailure)
}

pub fn aead_decrypt(
    key: &[u8; XCHACHA_KEY_BYTES],
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() < POLY1305_TAG_BYTES {
        return Err(CocoonError::AeadFailure);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CocoonError::AeadFailure)
}
