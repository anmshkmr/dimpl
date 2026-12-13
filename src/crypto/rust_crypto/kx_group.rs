//! Key exchange group implementations using RustCrypto.

use alloc::boxed::Box;
use p256::{PublicKey as P256PublicKey, ecdh::EphemeralSecret, elliptic_curve::Generate};
use p384::{PublicKey as P384PublicKey, ecdh::EphemeralSecret as P384EphemeralSecret};
use rand::{TryCryptoRng, TryRng};

use super::super::{ActiveKeyExchange, SecureRandom, SupportedKxGroup};
use super::random::SECURE_RANDOM;
use super::x25519_mlkem768::X25519MlKem768;
use crate::buffer::Buf;
use crate::types::NamedGroup;
use crate::{CryptoError, CryptoOperation};

/// ECDHE key exchange implementation.
enum EcdhKeyExchange {
    X25519 {
        // A `StaticSecret` only so it can be made from bytes drawn from the
        // provider's `SecureRandom`; it is used once, like an ephemeral one.
        secret: x25519_dalek::StaticSecret,
        public_key: Buf,
    },
    P256 {
        secret: EphemeralSecret,
        public_key: Buf,
    },
    P384 {
        secret: P384EphemeralSecret,
        public_key: Buf,
    },
}

impl core::fmt::Debug for EcdhKeyExchange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EcdhKeyExchange::X25519 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::X25519")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
            EcdhKeyExchange::P256 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::P256")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
            EcdhKeyExchange::P384 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::P384")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
        }
    }
}

impl EcdhKeyExchange {
    fn new(group: NamedGroup, mut buf: Buf, rng: &dyn SecureRandom) -> Result<Self, CryptoError> {
        let mut rng = Rng(rng);
        match group {
            NamedGroup::X25519 => {
                let mut bytes = [0u8; 32];
                rng.0.fill(&mut bytes)?;
                let secret = x25519_dalek::StaticSecret::from(bytes);
                zeroize_bytes(&mut bytes);
                let public_key_obj = x25519_dalek::PublicKey::from(&secret);
                buf.clear();
                buf.extend_from_slice(public_key_obj.as_bytes());
                Ok(EcdhKeyExchange::X25519 {
                    secret,
                    public_key: buf,
                })
            }
            NamedGroup::Secp256r1 => {
                let secret = EphemeralSecret::try_generate_from_rng(&mut rng)
                    .map_err(RngFailed::into_crypto)?;
                let public_key_obj = P256PublicKey::from(&secret);
                let public_key_bytes = public_key_obj.to_sec1_bytes();
                buf.clear();
                buf.extend_from_slice(&public_key_bytes);
                Ok(EcdhKeyExchange::P256 {
                    secret,
                    public_key: buf,
                })
            }
            NamedGroup::Secp384r1 => {
                let secret = P384EphemeralSecret::try_generate_from_rng(&mut rng)
                    .map_err(RngFailed::into_crypto)?;
                let public_key_obj = P384PublicKey::from(&secret);
                let public_key_bytes = public_key_obj.to_sec1_bytes();
                buf.clear();
                buf.extend_from_slice(&public_key_bytes);
                Ok(EcdhKeyExchange::P384 {
                    secret,
                    public_key: buf,
                })
            }
            _ => Err(CryptoError::UnsupportedKeyExchangeGroup(group)),
        }
    }
}

impl ActiveKeyExchange for EcdhKeyExchange {
    fn pub_key(&self) -> &[u8] {
        match self {
            EcdhKeyExchange::X25519 { public_key, .. } => public_key,
            EcdhKeyExchange::P256 { public_key, .. } => public_key,
            EcdhKeyExchange::P384 { public_key, .. } => public_key,
        }
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        match *self {
            EcdhKeyExchange::X25519 { secret, .. } => {
                let peer_bytes: [u8; 32] = peer_pub
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519))?;
                let peer_key = x25519_dalek::PublicKey::from(peer_bytes);
                let shared_secret = secret.diffie_hellman(&peer_key);
                // RFC 7748 §6.1: check the shared secret is not zero (low-order point)
                if !shared_secret.was_contributory() {
                    return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519));
                }
                out.clear();
                out.extend_from_slice(shared_secret.as_bytes());
                Ok(())
            }
            EcdhKeyExchange::P256 { secret, .. } => {
                let peer_key = P256PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::Secp256r1))?;
                let shared_secret = secret.diffie_hellman(&peer_key);
                out.clear();
                out.extend_from_slice(shared_secret.raw_secret_bytes().as_slice());
                Ok(())
            }
            EcdhKeyExchange::P384 { secret, .. } => {
                let peer_key = P384PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::Secp384r1))?;
                let shared_secret = secret.diffie_hellman(&peer_key);
                out.clear();
                out.extend_from_slice(shared_secret.raw_secret_bytes().as_slice());
                Ok(())
            }
        }
    }

    fn group(&self) -> NamedGroup {
        match self {
            EcdhKeyExchange::X25519 { .. } => NamedGroup::X25519,
            EcdhKeyExchange::P256 { .. } => NamedGroup::Secp256r1,
            EcdhKeyExchange::P384 { .. } => NamedGroup::Secp384r1,
        }
    }
}

/// X25519 key exchange group.
#[derive(Debug)]
struct X25519Kx;

impl SupportedKxGroup for X25519Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        self.start_exchange_with_rng(buf, &SECURE_RANDOM)
    }

    fn start_exchange_with_rng(
        &self,
        buf: Buf,
        rng: &dyn SecureRandom,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(
            NamedGroup::X25519,
            buf,
            rng,
        )?))
    }
}

/// P-256 (secp256r1) key exchange group.
#[derive(Debug)]
struct P256;

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        self.start_exchange_with_rng(buf, &SECURE_RANDOM)
    }

    fn start_exchange_with_rng(
        &self,
        buf: Buf,
        rng: &dyn SecureRandom,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(
            NamedGroup::Secp256r1,
            buf,
            rng,
        )?))
    }
}

/// P-384 (secp384r1) key exchange group.
#[derive(Debug)]
struct P384;

impl SupportedKxGroup for P384 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp384r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        self.start_exchange_with_rng(buf, &SECURE_RANDOM)
    }

    fn start_exchange_with_rng(
        &self,
        buf: Buf,
        rng: &dyn SecureRandom,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(
            NamedGroup::Secp384r1,
            buf,
            rng,
        )?))
    }
}

/// A [`SecureRandom`] as the `rand_core` RNG the RustCrypto key types take.
struct Rng<'a>(&'a dyn SecureRandom);

/// The [`SecureRandom`] failed (its error is a [`CryptoError`], which isn't a
/// `core::error::Error`, as `rand_core` wants).
#[derive(Debug)]
struct RngFailed;

impl RngFailed {
    fn into_crypto(self) -> CryptoError {
        CryptoError::OperationFailed(CryptoOperation::FillRandom)
    }
}

impl core::fmt::Display for RngFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("secure random failed")
    }
}

impl core::error::Error for RngFailed {}

impl TryRng for Rng<'_> {
    type Error = RngFailed;

    fn try_next_u32(&mut self) -> Result<u32, RngFailed> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, RngFailed> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngFailed> {
        self.0.fill(dst).map_err(|_| RngFailed)
    }
}

// The provider's `SecureRandom` is, by its contract, cryptographically secure.
impl TryCryptoRng for Rng<'_> {}

/// Overwrite key bytes that have been copied into a secret (best effort:
/// `black_box` keeps the compiler from dropping a wipe of a buffer that
/// isn't read again).
fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(bytes);
}

/// Static instances of supported key exchange groups.
static KX_GROUP_X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;
static KX_GROUP_X25519: X25519Kx = X25519Kx;
static KX_GROUP_P256: P256 = P256;
static KX_GROUP_P384: P384 = P384;

/// All supported key exchange groups.
pub(super) static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &KX_GROUP_X25519_MLKEM768,
    &KX_GROUP_X25519,
    &KX_GROUP_P256,
    &KX_GROUP_P384,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes counting up from a start: deterministic, for tests only.
    #[derive(Debug)]
    struct Counting(core::sync::atomic::AtomicU8);

    impl SecureRandom for Counting {
        fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
            use core::sync::atomic::Ordering;
            for b in buf {
                *b = self.0.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    #[derive(Debug)]
    struct Failing;

    impl SecureRandom for Failing {
        fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::OperationFailed(CryptoOperation::FillRandom))
        }
    }

    #[test]
    fn key_exchange_uses_the_given_rng() {
        for group in ALL_KX_GROUPS {
            let start = |seed| {
                let rng = Counting(core::sync::atomic::AtomicU8::new(seed));
                group
                    .start_exchange_with_rng(Buf::new(), &rng)
                    .expect("start key exchange")
                    .pub_key()
                    .to_vec()
            };
            // Same bytes in, same key out; different bytes, different key.
            assert_eq!(start(1), start(1), "{:?}", group.name());
            assert_ne!(start(1), start(2), "{:?}", group.name());
        }
    }

    #[test]
    fn failing_rng_fails_the_key_exchange() {
        for group in ALL_KX_GROUPS {
            assert_eq!(
                group.start_exchange_with_rng(Buf::new(), &Failing).err(),
                Some(CryptoError::OperationFailed(CryptoOperation::FillRandom)),
                "{:?}",
                group.name()
            );
        }
    }

    #[test]
    fn x25519_non_contributory_peer_key_returns_invalid_public_key() {
        let exchange = X25519Kx
            .start_exchange(Buf::new())
            .expect("start key exchange");
        let mut out = Buf::new();

        assert_eq!(
            exchange.complete(&[0; 32], &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519))
        );
    }
}
