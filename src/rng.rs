//! Seedable random number generator for deterministic testing.
//!
//! When a seed is provided via [`Config::rng_seed`], all non-cryptographic
//! randomness will be deterministic. This is useful for testing and debugging.

use rand::distr::{Distribution, StandardUniform};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::Config;

/// A random number generator that can be seeded for deterministic behavior.
///
/// With [`Config::rng_seed`] set, it produces deterministic values. Without
/// it, it is seeded from the crypto provider's
/// [`SecureRandom`](crate::crypto::SecureRandom), so dimpl's randomness all
/// comes from the provider, with or without `std`.
pub struct SeededRng {
    inner: StdRng,
    seeded: bool,
}

impl SeededRng {
    /// Create the RNG for a connection using `config`.
    pub fn new(config: &Config) -> Self {
        match config.rng_seed() {
            Some(seed) => Self::from_seed(seed),
            None => {
                let mut seed = <StdRng as SeedableRng>::Seed::default();
                config
                    .crypto_provider()
                    .secure_random
                    .fill(&mut seed)
                    // unwrap: without any randomness there is no safe way to continue.
                    .expect("crypto provider's secure random failed");
                Self {
                    inner: StdRng::from_seed(seed),
                    seeded: false,
                }
            }
        }
    }

    /// Create a deterministic RNG from `seed`.
    pub fn from_seed(seed: u64) -> Self {
        Self {
            inner: StdRng::seed_from_u64(seed),
            seeded: true,
        }
    }

    /// Generate a random value of type T.
    pub fn random<T>(&mut self) -> T
    where
        StandardUniform: Distribution<T>,
    {
        self.inner.random()
    }
}

impl core::fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeededRng")
            .field("seeded", &self.seeded)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rng_is_deterministic() {
        let mut rng1 = SeededRng::from_seed(12345);
        let mut rng2 = SeededRng::from_seed(12345);

        let values1: [u8; 10] = [
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
            rng1.random(),
        ];

        let values2: [u8; 10] = [
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
            rng2.random(),
        ];

        assert_eq!(values1, values2, "Same seed should produce same values");
    }

    #[test]
    fn different_seeds_produce_different_values() {
        let mut rng1 = SeededRng::from_seed(12345);
        let mut rng2 = SeededRng::from_seed(54321);

        let value1: u64 = rng1.random();
        let value2: u64 = rng2.random();

        assert_ne!(
            value1, value2,
            "Different seeds should produce different values"
        );
    }

    #[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
    mod provider_seeding {
        use super::*;
        use crate::CryptoError;
        use crate::crypto::{CryptoProvider, SecureRandom};

        /// A "secure random" that always gives the same bytes, to see that
        /// SeededRng draws from it.
        #[derive(Debug)]
        struct Sevens;

        impl SecureRandom for Sevens {
            fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
                buf.fill(7);
                Ok(())
            }
        }

        static SEVENS: Sevens = Sevens;

        fn provider() -> CryptoProvider {
            #[cfg(feature = "aws-lc-rs")]
            let mut provider = crate::crypto::aws_lc_rs::default_provider();
            #[cfg(not(feature = "aws-lc-rs"))]
            let mut provider = crate::crypto::rust_crypto::default_provider();
            provider.secure_random = &SEVENS;
            provider
        }

        fn values(rng: &mut SeededRng) -> [u64; 4] {
            [rng.random(), rng.random(), rng.random(), rng.random()]
        }

        #[test]
        fn unseeded_rng_is_seeded_from_the_providers_secure_random() {
            let config = Config::builder()
                .with_crypto_provider(provider())
                .build()
                .unwrap();
            let mut rng = SeededRng::new(&config);
            let mut expected = SeededRng {
                inner: StdRng::from_seed([7; 32]),
                seeded: false,
            };
            assert_eq!(values(&mut rng), values(&mut expected));
        }

        #[test]
        fn configured_seed_wins_over_the_provider() {
            let config = Config::builder()
                .with_crypto_provider(provider())
                .dangerously_set_rng_seed(42)
                .build()
                .unwrap();
            let mut rng = SeededRng::new(&config);
            assert_eq!(values(&mut rng), values(&mut SeededRng::from_seed(42)));
        }
    }
}
