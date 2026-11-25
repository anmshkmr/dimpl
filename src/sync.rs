//! `Arc`: the standard library's where the target has atomic
//! compare-and-swap, else `portable-atomic`'s (e.g. riscv32imc, the
//! ESP32-C3, which has none). The latter can't coerce `Arc<T>` to
//! `Arc<dyn Trait>` by itself: use `Arc::from(Box::new(x) as Box<dyn Trait>)`.
//! The program then picks how `portable-atomic` gets its atomics (e.g. its
//! `critical-section` feature, or `unsafe-assume-single-core`); a library
//! mustn't.

#[cfg(target_has_atomic = "ptr")]
pub use alloc::sync::Arc;

#[cfg(not(target_has_atomic = "ptr"))]
pub use portable_atomic_util::Arc;
