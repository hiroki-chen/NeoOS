#[cfg(feature = "apple")]
mod apple;
#[cfg(feature = "apple")]
pub(crate) use apple::*;

#[cfg(not(feature = "apple"))]
mod aarch64;
#[cfg(not(feature = "apple"))]
mod gic;
#[cfg(not(feature = "apple"))]
pub(crate) use aarch64::*;
