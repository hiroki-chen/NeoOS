//! Block device drivers

pub mod ahci;
mod pipeline;
pub(crate) use pipeline::sequential;
