//! Turning the machine off is up to the board.
use crate::{error::KResult, platform};

pub fn control(restart: bool) -> KResult<()> {
    platform::power(restart)
}
