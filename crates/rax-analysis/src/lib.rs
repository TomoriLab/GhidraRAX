//! Evidence derived only from confirmed guest steps.
mod domain {
    pub mod trace;
}
pub use domain::trace::{Observation, StepRef, TraceIndex};
