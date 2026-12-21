//! Versioned transport shared by the worker and the read-only Inspector.
mod transport {
    pub mod build;
    pub mod configuration;
    pub mod frame;
    pub mod message;
    pub mod path;
    pub mod process;
    pub mod value;
}
pub use transport::{
    build::*, configuration::*, frame::*, message::*, path::*, process::*, value::*,
};
