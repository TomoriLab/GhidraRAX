//! Own one host connection and an optional Inspector process.
pub mod bootstrap {
    pub mod dispatch;
    pub mod server;
}
pub mod infrastructure {
    pub mod process {
        pub mod view;
    }
    pub mod session {
        pub mod bridge;
        pub mod journal;
    }
    pub mod inspector {
        pub mod channel;
    }
}
