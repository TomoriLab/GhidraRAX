//! The Inspector is a read-only client of its parent process.
mod infrastructure {
    pub mod client;
}
mod presentation {
    pub mod history;
}

fn main() -> std::io::Result<()> {
    if let Some(text) = rax_protocol::cli("rax-ui", std::env::args().nth(1).as_deref()) {
        println!("{text}");
        return Ok(());
    }
    infrastructure::client::connect().map(presentation::history::open)
}
