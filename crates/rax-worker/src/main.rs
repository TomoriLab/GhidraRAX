fn main() -> std::io::Result<()> {
    if let Some(text) = rax_protocol::cli("rax-worker", std::env::args().nth(1).as_deref()) {
        println!("{text}");
        return Ok(());
    }
    rax_worker::bootstrap::server::serve(&mut std::io::stdout().lock())
}
