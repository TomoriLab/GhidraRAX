use crate::Packet;
use std::io::{self, Read, Write};
pub const MAX_FRAME: usize = 1024 * 1024;
pub fn receive(_reader: &mut impl Read) -> io::Result<Packet> {
    Err(io::ErrorKind::UnexpectedEof.into())
}
pub fn send(_writer: &mut impl Write, _message: &Packet) -> io::Result<()> {
    Ok(())
}
