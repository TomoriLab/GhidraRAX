use crate::Packet;
use std::io::{self, Read, Write};

/// Bound both the declared length and the payload emitted to the other process.
pub const MAX_FRAME: usize = 1024 * 1024;

fn check_size(size: usize) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub fn receive(reader: &mut dyn Read) -> io::Result<Packet> {
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    check_size(size)?;
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn send(writer: &mut dyn Write, message: &Packet) -> io::Result<()> {
    serde_json::to_vec(message)
        .map_err(io::Error::from)
        .and_then(|body| {
            check_size(body.len())?;
            writer.write_all(&(body.len() as u32).to_be_bytes())?;
            writer.write_all(&body)?;
            writer.flush()
        })
}
