use crate::Packet;
use std::io::{self, Read, Write};

/// Bound both the declared length and the payload emitted to the other process.
pub const MAX_FRAME: usize = 1024 * 1024;

impl Packet {
    /// Reserve the second half for the next verified step before the host flushes
    /// a batch. The fixed envelope holds keys, version, stop reason and separators.
    pub fn fits_decision(&self) -> bool {
        serde_json::to_vec(self).expect("serializable packet").len() <= MAX_FRAME / 2 - 1024
    }
}

impl crate::View {
    /// A row and its evidence are indivisible. Preserve the requested position
    /// even if the two sides of the history have very different encoded sizes.
    pub fn bound_cpu_history(&mut self, focus: u64) {
        let envelope = br#"{"op":"snapshot","view":}"#.len();
        while self.steps.len() > 1
            && serde_json::to_vec(&*self).expect("serializable view").len() + envelope > MAX_FRAME
        {
            let half = self.steps.len().div_ceil(2);
            let index = self.steps.partition_point(|row| row.sequence < focus);
            let from = index.saturating_sub(half / 2).min(self.steps.len() - half);
            self.steps.truncate(from + half);
            self.notes.truncate(from + half);
            self.steps.drain(..from);
            self.notes.drain(..from);
        }
    }
}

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
