use crate::{Key, Outcome, Rejection, Target};
use rax_core::process::{File, Launch, Process};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Staging {
    files: BTreeMap<String, File>,
    sizes: BTreeMap<String, usize>,
    total: usize,
}
pub struct Options {
    pub program: String,
    pub arguments: Vec<String>,
    pub environment: Vec<String>,
    pub stdin: Vec<u8>,
    pub seed: u64,
    pub limit: u64,
}

pub struct GuestRun {
    pub process: Process,
    pub session: u64,
    pub run: u64,
    previous: Option<(Key, u32)>,
}
impl Staging {
    /// Keep a length budget for the complete declared tree, including partially received modules.
    pub fn upload(
        &mut self,
        path: String,
        digest: String,
        size: usize,
        offset: usize,
        bytes: &[u8],
    ) -> Outcome<()> {
        rax_core::process::guest_path(&path).map_err(Rejection::Guest)?;
        let end = offset.checked_add(bytes.len()).ok_or(Rejection::Invalid)?;
        if end > size {
            return Err(Rejection::Invalid);
        }
        if let Some(old) = self.files.get_mut(&path) {
            if old.digest != digest || self.sizes[&path] != size {
                return Err(Rejection::Conflict);
            }
            match offset.cmp(&old.bytes.len()) {
                std::cmp::Ordering::Greater => return Err(Rejection::Gap),
                std::cmp::Ordering::Less => {
                    if old.bytes.get(offset..end) != Some(bytes) {
                        return Err(Rejection::Conflict);
                    }
                }
                std::cmp::Ordering::Equal => old.bytes.extend_from_slice(bytes),
            }
        } else {
            if offset != 0 || self.files.len() >= 128 || size > (128 << 20) - self.total {
                return Err(Rejection::Invalid);
            }
            self.total += size;
            self.sizes.insert(path.clone(), size);
            self.files.insert(
                path,
                File {
                    bytes: bytes.into(),
                    digest,
                },
            );
        }
        Ok(())
    }

    pub fn boot(&mut self, target: &Target, run: u64, config: Options) -> Outcome<GuestRun> {
        if self
            .files
            .iter()
            .any(|(path, file)| file.bytes.len() != self.sizes[path])
        {
            return Err(Rejection::Gap);
        }
        let plan = Launch {
            arch: target.architecture,
            program: config.program,
            files: std::mem::take(self).files,
            arguments: config.arguments,
            environment: config.environment,
            seed: config.seed,
            limit: config.limit,
        };
        let process = Process::launch(plan, config.stdin).map_err(Rejection::Guest)?;
        Ok(GuestRun {
            session: target.session,
            run,
            process,
            previous: None,
        })
    }
}

impl GuestRun {
    pub fn advance(&mut self, key: Key, limit: u32) -> Outcome<()> {
        if (self.session, self.run) != (key.session, key.run) {
            return Err(Rejection::Stale);
        }
        if let Some((prior, budget)) = self.previous {
            if prior == key {
                return if budget == limit {
                    Ok(())
                } else {
                    Err(Rejection::Conflict)
                };
            }
            if key.request < prior.request {
                return Err(Rejection::Stale);
            }
        }
        if !(1..=10_000).contains(&limit)
            || !matches!(
                self.process.status,
                crate::ProcessStatus::Ready | crate::ProcessStatus::Paused
            )
        {
            return Err(Rejection::Invalid);
        }
        self.process.run(limit);
        self.previous = Some((key, limit));
        Ok(())
    }
}
