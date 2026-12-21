use rax_application::{Outcome, Rejection, SessionRepository, Status, Update};

/// In-memory storage is private to one host connection. Nothing is persisted on disk.
#[derive(Default)]
pub struct Journal {
    commits: Vec<(Status, Update)>,
}
impl SessionRepository for Journal {
    fn commit(&mut self, expected: u64, after: Status, update: &Update) -> Outcome<()> {
        if self.commits.len() as u64 != expected {
            return Err(Rejection::Conflict);
        }
        self.commits.push((after, update.clone()));
        Ok(())
    }
}
