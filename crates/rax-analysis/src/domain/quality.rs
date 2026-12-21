#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Score {
    pub tp: u64,
    pub fp: u64,
    pub missed: u64,
    pub tn: u64,
    pub incomplete: u64,
    pub negative_errors: u64,
}
impl Score {
    /// Consume one matching prediction at most once, including its provenance.
    pub fn compare<T: Eq>(&mut self, expected: &[T], observed: &[T], complete: bool) {
        self.incomplete += u64::from(!complete);
        let mut available = expected.iter().collect::<Vec<_>>();
        for candidate in observed {
            if let Some(index) = available.iter().position(|actual| *actual == candidate) {
                self.tp += 1;
                available.swap_remove(index);
            } else {
                self.fp += 1;
            }
        }
        self.missed += available.len() as u64;
        if expected.is_empty() {
            self.negative_errors += u64::from(!observed.is_empty());
            self.tn += u64::from(complete && observed.is_empty());
        }
    }
    fn rate(n: u64, d: u64) -> Option<f64> {
        (d != 0).then(|| n as f64 / d as f64)
    }
    pub fn precision(&self) -> Option<f64> {
        Self::rate(self.tp, self.tp + self.fp)
    }
    pub fn recall(&self) -> Option<f64> {
        Self::rate(self.tp, self.tp + self.missed)
    }
    pub fn false_positive_rate(&self) -> Option<f64> {
        Self::rate(self.negative_errors, self.negative_errors + self.tn)
    }
    pub fn exact(&self) -> bool {
        self.tp > 0
            && self.tn > 0
            && (self.fp, self.missed, self.incomplete, self.negative_errors) == (0, 0, 0, 0)
    }
}
