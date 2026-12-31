//! Stopping a scan early.

use core::fmt;

/// Bytes a tokenizer reads between two questions to its [`StopFn`]. A token longer than this
/// is read to its end first; that costs about a nanosecond per byte.
pub const STOP_CHECK_BYTES: usize = 16 * 1024;

/// Asked during a scan; true ends it.
pub type StopFn<'a> = &'a (dyn Fn() -> bool + Sync);

/// The scan ended because its [`StopFn`] returned true; there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("scan stopped")
    }
}

impl std::error::Error for Stopped {}

/// The stop function of a tokenizer and the position of its next question.
#[derive(Clone, Copy)]
pub(crate) struct Stop<'a> {
    ask: Option<StopFn<'a>>,
    next: usize,
}

impl<'a> Stop<'a> {
    pub(crate) const NEVER: Stop<'static> = Stop {
        ask: None,
        next: usize::MAX,
    };

    pub(crate) fn new(ask: StopFn<'a>) -> Stop<'a> {
        Stop {
            ask: Some(ask),
            next: STOP_CHECK_BYTES,
        }
    }

    /// The same function for another pass over the input. A stop stays.
    pub(crate) fn again(self) -> Stop<'a> {
        match self.ask {
            Some(ask) if !self.stopped() => Stop::new(ask),
            _ => self,
        }
    }

    pub(crate) fn stopped(&self) -> bool {
        self.next == 0
    }

    /// True once the scan at `pos` has to end.
    #[inline(always)]
    pub(crate) fn at(&mut self, pos: usize) -> bool {
        pos >= self.next && self.ask_at(pos)
    }

    #[cold]
    fn ask_at(&mut self, pos: usize) -> bool {
        if self.next != 0 {
            let stop = self.ask.is_some_and(|ask| ask());
            self.next = if stop {
                0
            } else {
                pos.saturating_add(STOP_CHECK_BYTES)
            };
        }
        self.next == 0
    }
}

impl fmt::Debug for Stop<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stop")
            .field("set", &self.ask.is_some())
            .field("stopped", &self.stopped())
            .finish()
    }
}
