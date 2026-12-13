//! Opt-in timing instrumentation of rule evaluation (cargo feature `profile`), for finding hot
//! spots without a system profiler. Off by default and absent from release builds of the
//! data plane: with the feature off the instrumentation macro compiles to the bare expression.
//!
//! Every timed section adds its wall time and a call count to a thread-local table, labelled
//! for example `transform chain 3`, `ac pm`, `regex set`, `prefiltered 942100` or
//! `detect sqli`. Timing itself costs some tens of nanoseconds per section, so small sections
//! are over-represented; compare labels within one run.

use std::cell::RefCell;
use std::time::Duration;

type Row = Option<(String, Duration, u64)>;

thread_local! {
    static TABLE: RefCell<Vec<(&'static str, Vec<Row>)>> = const { RefCell::new(Vec::new()) };
}

/// Adds `elapsed` and one call to the section `(kind, index)`; `label` names the section the
/// first time it is seen.
pub fn record(kind: &'static str, index: usize, label: impl FnOnce() -> String, elapsed: Duration) {
    TABLE.with(|t| {
        let mut t = t.borrow_mut();
        let slot = match t.iter().position(|(k, _)| *k == kind) {
            Some(i) => i,
            None => {
                t.push((kind, Vec::new()));
                t.len() - 1
            }
        };
        let rows = &mut t[slot].1;
        if rows.len() <= index {
            rows.resize(index + 1, None);
        }
        let row = rows[index].get_or_insert_with(|| (label(), Duration::ZERO, 0));
        row.1 += elapsed;
        row.2 += 1;
    });
}

/// Takes and clears this thread's table: `(label, total time, calls)`, most expensive first.
pub fn take() -> Vec<(String, Duration, u64)> {
    let mut rows: Vec<(String, Duration, u64)> = TABLE.with(|t| {
        t.borrow_mut()
            .drain(..)
            .flat_map(|(_, rows)| rows.into_iter().flatten())
            .collect()
    });
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// Times `$body` as section `($kind, $index)` named `$label` (a `String` expression evaluated
/// once per section, only when profiling).
macro_rules! timed {
    ($kind:expr, $index:expr, $label:expr, $body:expr) => {{
        let start = std::time::Instant::now();
        let out = $body;
        $crate::profile::record($kind, $index, || $label, start.elapsed());
        out
    }};
}
pub(crate) use timed;
