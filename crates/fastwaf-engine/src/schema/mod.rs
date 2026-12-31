//! Schema compile and the streaming validator (ADR-16, contract §4.5).

pub mod compile;
pub mod format;
pub mod validator;

pub use compile::{Canon, CompiledSchemas, PatternLimits, is_safe_anchored};
pub use format::FormatCheck;
pub use validator::{
    FreeTextField, FreeTextSet, PVal, PointerWriter, ValidatorConfig, ValidatorLimit,
    ValidatorSink, ValidatorState, Violation, emit_pval,
};
