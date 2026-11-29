//! The linked verifiers (M5-D1): the same functions, at the same revisions and with the same
//! configuration, as ycash6's `yugen-leafverify` helper. Outcomes are three-valued: accept,
//! reject (a verdict), failure (never a verdict). Filled by package Y5.

pub mod bundle;
pub mod leaf;
pub mod root;
pub mod stub;
