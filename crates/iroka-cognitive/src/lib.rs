//! Provider-neutral cognitive runtime foundations.
//!
//! This crate begins with a bounded task-state machine only. It does not
//! authenticate principals, authorize actions, access memory, invoke models,
//! execute tools, or perform protected side effects.

pub mod brain;
