//! G0 durable emergency-stop execution barrier.
//!
//! Production dispatch must use the PostgreSQL coordinator. This crate has no
//! process-local or SQLite production fallback. The cognitive runtime may
//! depend on this contract, but this crate does not invoke providers or tools.

pub mod postgres_emergency_stop;

/// A permit is held for the complete provider invocation. Implementations must
/// make permit acquisition and stop activation linearizable across instances.
pub trait ProviderDispatchPermit {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyStopError {
    Unavailable,
    Active,
}

pub trait EmergencyStopCoordinator: Send + Sync {
    fn is_active(&self) -> Result<bool, EmergencyStopError>;
    fn acquire_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError>;
}
