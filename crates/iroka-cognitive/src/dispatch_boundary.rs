//! Provider invocation boundary backed by the durable G0 permit.
//!
//! This adapter is deliberately not an authorization system. Callers must
//! complete G02 owner/policy authorization and G09 execution-boundary checks
//! before entering this function. A successful G0 permit only proves that
//! dispatch admission is currently allowed and pins the stop/permit race for
//! the duration of the supplied invocation closure.

use iroka_g0::{EmergencyStopCoordinator, EmergencyStopError};
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchBoundaryError {
    EmergencyStopUnavailable,
    EmergencyStopActive,
}

impl From<EmergencyStopError> for DispatchBoundaryError {
    fn from(error: EmergencyStopError) -> Self {
        match error {
            EmergencyStopError::Unavailable => Self::EmergencyStopUnavailable,
            EmergencyStopError::Active => Self::EmergencyStopActive,
        }
    }
}

/// Runs one already-authorized provider invocation while holding a durable G0
/// dispatch permit for the entire closure.
///
/// The permit is acquired atomically by the coordinator. If G0 is active or
/// cannot be reached, the closure is not called. The permit is dropped on
/// normal return or unwinding, and its lifetime spans the complete closure.
///
/// # Authorization precondition
///
/// The caller is responsible for completing G02 authorization and G09
/// execution-boundary checks before calling this function. Neither a cognitive
/// task reaching `GovernancePending` nor acquiring this G0 permit is an
/// authorization grant. This adapter does not create, infer, or cache consent.
pub fn invoke_with_g0_permit<T>(
    coordinator: &dyn EmergencyStopCoordinator,
    invoke: impl FnOnce() -> T,
) -> Result<T, DispatchBoundaryError> {
    let _permit = coordinator
        .acquire_dispatch_permit()
        .map_err(DispatchBoundaryError::from)?;
    Ok(invoke())
}

/// Async counterpart for providers whose invocation returns a future. The
/// durable permit remains held until the future resolves or is dropped.
///
/// The same G02/G09 authorization precondition as the synchronous adapter
/// applies.
pub async fn invoke_async_with_g0_permit<T, F, Fut>(
    coordinator: &dyn EmergencyStopCoordinator,
    invoke: F,
) -> Result<T, DispatchBoundaryError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    let _permit = coordinator
        .acquire_dispatch_permit()
        .map_err(DispatchBoundaryError::from)?;
    Ok(invoke().await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroka_g0::ProviderDispatchPermit;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct TestPermit(Arc<AtomicBool>);

    impl ProviderDispatchPermit for TestPermit {}

    impl Drop for TestPermit {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    struct TestCoordinator {
        active: bool,
        unavailable: bool,
        permit_held: Arc<AtomicBool>,
    }

    impl TestCoordinator {
        fn new(active: bool, unavailable: bool) -> Self {
            Self {
                active,
                unavailable,
                permit_held: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl EmergencyStopCoordinator for TestCoordinator {
        fn is_active(&self) -> Result<bool, EmergencyStopError> {
            if self.unavailable {
                Err(EmergencyStopError::Unavailable)
            } else {
                Ok(self.active)
            }
        }

        fn acquire_dispatch_permit(
            &self,
        ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
            if self.unavailable {
                return Err(EmergencyStopError::Unavailable);
            }
            if self.active {
                return Err(EmergencyStopError::Active);
            }
            self.permit_held.store(true, Ordering::SeqCst);
            Ok(Box::new(TestPermit(Arc::clone(&self.permit_held))))
        }
    }

    #[test]
    fn provider_invocation_runs_only_while_g0_permit_is_held() {
        let coordinator = TestCoordinator::new(false, false);
        let result = invoke_with_g0_permit(&coordinator, || {
            assert!(coordinator.permit_held.load(Ordering::SeqCst));
            "provider-result"
        });
        assert_eq!(result, Ok("provider-result"));
        assert!(!coordinator.permit_held.load(Ordering::SeqCst));
    }

    #[test]
    fn async_provider_invocation_holds_g0_permit_until_future_completes() {
        let coordinator = TestCoordinator::new(false, false);
        let result = futures_free_block_on(invoke_async_with_g0_permit(&coordinator, || async {
            assert!(coordinator.permit_held.load(Ordering::SeqCst));
            "async-provider-result"
        }));
        assert_eq!(result, Ok("async-provider-result"));
        assert!(!coordinator.permit_held.load(Ordering::SeqCst));
    }

    fn futures_free_block_on<F: Future>(future: F) -> F::Output {
        use std::{
            pin::pin,
            task::{Context, Poll, Wake, Waker},
        };
        struct NoopWake;
        impl Wake for NoopWake {
            fn wake(self: Arc<Self>) {}
        }
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("test future unexpectedly yielded"),
        }
    }

    #[test]
    fn active_emergency_stop_prevents_provider_invocation() {
        let coordinator = TestCoordinator::new(true, false);
        let mut invoked = false;
        let result = invoke_with_g0_permit(&coordinator, || invoked = true);
        assert_eq!(result, Err(DispatchBoundaryError::EmergencyStopActive));
        assert!(!invoked);
    }

    #[test]
    fn unavailable_emergency_stop_prevents_provider_invocation() {
        let coordinator = TestCoordinator::new(false, true);
        let mut invoked = false;
        let result = invoke_with_g0_permit(&coordinator, || invoked = true);
        assert_eq!(
            result,
            Err(DispatchBoundaryError::EmergencyStopUnavailable)
        );
        assert!(!invoked);
    }
}
