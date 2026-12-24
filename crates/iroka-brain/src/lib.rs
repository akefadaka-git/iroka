//! IROKA BRAIN G03 bounded cognitive core.
//!
//! This crate implements the offline synthetic first increment. It validates
//! versioned task envelopes, applies strict local resource bounds, produces a
//! deterministic plan, invokes only an injected model adapter, critiques the
//! result, and returns an attributable terminal envelope.
//!
//! D5.2 adds an explicit authority composition boundary: G01 authenticates
//! credentials, G02 evaluates direct Owner approvals, and G07 accepts delegation
//! only through an injected trusted proof/current-authority verifier. This crate
//! still does not access memory, retrieve knowledge, persist state, invoke tools,
//! or perform protected effects.
//!
//! D5.3 adds typed G11 validation and attestation boundaries. Artifact resolution,
//! contract validation and cryptographic signature verification remain mandatory
//! injected trust-boundary implementations; no synthetic assurance is accepted.

mod assurance;
mod authority;
mod inga_adapter;
mod result_v2;

pub mod neurogenetic;

pub use assurance::{
    validate_g11, verify_g11_attestation, AssuranceError, G11AttestationInput,
    G11AttestationOutput, G11AttestationVerifier, G11Evidence, G11Finding,
    G11VerificationStatus, G11Validator, G11ValidatorInput, G11ValidatorOutput,
    ValidatedArtifact,
};
pub use authority::{
    authenticate_g01, authorize_g02_owner_approval, evaluate_g07_delegation, DelegationError,
    DelegationEvidence, DelegationInput, DelegationOutput, DelegationProofClaims,
    G07DelegationVerifier,
};
pub use inga_adapter::{
    run_with_inga_v2, AdapterCapabilities, AdapterNegotiation, AdapterNegotiationError,
    AdapterNegotiationRequest, AdapterProvenance, AdapterRequest, AdapterRequestError,
    AdapterResourceUsage, AdapterResult, NeuralModelAdapter, PinnedIngaAdapter,
    ValidatedAdapterRequest, CIRCUIT_MANIFEST_BLOB, CIRCUIT_MANIFEST_DIGEST, D1_ADAPTER_ID,
    D1_CIRCUIT_ID, D1_CONTRACT_ID, D1_CONTRACT_VERSION, INGA_BUILD_DIGEST, INGA_SOURCE_COMMIT,
};
pub use iroka_kernel::{
    AuditSink, AuthorizationRequest, CredentialError, Decision, DecisionCode, DecisionReason,
    Ed25519CredentialVerifier, OwnerApprovalVerifier, Policy, RevocationChecker, RiskLevel,
    SignedOwnerApproval, VerifiedGenesis, VerifiedPrincipal,
};
pub use result_v2::{
    AdapterIdentity, AdapterInvocation, AdapterInvocationState, AdapterOutcome, ResultEnvelopeV2,
    ResultV2ValidationError, RESULT_V2_CONTRACT_VERSION, RESULT_V2_SCHEMA_ID,
};

use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Instant;

