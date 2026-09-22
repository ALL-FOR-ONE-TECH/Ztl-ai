//! Impact-proof module — safe exploitability evidence, no exploitation.
//!
//! For each vulnerability finding this builds a *verifiable evidence chain*:
//! every claim is backed by a live read-only check on this host. Verdicts:
//!   CONFIRMED — every claim in the chain holds (exposure is real)
//!   PARTIAL   — some claims hold (exposure likely, needs review)
//!   CLEAR     — exposure not present
//!
//! Plus a blast-radius map (read-only reach analysis) and an executive
//! report. NOTHING here executes exploits, escalates privilege, moves
//! laterally, or reads secret contents — permissions and metadata only.

pub mod evidence;
pub mod proofs;
pub mod blast;
pub mod report;

pub use evidence::{Claim, EvidenceChain, Verdict};
pub use proofs::{build_proofs, ImpactProof};
pub use blast::{BlastRadius, map_blast_radius};
pub use report::executive_report;
