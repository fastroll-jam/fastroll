use crate::UnsignedGas;

mod full;
mod fuzz;
mod tiny;

/// Protocol parameters of one chain spec (e.g. `tiny`, `fuzz`, `full`), which differ between specs while every other constant is shared.
/// One spec is selected at compile time by a cargo feature, and the root constants below (e.g. `CORE_COUNT`) are read from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSpec {
    /// The spec name, which also names the spec's test vector directories (e.g. `tiny`).
    pub name: &'static str,
    /// `C`: The total number of cores.
    pub core_count: usize,
    /// `P`: Length of a timeslot in seconds.
    pub slot_duration: u64,
    /// `D`: The period in timeslots after which an unreferenced preimage may be expunged.
    /// It is `L` plus a buffer, 8 hours in the full spec.
    pub preimage_expiration_period: u32,
    /// `L`: The maximum age in timeslots of the lookup anchor.
    pub max_lookup_anchor_age: usize,
    /// `E`: The length of an epoch in timeslots.
    pub epoch_length: usize,
    /// `Y`: The number of slots into an epoch at which ticket-submission ends.
    pub ticket_contest_duration: usize,
    /// `K`: The maximum number of tickets which may be submitted in a single extrinsic.
    pub max_tickets_per_extrinsic: usize,
    /// `R`: The guarantor rotation period in timeslots.
    pub guarantor_rotation_period: usize,
    /// `G_A`: The gas allocated to invoke a work-report's Accumulation logic.
    pub accumulation_gas_per_core: UnsignedGas,
    /// `G_I`: The gas allocated to invoke a work-package's Is-Authorized logic.
    pub is_authorized_gas_per_work_package: UnsignedGas,
    /// `G_R`: The gas allocated to invoke a work-package's Refine logic.
    pub refine_gas_per_work_package: UnsignedGas,
    /// `G_T`: The total gas allocated across for all Accumulation.
    pub accumulation_gas_all_cores: UnsignedGas,
}

// Each chain spec feature selects its own constants, so at most one may be enabled. Without one, the spec is `full`.
#[cfg(any(
    all(feature = "tiny", feature = "fuzz"),
    all(feature = "tiny", feature = "full"),
    all(feature = "fuzz", feature = "full"),
))]
compile_error!("enable at most one chain spec feature of `tiny`, `fuzz` and `full`");

/// The chain spec of this build, selected by the `tiny` or `fuzz` feature, or `full` without either.
pub const SELECTED_CHAIN_SPEC: ChainSpec = if cfg!(feature = "tiny") {
    ChainSpec::TINY
} else if cfg!(feature = "fuzz") {
    ChainSpec::FUZZ
} else {
    ChainSpec::FULL
};

/// The name of the selected chain spec (e.g. `tiny`).
pub const CHAIN_SPEC: &str = SELECTED_CHAIN_SPEC.name;

/// `C` of the selected chain spec ([`ChainSpec::core_count`]).
pub const CORE_COUNT: usize = SELECTED_CHAIN_SPEC.core_count;

/// `P` of the selected chain spec ([`ChainSpec::slot_duration`]).
pub const SLOT_DURATION: u64 = SELECTED_CHAIN_SPEC.slot_duration;

/// `D` of the selected chain spec ([`ChainSpec::preimage_expiration_period`]).
pub const PREIMAGE_EXPIRATION_PERIOD: u32 = SELECTED_CHAIN_SPEC.preimage_expiration_period;

/// `L` of the selected chain spec ([`ChainSpec::max_lookup_anchor_age`]).
pub const MAX_LOOKUP_ANCHOR_AGE: usize = SELECTED_CHAIN_SPEC.max_lookup_anchor_age;

/// `E` of the selected chain spec ([`ChainSpec::epoch_length`]).
pub const EPOCH_LENGTH: usize = SELECTED_CHAIN_SPEC.epoch_length;

/// `Y` of the selected chain spec ([`ChainSpec::ticket_contest_duration`]).
pub const TICKET_CONTEST_DURATION: usize = SELECTED_CHAIN_SPEC.ticket_contest_duration;

/// `K` of the selected chain spec ([`ChainSpec::max_tickets_per_extrinsic`]).
pub const MAX_TICKETS_PER_EXTRINSIC: usize = SELECTED_CHAIN_SPEC.max_tickets_per_extrinsic;

/// `R` of the selected chain spec ([`ChainSpec::guarantor_rotation_period`]).
pub const GUARANTOR_ROTATION_PERIOD: usize = SELECTED_CHAIN_SPEC.guarantor_rotation_period;

/// `G_A` of the selected chain spec ([`ChainSpec::accumulation_gas_per_core`]).
pub const ACCUMULATION_GAS_PER_CORE: UnsignedGas = SELECTED_CHAIN_SPEC.accumulation_gas_per_core;

/// `G_I` of the selected chain spec ([`ChainSpec::is_authorized_gas_per_work_package`]).
pub const IS_AUTHORIZED_GAS_PER_WORK_PACKAGE: UnsignedGas =
    SELECTED_CHAIN_SPEC.is_authorized_gas_per_work_package;

/// `G_R` of the selected chain spec ([`ChainSpec::refine_gas_per_work_package`]).
pub const REFINE_GAS_PER_WORK_PACKAGE: UnsignedGas =
    SELECTED_CHAIN_SPEC.refine_gas_per_work_package;

/// `G_T` of the selected chain spec ([`ChainSpec::accumulation_gas_all_cores`]).
pub const ACCUMULATION_GAS_ALL_CORES: UnsignedGas = SELECTED_CHAIN_SPEC.accumulation_gas_all_cores;
