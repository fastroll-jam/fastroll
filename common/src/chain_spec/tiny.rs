use crate::chain_spec::ChainSpec;

impl ChainSpec {
    /// The `tiny` chain spec of the test vectors, with 2 cores and 6 validators.
    pub const TINY: Self = Self {
        name: "tiny",
        core_count: 2,
        slot_duration: 6,
        // Scaling the full `D` by the epoch lengths gives 384, but the tiny test vectors use 32.
        preimage_expiration_period: 32,
        max_lookup_anchor_age: 24,
        epoch_length: 12,
        ticket_contest_duration: 10,
        max_tickets_per_extrinsic: 3,
        guarantor_rotation_period: 4,
        accumulation_gas_per_core: 10_000_000,
        is_authorized_gas_per_work_package: 50_000_000,
        refine_gas_per_work_package: 1_000_000_000,
        accumulation_gas_all_cores: 20_000_000,
    };
}
