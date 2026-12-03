use crate::chain_spec::ChainSpec;

impl ChainSpec {
    /// The `full` chain spec of the Graypaper, with 341 cores and 1023 validators.
    pub const FULL: Self = Self {
        name: "full",
        core_count: 341,
        slot_duration: 6,
        preimage_expiration_period: 19_200,
        max_lookup_anchor_age: 14_400,
        epoch_length: 600,
        ticket_contest_duration: 500,
        max_tickets_per_extrinsic: 16,
        guarantor_rotation_period: 10,
        accumulation_gas_per_core: 47_000_000,
        is_authorized_gas_per_work_package: 235_000_000,
        refine_gas_per_work_package: 23_500_000_000,
        accumulation_gas_all_cores: 16_450_000_000,
    };
}
