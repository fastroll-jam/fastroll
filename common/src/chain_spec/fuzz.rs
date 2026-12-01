use crate::chain_spec::ChainSpec;

impl ChainSpec {
    /// The `fuzz` chain spec of jam-fuzzing #215, with 85 cores and up to 255 validators.
    /// It is the full spec with shorter periods, so a fuzz trace of a few thousand slots changes epochs and validator set sizes often.
    /// Its gas limits are its own. `G_A` and `G_I` are the GP 0.8.1 full values, and `G_T` and `G_R` a quarter of them.
    pub const FUZZ: Self = Self {
        name: "fuzz",
        core_count: 85,
        slot_duration: 6,
        preimage_expiration_period: 900,
        max_lookup_anchor_age: 600,
        epoch_length: 60,
        ticket_contest_duration: 50,
        max_tickets_per_extrinsic: 4,
        guarantor_rotation_period: 5,
        accumulation_gas_per_core: 47_000_000,
        is_authorized_gas_per_work_package: 235_000_000,
        refine_gas_per_work_package: 5_875_000_000,
        accumulation_gas_all_cores: 4_112_500_000,
    };
}
