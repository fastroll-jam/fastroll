use crate::chain_spec::ChainSpec;

impl ChainSpec {
    /// The `fuzz` chain spec of jam-fuzzing #215 as shrunk by jam-fuzzing #237, with 17 cores and up to 51 validators.
    /// It is the full spec with fewer cores and shorter periods, so a fuzz trace of a few thousand slots often changes epochs and validator set sizes, and ejects services.
    /// `D` and `L` are the `tiny` values. `G_A` and `G_I` are the GP 0.8.1 full values, `G_R` a quarter of the full value, and `G_T` is `G_A · C` as in `tiny`.
    pub const FUZZ: Self = Self {
        name: "fuzz",
        core_count: 17,
        slot_duration: 6,
        preimage_expiration_period: 32,
        max_lookup_anchor_age: 24,
        epoch_length: 30,
        ticket_contest_duration: 25,
        max_tickets_per_extrinsic: 4,
        guarantor_rotation_period: 5,
        accumulation_gas_per_core: 47_000_000,
        is_authorized_gas_per_work_package: 235_000_000,
        refine_gas_per_work_package: 5_875_000_000,
        accumulation_gas_all_cores: 799_000_000,
    };
}
