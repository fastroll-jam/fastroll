// Each chain spec feature selects its own constants, so at most one may be enabled. Without one, the spec is `full`.
#[cfg(all(feature = "tiny", feature = "full"))]
compile_error!("enable at most one chain spec feature of `tiny` and `full`");

cfg_if::cfg_if! {
    if #[cfg(feature = "tiny")] {
        mod tiny;
        pub use tiny::*;
    } else {
        mod full;
        pub use full::*;
    }
}
