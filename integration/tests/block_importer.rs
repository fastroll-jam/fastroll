//! Block importer integration tests
//! `build.rs` generates only the traces of the selected chain spec, so a spec without traces (e.g. `full`) has none.
mod block_importer_all {
    include!(concat!(env!("OUT_DIR"), "/generated_block_import_tests.rs"));
    include!(concat!(
        env!("OUT_DIR"),
        "/generated_fuzzer_block_import_tests.rs"
    ));
}
