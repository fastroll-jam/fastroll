use std::{
    env, fs,
    fs::ReadDir,
    path::{Path, PathBuf},
};

const VECTOR_SETUP_HINT: &str = "run ./scripts/setup-test-vectors.sh from the repository root";

fn read_vector_dir(path: &PathBuf, description: &str) -> ReadDir {
    fs::read_dir(path).unwrap_or_else(|error| {
        panic!(
            "Failed to read {description} at {}: {error}; {VECTOR_SETUP_HINT}",
            path.display()
        )
    })
}

/// Chain spec of the jam-test-vectors block-import traces (`traces/<group>`).
const TEST_VECTOR_TRACES_CHAIN_SPEC: &str = "tiny";

/// A jam-fuzzing campaign whose traces run as block-import conformance tests.
struct FuzzCampaign {
    /// GP version, which names the campaign directory `fuzz-reports/<gp_version>`.
    gp_version: &'static str,
    /// Chain spec of the campaign traces.
    chain_spec: &'static str,
    /// Reason to generate every trace of the campaign as an ignored test, e.g. a campaign of an earlier GP version.
    ignored_reason: Option<&'static str>,
}

/// jam-fuzzing campaigns whose traces run as block-import conformance tests under their chain spec.
const FUZZ_CAMPAIGNS: &[FuzzCampaign] = &[FuzzCampaign {
    gp_version: "0.8.0",
    chain_spec: "tiny",
    ignored_reason: Some(FOLLOWS_GP_0_8_0),
}];

/// Reason of the jam-fuzzing 0.8.0 traces, which follow the GP 0.8.0 encodings, keys and host calls.
const FOLLOWS_GP_0_8_0: &str =
    "Trace follows GP 0.8.0, whose encodings, Bandersnatch keys and host calls differ from GP 0.8.1";

/// Reason of the traces whose services call `bless` from a non-manager service.
const BLESS_FROM_NON_MANAGER: &str =
    "GP deviation, bless from a non-manager service is accepted where GP #519 and #558 return HUH";

/// Reason of the traces whose epoch mark nulls an offender with zeros, a GP 0.8.0 rule that FastRoll no longer follows.
const OFFENDER_NULLED_WITH_ZEROS: &str =
    "Trace follows GP 0.8.0 and nulls the Ed25519 key of an offender with zeros in the epoch mark, where the post-0.8.0 GP change #543 uses `0x02` followed by zeros";

/// Block-import trace groups generated as ignored tests, with the reason.
/// A group is a `traces/<group>` directory of jam-test-vectors.
const IGNORED_TRACE_GROUPS: &[(&str, &str)] = &[];

/// jam-fuzzing traces generated as ignored tests, with the reason.
/// e.g. a trace retired in `NEWS.md`, or one that deviates from the GP, follows a GP change made after the GP version of its campaign, or predates one that FastRoll implements.
const RETIRED_TRACES: &[(&str, &str)] = &[
    ("1792930781_9679", OFFENDER_NULLED_WITH_ZEROS),
    ("1792932603_4435", OFFENDER_NULLED_WITH_ZEROS),
    ("1793100116_7584", OFFENDER_NULLED_WITH_ZEROS),
    ("1793273901_5625", BLESS_FROM_NON_MANAGER),
    ("1793276945_1198", BLESS_FROM_NON_MANAGER),
    ("1793281522_5703", BLESS_FROM_NON_MANAGER),
    ("1793732420_2880", BLESS_FROM_NON_MANAGER),
    ("1793732768_5752", BLESS_FROM_NON_MANAGER),
    ("1793788758_6079", BLESS_FROM_NON_MANAGER),
    ("1793812108_4843", BLESS_FROM_NON_MANAGER),
];

fn find_reason(reasons: &[(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    reasons
        .iter()
        .find(|(ignored_name, _)| *ignored_name == name)
        .map(|(_, reason)| *reason)
}

/// Returns the `#[ignore]` attribute of a generated test, or an empty string for a test that runs.
fn ignore_attribute(ignored_reason: Option<&str>) -> String {
    ignored_reason
        .map(|reason| format!("#[ignore = \"{reason}\"]"))
        .unwrap_or_default()
}

/// Build script to generate test cases from JSON test vectors
fn main() {
    let chain_spec = selected_chain_spec();
    // PVM test cases
    generate_pvm_tests();
    // Block import test cases
    generate_block_import_tests(chain_spec);
    // Fuzzer Block import test cases
    generate_fuzzer_block_import_tests(chain_spec);
}

/// Returns the chain spec of the enabled chain spec feature, `full` without one, as `fr-common` selects it.
fn selected_chain_spec() -> &'static str {
    if env::var_os("CARGO_FEATURE_TINY").is_some() {
        "tiny"
    } else if env::var_os("CARGO_FEATURE_FUZZ").is_some() {
        "fuzz"
    } else {
        "full"
    }
}

fn generate_pvm_tests() {
    let mut test_case_contents = String::from(
        "use fr_test_utils::pvm_harness::{run_block_gas_cost_test_case, run_test_case};",
    );
    write_pvm_test_cases("programs", "pvm", "run_test_case", &mut test_case_contents);
    write_pvm_test_cases(
        "gas-tests",
        "pvm_gas",
        "run_block_gas_cost_test_case",
        &mut test_case_contents,
    );
    let dest_path = PathBuf::from(env::var("OUT_DIR").unwrap()).join("generated_pvm_tests.rs");
    fs::write(&dest_path, test_case_contents).expect("Failed to generate test cases");
}

/// Appends one test per `.json` file in `directory` of the PVM test vectors, named `<test_name_prefix>_<file stem>` with `-` replaced by `_`.
fn write_pvm_test_cases(
    directory: &str,
    test_name_prefix: &str,
    harness_function: &str,
    test_case_contents: &mut String,
) {
    let test_vectors_dir = PathBuf::from("jamtestvectors-pvm/pvm").join(directory);
    let full_path = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join(test_vectors_dir);
    println!("cargo:rerun-if-changed={}", full_path.display());
    let test_files = read_vector_dir(&full_path, "PVM test vectors");

    for test_file in test_files {
        let test_file_path = test_file.expect("Failed to get test file").path();
        let test_file_name = test_file_path.file_name().unwrap().to_str().unwrap();
        let Some(test_name) = test_file_name.strip_suffix(".json") else {
            continue;
        };
        let test_name = test_name.replace('-', "_");
        test_case_contents.push_str(&format!(
            "\
            #[test]\
            fn {test_name_prefix}_{test_name}() {{
                {harness_function}(\"{test_file_name}\")
            }}"
        ));
    }
}

fn write_block_import_test_cases(
    test_files_dir: ReadDir,
    test_group: &str,
    test_case_contents: &mut String,
) {
    let ignored_attr = ignore_attribute(find_reason(IGNORED_TRACE_GROUPS, test_group));
    for test_file in test_files_dir {
        let test_file_path = test_file.expect("Failed to get test file").path();
        let test_file_path_str = test_file_path.to_str().unwrap();
        let test_file_name = test_file_path.file_name().unwrap().to_str().unwrap();
        if test_file_name.ends_with(".json") {
            continue;
        }
        if test_file_name.ends_with("genesis.bin") {
            continue;
        }
        let test_name = test_file_name.trim_end_matches(".bin");
        test_case_contents.push_str(&format!(
            "\
            #[tokio::test]\
            {ignored_attr}\
            async fn block_import_{test_group}_{test_name}() -> Result<(), Box<dyn std::error::Error>> {{
                fr_test_utils::importer_harness::run_test_case(\"{test_file_path_str}\").await?;
                Ok(())
            }}"
        ));
    }
}

/// Runs block import tests using simple block import harness (no forks).
/// The jam-test-vectors trace groups are generated only under their chain spec, `TEST_VECTOR_TRACES_CHAIN_SPEC`.
fn generate_block_import_tests(chain_spec: &str) {
    let dest_path =
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("generated_block_import_tests.rs");
    let mut test_case_contents = String::new();

    if chain_spec == TEST_VECTOR_TRACES_CHAIN_SPEC {
        let test_vectors_dir = PathBuf::from("jamtestvectors-polkajam/traces");
        let full_path =
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join(test_vectors_dir);
        println!("cargo:rerun-if-changed={}", full_path.display());

        let block_import_groups = [
            "fallback",
            "safrole",
            "preimages",
            "preimages_light",
            "storage",
            "storage_light",
        ];

        for group in block_import_groups {
            let dir_path = full_path.join(group);
            let test_files = read_vector_dir(&dir_path, &format!("{group} block-import vectors"));
            write_block_import_test_cases(test_files, group, &mut test_case_contents);
        }
    }

    fs::write(&dest_path, test_case_contents).expect("Failed to generate test cases");
}

/// Runs block import tests using fuzzer harness (supports forks).
/// The traces of `FUZZ_CAMPAIGNS` and the jam-test-vectors `fuzzy` groups are generated only under their chain spec.
fn generate_fuzzer_block_import_tests(chain_spec: &str) {
    let dest_path =
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("generated_fuzzer_block_import_tests.rs");
    let mut test_case_contents = String::new();

    for campaign in FUZZ_CAMPAIGNS
        .iter()
        .filter(|campaign| campaign.chain_spec == chain_spec)
    {
        write_fuzz_campaign_test_cases(campaign, &mut test_case_contents);
    }

    if chain_spec == TEST_VECTOR_TRACES_CHAIN_SPEC {
        let fuzzy_block_groups = ["fuzzy", "fuzzy_light"];

        for group in fuzzy_block_groups {
            let trace_path = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
                .join(format!("jamtestvectors-polkajam/traces/{group}"));
            println!("cargo:rerun-if-changed={}", trace_path.display());

            if trace_path.is_dir() {
                let test_name = format!("block_import_{group}_all");
                let ignored_reason = find_reason(IGNORED_TRACE_GROUPS, group);
                write_fuzz_trace_test_case(
                    &test_name,
                    &trace_path,
                    ignored_reason,
                    &mut test_case_contents,
                );
            }
        }
    }

    fs::write(&dest_path, test_case_contents).expect("Failed to generate test cases");
}

/// Appends one test per trace directory of a jam-fuzzing campaign, named `block_import_conformance_<gp_version>_<trace_id>`.
fn write_fuzz_campaign_test_cases(campaign: &FuzzCampaign, test_case_contents: &mut String) {
    let fuzz_traces_dir = PathBuf::from(format!(
        "jam-conformance/fuzz-reports/{}/traces",
        campaign.gp_version
    ));
    let fuzz_traces_full_path =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join(fuzz_traces_dir);
    println!("cargo:rerun-if-changed={}", fuzz_traces_full_path.display());

    let trace_dirs = read_vector_dir(&fuzz_traces_full_path, "conformance fuzz traces");
    let mut trace_paths: Vec<PathBuf> = trace_dirs
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_dir())
        .collect();
    trace_paths.sort();

    for trace_path in trace_paths {
        let trace_name = match trace_path.file_name().and_then(|name| name.to_str()) {
            Some(name) => name,
            None => continue,
        };
        let test_name = format!(
            "block_import_conformance_{}_{trace_name}",
            campaign.gp_version.replace('.', "_")
        );
        let ignored_reason = find_reason(RETIRED_TRACES, trace_name).or(campaign.ignored_reason);
        write_fuzz_trace_test_case(&test_name, &trace_path, ignored_reason, test_case_contents);
    }
}

/// Appends a test that replays the fuzz trace directory at `trace_path` with `run_fuzz_trace_dir`.
fn write_fuzz_trace_test_case(
    test_name: &str,
    trace_path: &Path,
    ignored_reason: Option<&str>,
    test_case_contents: &mut String,
) {
    let trace_path_str = trace_path.to_str().unwrap();
    let ignored_attr = ignore_attribute(ignored_reason);
    test_case_contents.push_str(&format!(
        "\
        #[tokio::test]\
        {ignored_attr}\
        async fn {test_name}() -> Result<(), Box<dyn std::error::Error>> {{
            fr_fuzz::fuzzer::run_fuzz_trace_dir(\"{trace_path_str}\").await?;
            Ok(())
        }}"
    ));
}
