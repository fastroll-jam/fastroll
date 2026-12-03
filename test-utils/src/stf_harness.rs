use async_trait::async_trait;
use fr_block::{header_db::BlockHeaderDB, types::block::BlockHeader};
use fr_common::{
    utils::{serde::FileReader, tracing::setup_timed_tracing},
    CHAIN_SPEC,
};
use fr_state::{error::StateManagerError, manager::StateManager};
use fr_transition::error::TransitionError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fmt::Debug,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::tempdir;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TestCase<I, O, S> {
    pub input: I,
    pub pre_state: S,
    pub output: O,
    pub post_state: S,
}

#[async_trait]
pub trait StateTransitionTest: Send {
    const PATH_PREFIX: &'static str;

    type Input: Serialize + DeserializeOwned + Debug + Clone;
    type JamInput;
    type State: Serialize + DeserializeOwned + Debug + Clone + PartialEq;
    type JamTransitionOutput;
    type Output: Serialize + DeserializeOwned + Debug + Clone + PartialEq;
    type ErrorCode;

    /// Loads a test case from the path to the test vectors.
    fn load_test_case(filename: &Path) -> TestCase<Self::Input, Self::Output, Self::State> {
        let path = PathBuf::from(Self::PATH_PREFIX)
            .join(CHAIN_SPEC)
            .join(filename);
        let full_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../integration")
            .join(path);
        FileReader::read_json(&full_path).expect("Failed to read STF test case")
    }

    fn init_header_and_manager(temp_path: PathBuf) -> (BlockHeaderDB, BlockHeader, StateManager) {
        let (header_db, manager) = fr_state::test_utils::init_db_and_manager(temp_path);
        (header_db, BlockHeader::default(), manager)
    }

    async fn load_pre_state(
        test_pre_state: &Self::State,
        state_manager: Arc<StateManager>,
    ) -> Result<(), StateManagerError>;

    /// Loads pre-state values that the transition reads as already updated, e.g. the posterior `κ'`.
    /// Runs after the pre-state is committed, so the committed prior values stay readable as clean values.
    async fn load_updated_pre_state(
        _test_pre_state: &Self::State,
        _state_manager: Arc<StateManager>,
    ) -> Result<(), StateManagerError> {
        Ok(())
    }

    fn convert_input_type(test_input: &Self::Input) -> Result<Self::JamInput, TransitionError>;

    async fn run_state_transition(
        state_manager: Arc<StateManager>,
        header_db: Arc<BlockHeaderDB>,
        new_header: &mut BlockHeader,
        jam_input: Self::JamInput,
    ) -> Result<Self::JamTransitionOutput, TransitionError>;

    fn map_error_code(e: TransitionError) -> Self::ErrorCode;

    fn extract_output(
        new_header: &BlockHeader,
        transition_output: Option<&Self::JamTransitionOutput>,
        error_code: &Option<Self::ErrorCode>,
    ) -> Self::Output;

    async fn extract_post_state(
        state_manager: Arc<StateManager>,
        pre_state: &Self::State,
        test_case_post_state: &Self::State, // required to iterate on all account storage items in accumulate STF tests
        error_code: &Option<Self::ErrorCode>,
    ) -> Result<Self::State, StateManagerError>;

    fn assert_post_state(post_state: Self::State, test_case_post_state: Self::State) {
        assert_eq!(post_state, test_case_post_state)
    }
}

/// Loads the test case in `filename` and runs it.
pub async fn run_test_case<T: StateTransitionTest>(filename: &str) -> Result<(), TransitionError> {
    let test_case = T::load_test_case(Path::new(filename));
    run_loaded_test_case::<T>(test_case).await
}

/// Runs a test case that the caller loaded with `load_test_case`, e.g. a vector patched for a GP change made after its version.
pub async fn run_loaded_test_case<T: StateTransitionTest>(
    test_case: TestCase<T::Input, T::Output, T::State>,
) -> Result<(), TransitionError> {
    // Config tracing subscriber
    setup_timed_tracing();

    // init state manager and header db
    let _temp_dir = tempdir().unwrap();
    let db_path = _temp_dir.path().join("stf_test_db");
    let (header_db, mut new_header, state_manager) = T::init_header_and_manager(db_path);
    let state_manager = Arc::new(state_manager);
    let header_db = Arc::new(header_db);

    // load pre-state to the cache and the DB
    T::load_pre_state(&test_case.pre_state, state_manager.clone()).await?;

    // commit the pre-state into the DB
    state_manager.commit_dirty_cache().await?;

    // clear state cache to ensure the test cases read state entries from the DB
    state_manager.clear_state_cache();

    // load pre-state values that are already updated, on top of the committed prior values
    T::load_updated_pre_state(&test_case.pre_state, state_manager.clone()).await?;

    // load JAM input types
    let jam_input = T::convert_input_type(&test_case.input)?;

    // run state transitions
    let transition_result =
        T::run_state_transition(state_manager.clone(), header_db, &mut new_header, jam_input).await;

    let (maybe_transition_output, maybe_error_code) = match transition_result {
        Ok(transition_output) => (Some(transition_output), None),
        Err(e) => (None, Some(T::map_error_code(e))),
    };

    // commit the post-state into the DB
    state_manager.commit_dirty_cache().await?;

    // clear state cache to ensure the test cases read state entries from the DB
    state_manager.clear_state_cache();

    // compare the actual and the expected post state
    let post_state = T::extract_post_state(
        state_manager,
        &test_case.pre_state,
        &test_case.post_state,
        &maybe_error_code,
    )
    .await?;
    T::assert_post_state(post_state, test_case.post_state);

    // compare the output
    let output = T::extract_output(
        &new_header,
        maybe_transition_output.as_ref(),
        &maybe_error_code,
    );
    assert_eq!(output, test_case.output);

    Ok(())
}

/// Generates typed test functions from provided test cases.
///
/// # Usage
/// ```text
/// generate_typed_tests! {
///     TestType,
///     test_name1: "path/to/case1",
///     #[cfg(feature = "full")]
///     test_name2: "path/to/case2",
///     #[ignore = "reason"]
///     test_name3: "path/to/case3",
/// }
/// ```
///
/// The first entry represents type of the state transition test.
/// For the following entries, each entry generates a test function
/// that calls `run_test_case::<TestType>("path/to/case")`.
/// Attributes before an entry go to its test function, e.g. `#[cfg(feature = "full")]` for a case that only the full vectors have.
///
/// Ensure `run_test_case` is in scope and returns `Result<(), TransitionError>`.
#[macro_export]
macro_rules! generate_typed_tests {
    ($test_type:ty, $($(#[$attr:meta])* $name:ident: $path:expr,)*) => {
        $(
            $(#[$attr])*
            #[tokio::test]
            async fn $name() -> Result<(), TransitionError> {
                run_test_case::<$test_type>($path).await
            }
        )*
    }
}
