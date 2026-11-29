#![allow(dead_code, unused_imports)]
#[cfg(test)]
mod fuzz_target_tests {
    use crate::{
        fuzz_target::{FuzzTargetError, FuzzTargetRunner},
        types::{
            Ancestry, AncestryItem, FuzzMessageKind, GetState, HeaderHash, ImportBlock, Initialize,
            PeerInfo, State, StateRoot, Version,
        },
        utils::StreamUtils,
    };
    use fr_block::types::block::BlockHeader;
    use fr_codec::prelude::*;
    use fr_common::{
        utils::{serde::FileReader, tracing::setup_tracing},
        ByteEncodable,
    };
    use fr_test_utils::importer_harness::TestCase as BlockImportCase;
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::ErrorKind,
        path::PathBuf,
        str::FromStr,
        time::Duration,
    };
    use tempfile::tempdir;
    use tokio::{net::UnixStream, task::JoinHandle, time::timeout};

    fn cleanup_socket(path: &str) {
        std::fs::remove_file(path).unwrap();
    }

    fn create_test_peer_info(name: &str) -> PeerInfo {
        PeerInfo::new(
            1,
            0,
            Version::from_str("0.5.0").unwrap(),
            Version::from_str("0.1.0").unwrap(),
            name.to_string(),
        )
    }

    fn init_fuzz_target_runner() -> FuzzTargetRunner {
        FuzzTargetRunner::new(create_test_peer_info("TestFastRoll"))
            .expect("Failed to create FuzzTargetRunner")
    }

    fn load_test_case(block_number: usize) -> BlockImportCase {
        load_trace_step("fallback", block_number)
    }

    /// Loads the step of the block `block_number` (1-based) from a jam-test-vectors trace (e.g. `preimages_light`).
    fn load_trace_step(trace_name: &str, block_number: usize) -> BlockImportCase {
        let path = format!(
            "../integration/jamtestvectors-polkajam/traces/{trace_name}/{block_number:08}.bin"
        );
        let full_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path);
        let bytes = FileReader::read_bytes(&full_path).expect("Failed to read from .bin");
        BlockImportCase::decode(&mut bytes.as_slice()).expect("Failed to decode test case")
    }

    #[allow(dead_code)]
    fn load_all_test_cases() -> Vec<BlockImportCase> {
        let filenames = ["00000001", "00000002", "00000003", "00000004", "00000005"];
        filenames
            .iter()
            .map(|&filename| {
                let full_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
                    "../integration/jamtestvectors-polkajam/traces/fallback/{filename}.bin"
                ));
                let bytes = FileReader::read_bytes(&full_path).expect("Failed to read from .bin");
                BlockImportCase::decode(&mut bytes.as_slice()).expect("Failed to decode test case")
            })
            .collect()
    }

    fn run_fuzz_target(socket_path: String) -> Result<JoinHandle<()>, FuzzTargetError> {
        let mut fuzz_target = init_fuzz_target_runner();
        let server_jh = tokio::spawn(async move {
            if let Err(e) = fuzz_target.run_as_fuzz_target(socket_path).await {
                tracing::error!("Fuzz target runner error: {e:?}");
            }
        });
        Ok(server_jh)
    }

    struct MockFuzzer;
    impl MockFuzzer {
        /// Send PeerInfo (handshake) message to the fuzz target and receive PeerInfo message.
        async fn handshake(client: &mut UnixStream) -> Result<PeerInfo, FuzzTargetError> {
            StreamUtils::send_message(
                client,
                FuzzMessageKind::PeerInfo(create_test_peer_info("TestFuzzer")),
            )
            .await?;
            let res = timeout(Duration::from_secs(3), StreamUtils::read_message(client)).await??;
            match res {
                FuzzMessageKind::PeerInfo(info) => Ok(info),
                kind => panic!("[PeerInfo] Expected PeerInfo response. Got: {kind:?}"),
            }
        }

        /// Send Initialize message to the fuzz target and receive StateRoot message.
        async fn initialize(
            client: &mut UnixStream,
            initialize_message: Initialize,
        ) -> Result<StateRoot, FuzzTargetError> {
            StreamUtils::send_message(client, FuzzMessageKind::Initialize(initialize_message))
                .await?;
            let res = timeout(Duration::from_secs(3), StreamUtils::read_message(client)).await??;
            match res {
                FuzzMessageKind::StateRoot(root) => Ok(root),
                kind => panic!("[Initialize] Expected StateRoot response. Got: {kind:?}"),
            }
        }

        /// Send ImportBlock message to the fuzz target and receive StateRoot message.
        async fn import_block(
            client: &mut UnixStream,
            import_block_message: ImportBlock,
        ) -> Result<FuzzMessageKind, FuzzTargetError> {
            StreamUtils::send_message(client, FuzzMessageKind::ImportBlock(import_block_message))
                .await?;
            let res = timeout(Duration::from_secs(3), StreamUtils::read_message(client)).await??;
            Ok(res)
        }

        /// Send GetState message to the fuzz target and receive State message.
        async fn get_state(
            client: &mut UnixStream,
            get_state_message: GetState,
        ) -> Result<State, FuzzTargetError> {
            StreamUtils::send_message(client, FuzzMessageKind::GetState(get_state_message)).await?;
            let res = timeout(Duration::from_secs(3), StreamUtils::read_message(client)).await??;
            match res {
                FuzzMessageKind::State(state) => Ok(state),
                kind => panic!("[GetState] Expected State response. Got: {kind:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_fuzz_handshake() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let peer_info = MockFuzzer::handshake(&mut client).await?;
        assert_eq!(peer_info, create_test_peer_info("TestFastRoll"));

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    #[tokio::test]
    async fn test_fuzz_initialize_set_ancestry() -> Result<(), FuzzTargetError> {
        let ancestor_1 = HeaderHash::from_hex("0x1")?;
        let ancestor_2 = HeaderHash::from_hex("0x2")?;
        let ancestor_3 = HeaderHash::from_hex("0x3")?;
        let ancestry = Ancestry::try_from(vec![
            AncestryItem {
                slot: 1,
                header_hash: ancestor_1.clone(),
            },
            AncestryItem {
                slot: 2,
                header_hash: ancestor_2.clone(),
            },
            AncestryItem {
                slot: 3,
                header_hash: ancestor_3.clone(),
            },
        ])?;
        let fuzz_target = init_fuzz_target_runner();
        fuzz_target.set_ancestors(ancestry).await?;

        assert!(fuzz_target
            .node_storage
            .header_db()
            .header_exists_in_ancestor_set(&(1, ancestor_1)));
        assert!(fuzz_target
            .node_storage
            .header_db()
            .header_exists_in_ancestor_set(&(2, ancestor_2)));
        assert!(fuzz_target
            .node_storage
            .header_db()
            .header_exists_in_ancestor_set(&(3, ancestor_3)));
        Ok(())
    }

    #[tokio::test]
    async fn test_fuzz_stage_only_skips_ancestors_until_finalize() -> Result<(), FuzzTargetError> {
        let mut fuzz_target = init_fuzz_target_runner();
        let parent_hash = HeaderHash::from_hex("0x01")?;

        // Simple forks
        let mut header_a = BlockHeader::from_parent_hash(parent_hash.clone());
        header_a.set_timeslot(10);
        header_a.set_author_index(0);
        let mut header_b = BlockHeader::from_parent_hash(parent_hash);
        header_b.set_timeslot(10);
        header_b.set_author_index(1);

        let hash_a = fuzz_target.stage_block_for_test(header_a.clone()).await?;
        let hash_b = fuzz_target.stage_block_for_test(header_b.clone()).await?;

        let entry_a = (header_a.timeslot_index(), hash_a.clone());
        let entry_b = (header_b.timeslot_index(), hash_b.clone());
        assert!(!fuzz_target.ancestor_set_contains_for_test(&entry_a));
        assert!(!fuzz_target.ancestor_set_contains_for_test(&entry_b));

        // Finalize one fork; only the canonical fork should enter the ancestor set.
        fuzz_target.finalize_staged_parent_for_test(&hash_a).await?;
        assert!(fuzz_target.ancestor_set_contains_for_test(&entry_a));
        assert!(!fuzz_target.ancestor_set_contains_for_test(&entry_b));
        Ok(())
    }

    // Handshake + Initialize
    #[tokio::test]
    async fn test_fuzz_initialize() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Load test case
        let test_case = load_test_case(1);

        // Test with post-state of the case
        let test_state = test_case.post_state;

        // --- Initialize
        let root = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case.block.header,
                state: test_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;
        assert_eq!(root.0, test_state.state_root);

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    #[tokio::test]
    async fn test_second_initialize_closes_connection() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client = UnixStream::connect(socket_path.clone()).await?;
        let _ = MockFuzzer::handshake(&mut client).await?;

        let test_case_1 = load_test_case(1);
        let test_case_2 = load_test_case(2);

        let root_1 = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_1.block.header.clone(),
                state: test_case_1.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;
        assert_eq!(root_1.0, test_case_1.post_state.state_root);

        let root_2 = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_2.block.header.clone(),
                state: test_case_2.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await;
        assert!(matches!(
            root_2,
            Err(FuzzTargetError::IoError(e))
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                )
        ));

        cleanup_socket(&socket_path);
        Ok(())
    }

    // Handshake + Initialize + ImportBlock
    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_import_single_block() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Load test case
        let test_case_1 = load_test_case(1); // Block #1
        let test_case_2 = load_test_case(2); // Block #2

        // --- Initialize (post-state of Block #1 == pre-state of Block #2)
        let _root = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_1.block.header.clone(),
                state: test_case_1.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;

        // --- ImportBlock (Block #2)
        let import_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_2.block)).await?;
        match import_res {
            FuzzMessageKind::StateRoot(root) => {
                assert_eq!(root.0, test_case_2.post_state.state_root);
            }
            kind => panic!("[ImportBlock] Valid Block: Expected StateRoot response. Got: {kind:?}"),
        }

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    // Handshake + Initialize + ImportBlock (invalid)
    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_import_single_invalid_block() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Load test case
        let test_case_1 = load_test_case(1); // Block #1
        let mut test_case_2 = load_test_case(2); // Block #2
        test_case_2.block.header.set_timeslot(0); // Fault injection

        // --- Initialize (post-state of Block #1 == pre-state of Block #2)
        let _root = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_1.block.header.clone(),
                state: test_case_1.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;

        // --- ImportBlock (Block #2; invalid)
        let import_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_2.block)).await?;
        // Invalid block; should return `Error` message
        match import_res {
            FuzzMessageKind::Error(e) => {
                println!("Fuzz Error: {}", String::from_utf8(e)?);
            }
            kind => panic!("[ImportBlock] Invalid Block: Expected Error response. Got: {kind:?}"),
        }

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    // Handshake + Initialize + ImportBlock
    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_import_two_blocks() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Load test case
        let test_case_1 = load_test_case(1); // Block #1
        let test_case_2 = load_test_case(2); // Block #2
        let test_case_3 = load_test_case(3); // Block #3

        // --- Initialize (post-state of Block #1 == pre-state of Block #2)
        let _root = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_1.block.header.clone(),
                state: test_case_1.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;

        // --- ImportBlock (Block #2)
        let import_2_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_2.block)).await?;
        match import_2_res {
            FuzzMessageKind::StateRoot(root) => {
                assert_eq!(root.0, test_case_2.post_state.state_root);
            }
            kind => panic!("[ImportBlock] Valid Block: Expected StateRoot response. Got: {kind:?}"),
        }

        // --- ImportBlock (Block #3)
        let import_3_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_3.block)).await?;
        match import_3_res {
            FuzzMessageKind::StateRoot(root) => {
                assert_eq!(root.0, test_case_3.post_state.state_root);
            }
            kind => panic!("[ImportBlock] Valid Block: Expected StateRoot response. Got: {kind:?}"),
        }

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    // Handshake + Initialize + ImportBlock + GetState
    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_get_state() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Connect client (fuzzer)
        let mut client = UnixStream::connect(socket_path.clone()).await?;

        // --- Handshake
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Load test case
        let test_case_1 = load_test_case(1); // Block #1
        let test_case_2 = load_test_case(2); // Block #2
        let test_case_3 = load_test_case(3); // Block #3

        // --- Initialize (post-state of Block #1 == pre-state of Block #2)
        let _root = MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: test_case_1.block.header.clone(),
                state: test_case_1.post_state.clone().into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;

        // --- ImportBlock (Block #2)
        let _import_2_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_2.block)).await?;

        // --- ImportBlock (Block #3)
        let _import_3_res =
            MockFuzzer::import_block(&mut client, ImportBlock(test_case_3.block.clone())).await?;

        // --- GetState
        let last_header_hash = test_case_3.block.header.hash()?;
        let state = MockFuzzer::get_state(&mut client, GetState(last_header_hash)).await?;
        // Display the state report
        tracing::info!("-------------------- GetState Report --------------------");
        for kv in state.0.into_iter() {
            tracing::info!("k: {}", kv.key);
            tracing::debug!("k: {}, v: {}", kv.key, kv.value);
        }

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    // Handshake + Initialize + ImportBlock with a preimages extrinsic + GetState
    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_get_state_includes_integrated_preimages() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut client = UnixStream::connect(socket_path.clone()).await?;
        let _ = MockFuzzer::handshake(&mut client).await?;

        // Block #21 integrates a solicited preimage, the only state key its post-state adds
        let parent_step = load_trace_step("preimages_light", 20);
        let step = load_trace_step("preimages_light", 21);
        MockFuzzer::initialize(
            &mut client,
            Initialize {
                header: parent_step.block.header,
                state: parent_step.post_state.into(),
                ancestry: Ancestry::default(),
            },
        )
        .await?;
        let import_res =
            MockFuzzer::import_block(&mut client, ImportBlock(step.block.clone())).await?;
        assert!(
            matches!(&import_res, FuzzMessageKind::StateRoot(root) if root.0 == step.post_state.state_root),
            "Unexpected ImportBlock response: {import_res:?}"
        );

        let state = MockFuzzer::get_state(&mut client, GetState(step.block.header.hash()?)).await?;
        let state_entries = |state: State| -> BTreeMap<_, _> {
            state.0.into_iter().map(|kv| (kv.key, kv.value)).collect()
        };
        let returned_entries = state_entries(state);
        let posterior_entries = state_entries(step.post_state.into());
        let differing_keys: BTreeSet<_> = returned_entries
            .keys()
            .chain(posterior_entries.keys())
            .filter(|key| returned_entries.get(*key) != posterior_entries.get(*key))
            .collect();
        assert!(
            differing_keys.is_empty(),
            "GetState differs from the posterior state at keys {differing_keys:?}"
        );

        cleanup_socket(&socket_path);
        Ok(())
    }

    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_multiple_sessions() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        // Run server (fuzz target)
        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // --- Session #1
        tracing::info!("--- Starting Session #1");
        {
            // Connect client (fuzzer)
            let mut client_1 = UnixStream::connect(socket_path.clone()).await?;

            // --- Handshake
            let _ = MockFuzzer::handshake(&mut client_1).await?;

            // Load test case
            let test_case_1 = load_test_case(1); // Block #1
            let test_case_2 = load_test_case(2); // Block #2
            let test_case_3 = load_test_case(3); // Block #3

            // --- Initialize (post-state of Block #1 == pre-state of Block #2)
            let _root = MockFuzzer::initialize(
                &mut client_1,
                Initialize {
                    header: test_case_1.block.header.clone(),
                    state: test_case_1.post_state.clone().into(),
                    ancestry: Ancestry::default(),
                },
            )
            .await?;

            // --- ImportBlock (Block #2)
            let _import_2_res =
                MockFuzzer::import_block(&mut client_1, ImportBlock(test_case_2.block)).await?;

            // --- ImportBlock (Block #3)
            let _import_3_res =
                MockFuzzer::import_block(&mut client_1, ImportBlock(test_case_3.block.clone()))
                    .await?;

            // --- GetState
            let last_header_hash = test_case_3.block.header.hash()?;
            let _state = MockFuzzer::get_state(&mut client_1, GetState(last_header_hash)).await?;
        } // Session #1 drops

        tokio::time::sleep(Duration::from_millis(100)).await;

        // --- Session #2
        tracing::info!("--- Starting Session #2");
        {
            // Connect client (fuzzer)
            let mut client_2 = UnixStream::connect(socket_path.clone()).await?;

            // --- Handshake
            let peer_info = MockFuzzer::handshake(&mut client_2).await?;
            assert_eq!(peer_info, create_test_peer_info("TestFastRoll"));

            // Load test case
            let test_case_1 = load_test_case(1); // Block #1
            let test_case_2 = load_test_case(2); // Block #2
            let test_case_3 = load_test_case(3); // Block #3

            // --- Initialize (post-state of Block #1 == pre-state of Block #2)
            let root = MockFuzzer::initialize(
                &mut client_2,
                Initialize {
                    header: test_case_1.block.header.clone(),
                    state: test_case_1.post_state.clone().into(),
                    ancestry: Ancestry::default(),
                },
            )
            .await?;
            assert_eq!(root.0, test_case_1.post_state.state_root);

            // --- ImportBlock (Block #2)
            let import_2_res =
                MockFuzzer::import_block(&mut client_2, ImportBlock(test_case_2.block)).await?;
            match import_2_res {
                FuzzMessageKind::StateRoot(root) => {
                    assert_eq!(root.0, test_case_2.post_state.state_root);
                }
                kind => {
                    panic!("[ImportBlock] Valid Block: Expected StateRoot response. Got: {kind:?}")
                }
            }

            // --- ImportBlock (Block #3)
            let import_3_res =
                MockFuzzer::import_block(&mut client_2, ImportBlock(test_case_3.block)).await?;
            match import_3_res {
                FuzzMessageKind::StateRoot(root) => {
                    assert_eq!(root.0, test_case_3.post_state.state_root);
                }
                kind => {
                    panic!("[ImportBlock] Valid Block: Expected StateRoot response. Got: {kind:?}")
                }
            }
        }

        // Cleanup
        cleanup_socket(&socket_path);
        Ok(())
    }

    #[cfg(feature = "tiny")]
    #[tokio::test]
    async fn test_fuzz_disconnect_during_session() -> Result<(), FuzzTargetError> {
        setup_tracing();
        let _temp_dir_sock = tempdir().unwrap();
        let socket_path = _temp_dir_sock
            .path()
            .join("fuzz_socket")
            .to_str()
            .unwrap()
            .to_string();

        let _server_jh = run_fuzz_target(socket_path.clone())?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Session #1: send GetState and disconnect before reading response.
        {
            let mut client = UnixStream::connect(socket_path.clone()).await?;
            let _ = MockFuzzer::handshake(&mut client).await?;

            let test_case_1 = load_test_case(1);
            let test_case_2 = load_test_case(2);
            let test_case_3 = load_test_case(3);

            let _ = MockFuzzer::initialize(
                &mut client,
                Initialize {
                    header: test_case_1.block.header.clone(),
                    state: test_case_1.post_state.clone().into(),
                    ancestry: Ancestry::default(),
                },
            )
            .await?;

            let _ = MockFuzzer::import_block(&mut client, ImportBlock(test_case_2.block)).await?;
            let _ = MockFuzzer::import_block(&mut client, ImportBlock(test_case_3.block.clone()))
                .await?;

            let last_header_hash = test_case_3.block.header.hash()?;
            StreamUtils::send_message(
                &mut client,
                FuzzMessageKind::GetState(GetState(last_header_hash)),
            )
            .await?;

            // Drop the socket immediately to simulate fuzzer-side early disconnect.
            drop(client);
        }

        tokio::time::sleep(Duration::from_millis(200)).await;

        // Session #2: server should still accept new connections.
        {
            let mut client = UnixStream::connect(socket_path.clone()).await?;
            let peer_info = MockFuzzer::handshake(&mut client).await?;
            assert_eq!(peer_info, create_test_peer_info("TestFastRoll"));
        }

        cleanup_socket(&socket_path);
        Ok(())
    }
}
