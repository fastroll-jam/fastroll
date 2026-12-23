//! Initializes the node with dev or externally supplied genesis data.
use crate::{
    genesis::{genesis_simple_state, load_genesis_block},
    jam_node::{m2::M2NodeConfig, JamNode},
    keystore::{dev_account_profile::DevNodeAccountProfile, load_author_secret_key},
};
use fr_block::types::{block::BlockHeader, extrinsics::Extrinsics};
use fr_config::{NodeConfig, StorageConfig};
use fr_crypto::types::BandersnatchSecretKey;
use fr_network::{
    endpoint::QuicEndpoint,
    manager::{LocalNodeInfo, NetworkManager},
};
use fr_state::state_utils::add_all_simple_state_entries;
use fr_storage::node_storage::NodeStorage;
use std::{error::Error, sync::Arc};

/// Initializes a dev node with its embedded genesis and account.
pub async fn init_node(
    node_account: DevNodeAccountProfile,
    db_path: &str,
) -> Result<JamNode, Box<dyn Error>> {
    let node_info = node_account.load_validator_key_info();
    let secret =
        load_author_secret_key(node_info.bandersnatch_key()).ok_or("Dev author key missing")?;
    let socket_addr = node_info.socket_addr;
    let node_id = socket_addr.to_string();
    let storage_config = NodeConfig::from_node_id(&node_id, db_path).storage;
    let endpoint = QuicEndpoint::new(socket_addr)?;
    let storage = init_storage(storage_config)?;
    add_all_simple_state_entries(&storage.state_manager(), Some(genesis_simple_state())).await?;
    commit_genesis(&storage, load_genesis_block().header).await?;
    finish_node(node_info, secret, endpoint, storage).await
}

/// Initializes an M2 node with a validated configuration and the supplied raw genesis state.
pub async fn init_m2_node(config: M2NodeConfig) -> Result<JamNode, Box<dyn Error>> {
    // Bind before writing genesis so a bad listen address does not leave an initialized database.
    let endpoint = QuicEndpoint::new(config.listen_addr)?;
    // The harness directory may contain key files. Claim a separate fresh database directory.
    std::fs::create_dir_all(config.db_path.parent().ok_or("Missing database parent")?)?;
    std::fs::create_dir(&config.db_path)?;
    let storage = init_storage(StorageConfig::from_path(config.db_path))?;
    for (key, value) in config.genesis_state {
        storage
            .state_manager()
            .add_raw_state_entry(&key, value)
            .await?;
    }
    commit_genesis(&storage, config.genesis_header).await?;
    finish_node(
        config.node_info,
        config.bandersnatch_secret,
        endpoint,
        storage,
    )
    .await
}

fn init_storage(config: StorageConfig) -> Result<Arc<NodeStorage>, Box<dyn Error>> {
    Ok(Arc::new(NodeStorage::new(config)?))
}

async fn commit_genesis(
    storage: &NodeStorage,
    genesis_header: BlockHeader,
) -> Result<(), Box<dyn Error>> {
    let genesis_header_hash = genesis_header.hash()?;
    storage.state_manager().commit_dirty_cache().await?;
    let post_state_root = storage.state_manager().merkle_root().await?;
    storage
        .header_db()
        .commit_header(genesis_header.clone())
        .await?;
    storage.header_db().set_best_header(genesis_header.clone());
    storage
        .xt_db()
        .set_xt(genesis_header.extrinsic_hash(), Extrinsics::default())
        .await?;
    storage
        .post_state_root_db()
        .set_post_state_root(&genesis_header_hash, post_state_root.clone())
        .await?;
    tracing::info!(%genesis_header_hash, %post_state_root, "Genesis state set");
    Ok(())
}

async fn finish_node(
    node_info: LocalNodeInfo,
    secret: BandersnatchSecretKey,
    endpoint: QuicEndpoint,
    storage: Arc<NodeStorage>,
) -> Result<JamNode, Box<dyn Error>> {
    let socket_addr = node_info.socket_addr;
    let network_manager = NetworkManager::new(node_info.clone(), endpoint).await?;
    let validator_index = storage
        .state_manager()
        .get_active_set_clean()
        .await?
        .get_validator_index(node_info.bandersnatch_key());
    let mut node = JamNode::new(node_info, secret, storage, Arc::new(network_manager));
    node.set_curr_epoch_validator_index(validator_index);
    node.network_manager()
        .load_validator_peers(node.storage(), socket_addr)
        .await?;
    tracing::info!(public_addr = %socket_addr, ?validator_index, "Node initialized");
    Ok(node)
}
