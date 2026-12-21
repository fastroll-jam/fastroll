//! Builds node storages for tests of this crate and of the crates that serve its data.

use crate::node_storage::NodeStorage;
use fr_block::types::{
    block::{Block, BlockHeader, BlockHeaderError},
    extrinsics::Extrinsics,
};
use fr_common::BlockHeaderHash;
use fr_config::StorageConfig;
use std::error::Error;
use tempfile::{tempdir, TempDir};

/// Builds a node storage in a new temporary directory, holding a linear chain of `block_count` blocks with the last one as the best block.
/// Block 0 is a genesis block with a zero parent hash. Block `i` (0-based) has timeslot `i` and the default extrinsics.
/// Returns the directory, which must outlive the storage, and the header hashes of the blocks in chain order.
pub async fn linear_chain_storage(
    block_count: u32,
) -> Result<(TempDir, NodeStorage, Vec<BlockHeaderHash>), Box<dyn Error>> {
    let temp_dir = tempdir()?;
    let storage = NodeStorage::new(StorageConfig::from_path(
        temp_dir.path().join("node_storage"),
    ))?;

    // Every block shares the one entry of the default extrinsics
    let extrinsics = Extrinsics::default();
    let extrinsic_hash = extrinsics.hash()?;
    storage.xt_db().set_xt(&extrinsic_hash, extrinsics).await?;

    let mut header_hashes = Vec::with_capacity(block_count as usize);
    let mut parent_hash = BlockHeaderHash::default();
    for timeslot in 0..block_count {
        let mut header = BlockHeader::from_parent_hash(parent_hash);
        header.set_timeslot(timeslot);
        header.set_extrinsic_hash(extrinsic_hash.clone());
        parent_hash = storage.header_db().commit_header(header.clone()).await?;
        header_hashes.push(parent_hash.clone());
        storage.header_db().set_best_header(header);
    }
    Ok((temp_dir, storage, header_hashes))
}

/// Collects the header hashes of `blocks`, in order.
pub fn header_hashes_of(blocks: &[Block]) -> Result<Vec<BlockHeaderHash>, BlockHeaderError> {
    blocks.iter().map(|block| block.header.hash()).collect()
}
