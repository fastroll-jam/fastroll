use crate::server_trait::{BlockRequestDirection, NodeServerTrait};
use async_trait::async_trait;
use fr_block::{
    header_db::{BlockHeaderDB, BlockHeaderDBError},
    post_state_root_db::PostStateRootDB,
    types::block::{Block, BlockHeader, BlockHeaderError},
    xt_db::{XtDB, XtDBError},
};
use fr_common::{BlockHeaderHash, ByteEncodable};
use fr_config::StorageConfig;
use fr_db::core::core_db::{CoreDB, CoreDBError};
use fr_state::{error::StateManagerError, manager::StateManager, types::EffectiveValidators};
use std::{collections::VecDeque, sync::Arc};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeStorageError {
    #[error("StateManagerError: {0}")]
    StateManagerError(#[from] StateManagerError),
    #[error("CoreDBError: {0}")]
    CoreDBError(#[from] CoreDBError),
    #[error("BlockHeaderDBError: {0}")]
    BlockHeaderDBError(#[from] BlockHeaderDBError),
    #[error("XtDBError: {0}")]
    XtDBError(#[from] XtDBError),
    #[error("BlockHeaderError: {0}")]
    BlockHeaderError(#[from] BlockHeaderError),
    #[error("Header with hash {0} not found from the HeaderDB")]
    HeaderNotFoundFromDB(String),
    #[error("Xts with hash {0} not found from the XtDB")]
    XtsNotFoundFromDB(String),
    #[error("Block with hash {0} is not in the best chain")]
    BlockNotInBestChain(String),
}

// TODO: Add storages for Shards, etc.
pub struct NodeStorage {
    state_manager: Arc<StateManager>,
    header_db: Arc<BlockHeaderDB>,
    xt_db: Arc<XtDB>,
    post_state_root_db: Arc<PostStateRootDB>,
}

#[async_trait]
impl NodeServerTrait for NodeStorage {
    async fn get_blocks(
        &self,
        header_hash: &BlockHeaderHash,
        direction: BlockRequestDirection,
        max_blocks: u32,
    ) -> Result<Vec<Block>, NodeStorageError> {
        let headers = self
            .get_block_headers(header_hash, direction, max_blocks)
            .await?;
        let mut blocks = Vec::with_capacity(headers.len());
        for header in headers {
            blocks.push(self.block_with_extrinsics(header).await?);
        }
        Ok(blocks)
    }
}

impl Default for NodeStorage {
    fn default() -> Self {
        Self::new(StorageConfig::default())
            .expect("Failed to initialize NodeStorage with default config")
    }
}

impl NodeStorage {
    pub fn new(cfg: StorageConfig) -> Result<Self, NodeStorageError> {
        let core_db = Arc::new(CoreDB::open(
            cfg.path.clone(),
            StorageConfig::rocksdb_opts(),
            StorageConfig::cf_descriptors(),
        )?);
        let header_db = Arc::new(BlockHeaderDB::new(
            core_db.clone(),
            cfg.cfs.header_db.cf_name,
            cfg.cfs.header_db.cache_size,
        ));
        let xt_db = Arc::new(XtDB::new(
            core_db.clone(),
            cfg.cfs.xt_db.cf_name,
            cfg.cfs.xt_db.cache_size,
        ));
        let post_state_root_db = Arc::new(PostStateRootDB::new(
            core_db.clone(),
            cfg.cfs.post_state_root_db.cf_name,
            cfg.cfs.post_state_root_db.cache_size,
        ));
        let state_manager = Arc::new(StateManager::from_core_db(core_db, &cfg));
        Ok(Self {
            state_manager,
            header_db,
            xt_db,
            post_state_root_db,
        })
    }

    pub fn state_manager(&self) -> Arc<StateManager> {
        self.state_manager.clone()
    }

    pub fn header_db(&self) -> Arc<BlockHeaderDB> {
        self.header_db.clone()
    }

    pub fn xt_db(&self) -> Arc<XtDB> {
        self.xt_db.clone()
    }

    pub fn post_state_root_db(&self) -> Arc<PostStateRootDB> {
        self.post_state_root_db.clone()
    }

    /// Gets effective validators of the previous, current and the next epoch.
    pub async fn effective_validators(&self) -> Result<EffectiveValidators, NodeStorageError> {
        let past_set = self.state_manager.get_past_set().await?;
        let active_set = self.state_manager.get_active_set().await?;
        let staging_set = self.state_manager.get_staging_set().await?;
        Ok(EffectiveValidators {
            past_set,
            active_set,
            staging_set,
        })
    }

    /// Gets the best-chain headers in response order for a block request.
    pub async fn get_block_headers(
        &self,
        header_hash: &BlockHeaderHash,
        direction: BlockRequestDirection,
        max_blocks: u32,
    ) -> Result<Vec<BlockHeader>, NodeStorageError> {
        // An unknown start block fails the request even when no block is asked for
        let start_header = self.get_header(header_hash).await?;
        if max_blocks == 0 {
            return Ok(Vec::new());
        }
        match direction {
            BlockRequestDirection::AscendingExclusive => {
                self.get_blocks_ascending_exclusive(header_hash, &start_header, max_blocks)
                    .await
            }
            BlockRequestDirection::DescendingInclusive => {
                self.get_blocks_descending_inclusive(header_hash, start_header, max_blocks)
                    .await
            }
        }
    }

    /// Gets the descendants of the block `header_hash` on the best chain, from its child upward, up to `max_blocks` blocks.
    /// Walks the best chain back from the best block and keeps the `max_blocks` headers nearest the start.
    /// Headers are keyed by hash only, so this reads one header per block between the start and the best block, however small `max_blocks` is.
    async fn get_blocks_ascending_exclusive(
        &self,
        header_hash: &BlockHeaderHash,
        start_header: &BlockHeader,
        max_blocks: u32,
    ) -> Result<Vec<BlockHeader>, NodeStorageError> {
        let best_header = self.header_db.get_best_header();
        if &best_header.hash()? == header_hash {
            return Ok(Vec::new());
        }

        let not_in_best_chain = || NodeStorageError::BlockNotInBestChain(header_hash.to_hex());
        // Headers from the child of the start upward, at most `max_blocks` of them
        let mut nearest_descendant_headers = VecDeque::new();
        let mut header = best_header;
        loop {
            if header.timeslot_index() <= start_header.timeslot_index() {
                return Err(not_in_best_chain());
            }
            let parent_hash = header.parent_hash().clone();
            nearest_descendant_headers.push_front(header);
            nearest_descendant_headers.truncate(max_blocks as usize);
            if &parent_hash == header_hash {
                break;
            }
            header = self
                .header_db
                .get_header(&parent_hash)
                .await?
                .ok_or_else(not_in_best_chain)?;
        }

        Ok(nearest_descendant_headers.into())
    }

    /// Gets the block `header_hash` of the best chain and then its ancestors, up to `max_blocks` blocks or down to the genesis block.
    async fn get_blocks_descending_inclusive(
        &self,
        header_hash: &BlockHeaderHash,
        start_header: BlockHeader,
        max_blocks: u32,
    ) -> Result<Vec<BlockHeader>, NodeStorageError> {
        if !self.is_in_best_chain(header_hash, &start_header).await? {
            return Err(NodeStorageError::BlockNotInBestChain(header_hash.to_hex()));
        }

        let mut headers = Vec::new();
        let mut header = start_header;
        loop {
            let parent_hash = header.parent_hash().clone();
            headers.push(header);
            if headers.len() == max_blocks as usize {
                break;
            }
            // The parent of the genesis block is absent
            let Some(parent_header) = self.header_db.get_header(&parent_hash).await? else {
                break;
            };
            header = parent_header;
        }
        Ok(headers)
    }

    /// Checks whether the block `header_hash` is on the best chain.
    /// Walks the best chain back from the best block to the timeslot of `start_header`, then compares the hash there.
    async fn is_in_best_chain(
        &self,
        header_hash: &BlockHeaderHash,
        start_header: &BlockHeader,
    ) -> Result<bool, NodeStorageError> {
        let mut best_chain_header = self.header_db.get_best_header();
        let mut best_chain_hash = best_chain_header.hash()?;
        while best_chain_header.timeslot_index() > start_header.timeslot_index() {
            best_chain_hash = best_chain_header.parent_hash().clone();
            let Some(parent_header) = self.header_db.get_header(&best_chain_hash).await? else {
                return Ok(false);
            };
            best_chain_header = parent_header;
        }
        Ok(&best_chain_hash == header_hash)
    }

    /// Gets a header from the `BlockHeaderDB`, failing if it is absent.
    async fn get_header(
        &self,
        header_hash: &BlockHeaderHash,
    ) -> Result<BlockHeader, NodeStorageError> {
        self.header_db
            .get_header(header_hash)
            .await?
            .ok_or_else(|| NodeStorageError::HeaderNotFoundFromDB(header_hash.to_hex()))
    }

    /// Builds the block of `header` with its extrinsics from the `XtDB`, failing if they are absent.
    pub async fn block_with_extrinsics(
        &self,
        header: BlockHeader,
    ) -> Result<Block, NodeStorageError> {
        let xt_hash = header.extrinsic_hash();
        let extrinsics = self
            .xt_db
            .get_xt(xt_hash)
            .await?
            .ok_or_else(|| NodeStorageError::XtsNotFoundFromDB(xt_hash.to_hex()))?;
        Ok(Block { header, extrinsics })
    }
}

#[cfg(test)]
mod get_blocks_tests {
    use super::*;
    use crate::test_utils::{header_hashes_of, linear_chain_storage};
    use fr_common::Hash32;
    use std::error::Error;

    #[tokio::test]
    async fn test_get_blocks_ascending_exclusive() -> Result<(), Box<dyn Error>> {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(6).await?;
        let ascending = BlockRequestDirection::AscendingExclusive;

        // Keeps the blocks nearest the start, in ascending order
        let blocks = storage.get_blocks(&header_hashes[0], ascending, 3).await?;
        assert_eq!(header_hashes_of(&blocks)?, header_hashes[1..=3]);

        let blocks = storage.get_blocks(&header_hashes[3], ascending, 10).await?;
        assert_eq!(header_hashes_of(&blocks)?, header_hashes[4..=5]);

        // The best block has no child
        let blocks = storage.get_blocks(&header_hashes[5], ascending, 10).await?;
        assert!(blocks.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_get_blocks_descending_inclusive() -> Result<(), Box<dyn Error>> {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(6).await?;
        let descending = BlockRequestDirection::DescendingInclusive;

        // Stops at the genesis block
        let blocks = storage
            .get_blocks(&header_hashes[3], descending, 10)
            .await?;
        let expected_hashes: Vec<_> = header_hashes[0..=3].iter().rev().cloned().collect();
        assert_eq!(header_hashes_of(&blocks)?, expected_hashes);

        let blocks = storage.get_blocks(&header_hashes[5], descending, 2).await?;
        let expected_hashes: Vec<_> = header_hashes[4..=5].iter().rev().cloned().collect();
        assert_eq!(header_hashes_of(&blocks)?, expected_hashes);
        Ok(())
    }

    #[tokio::test]
    async fn test_get_blocks_rejects_unknown_and_off_chain_blocks() -> Result<(), Box<dyn Error>> {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(6).await?;

        let unknown_hash = Hash32::from_slice(&[0xAA; 32])?;
        for max_blocks in [0, 1] {
            let result = storage
                .get_blocks(
                    &unknown_hash,
                    BlockRequestDirection::DescendingInclusive,
                    max_blocks,
                )
                .await;
            assert!(matches!(
                result,
                Err(NodeStorageError::HeaderNotFoundFromDB(_))
            ));
        }

        // A fork header at the timeslot of block 2, stored but not on the best chain
        let mut fork_header = BlockHeader::from_parent_hash(header_hashes[1].clone());
        fork_header.set_timeslot(2);
        fork_header.set_author_index(1);
        let fork_hash = storage.header_db().commit_header(fork_header).await?;
        for direction in [
            BlockRequestDirection::AscendingExclusive,
            BlockRequestDirection::DescendingInclusive,
        ] {
            let result = storage.get_blocks(&fork_hash, direction, 1).await;
            assert!(matches!(
                result,
                Err(NodeStorageError::BlockNotInBestChain(_))
            ));
        }

        // A known block with no block asked for
        let blocks = storage
            .get_blocks(
                &header_hashes[0],
                BlockRequestDirection::AscendingExclusive,
                0,
            )
            .await?;
        assert!(blocks.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_get_blocks_fails_on_missing_extrinsics() -> Result<(), Box<dyn Error>> {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(6).await?;

        // A new best block whose extrinsics are not stored
        let mut header = BlockHeader::from_parent_hash(header_hashes[5].clone());
        header.set_timeslot(6);
        header.set_extrinsic_hash(Hash32::from_slice(&[0xEE; 32])?);
        storage.header_db().commit_header(header.clone()).await?;
        storage.header_db().set_best_header(header);

        // The whole request fails rather than leave a gap
        let result = storage
            .get_blocks(
                &header_hashes[4],
                BlockRequestDirection::AscendingExclusive,
                10,
            )
            .await;
        assert!(matches!(
            result,
            Err(NodeStorageError::XtsNotFoundFromDB(_))
        ));
        Ok(())
    }
}
