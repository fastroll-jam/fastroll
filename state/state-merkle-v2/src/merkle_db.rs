use crate::{
    merkle_change_set::{MerkleDBLeafPathsWrite, MerkleDBNodesWrite},
    types::{LeafNode, MerkleNode, MerklePath, StateMerkleError},
    utils::bits_encode_msb,
};
use fr_common::{MerkleRoot, StateKey};
use fr_db::{
    core::{
        cached_db::{CacheItem, CachedDB, DBKey},
        core_db::{CoreDB, CoreDBError},
    },
    ColumnFamily, Direction, IteratorMode, RocksDBError, WriteBatch,
};
use std::sync::Arc;

/// Raw key and value bytes of a nodes column entry, the item type of a RocksDB iterator over that column.
type NodesColumnEntryBytes = (Box<[u8]>, Box<[u8]>);

pub struct MerkleDB {
    nodes: CachedDB<MerklePath, MerkleNode>,
    leaf_paths: CachedDB<StateKey, MerklePath>,
    root: MerkleRoot,
}

impl MerkleDB {
    pub fn new(
        core: Arc<CoreDB>,
        nodes_cf_name: &'static str,
        leaf_paths_cf_name: &'static str,
        nodes_cache_size: usize,
        leaf_paths_cache_size: usize,
    ) -> Self {
        Self {
            nodes: CachedDB::new(core.clone(), nodes_cf_name, nodes_cache_size),
            leaf_paths: CachedDB::new(core.clone(), leaf_paths_cf_name, leaf_paths_cache_size),
            root: MerkleRoot::default(),
        }
    }

    /// Finds the longest Merkle path in the `MerkleDB` that is a prefix of a given state key.
    ///
    /// Returns the root path when no node path is a prefix. Fails when RocksDB reports an error during the scan, because a partial scan may miss the longest prefix.
    pub async fn find_longest_prefix(
        &self,
        state_key: &StateKey,
    ) -> Result<MerklePath, StateMerkleError> {
        let core_db = self.nodes.core.clone();
        let nodes_cf_handle = self.nodes.cf_name;

        // Temporary path for searching the longest prefix path, representing the state key as a full merkle path.
        let search_path = MerklePath(bits_encode_msb(state_key.as_slice()));

        // The scan starts from the first bit of `search_path`, its shortest prefix below the root.
        let start_key = MerklePath(search_path.0[0..1].to_bitvec())
            .as_db_key()
            .into_owned();

        tokio::task::spawn_blocking(move || -> Result<_, StateMerkleError> {
            let node_entries = core_db.iterator_cf(
                nodes_cf_handle,
                IteratorMode::From(&start_key, Direction::Forward),
            )?;
            find_longest_prefix_in_node_entries(&search_path, node_entries)
        })
        .await?
    }

    pub fn root(&self) -> &MerkleRoot {
        &self.root
    }

    pub fn update_root(&mut self, new_root: MerkleRoot) {
        self.root = new_root;
    }

    pub async fn get_node(
        &self,
        merkle_path: &MerklePath,
    ) -> Result<Option<MerkleNode>, StateMerkleError> {
        Ok(self.nodes.get_entry(merkle_path).await?)
    }

    pub async fn get_leaf_path(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<MerklePath>, StateMerkleError> {
        Ok(self.leaf_paths.get_entry(state_key).await?)
    }

    pub async fn get_leaf(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<LeafNode>, StateMerkleError> {
        if let Some(leaf_merkle_path) = self.get_leaf_path(state_key).await? {
            if let Some(MerkleNode::Leaf(leaf)) = self.get_node(&leaf_merkle_path).await? {
                return Ok(Some(leaf));
            }
        }
        Ok(None)
    }

    pub async fn insert_node(
        &self,
        merkle_path: &MerklePath,
        node: MerkleNode,
    ) -> Result<(), StateMerkleError> {
        Ok(self.nodes.put_entry(merkle_path, node).await?)
    }

    #[allow(dead_code)]
    async fn insert_leaf_path(
        &self,
        state_key: &StateKey,
        leaf_path: MerklePath,
    ) -> Result<(), StateMerkleError> {
        Ok(self.leaf_paths.put_entry(state_key, leaf_path).await?)
    }

    pub async fn insert_leaf(
        &self,
        state_key: &StateKey,
        leaf_path: MerklePath,
        leaf_node: LeafNode,
    ) -> Result<(), StateMerkleError> {
        self.nodes
            .put_entry(&leaf_path, MerkleNode::Leaf(leaf_node))
            .await?;
        self.leaf_paths.put_entry(state_key, leaf_path).await?;
        Ok(())
    }

    /// Commits node writes and leaf path writes to the DB in one atomic write, then syncs both caches.
    ///
    /// `batch` may already hold writes to other column families of the same `CoreDB` (e.g. the `StateDB` writes of the same state commit). They are committed in the same write.
    /// On an error nothing is written and both caches are unchanged.
    pub async fn commit_write_batch(
        &self,
        mut batch: WriteBatch,
        nodes_writes: &[MerkleDBNodesWrite],
        leaf_paths_writes: &[MerkleDBLeafPathsWrite],
    ) -> Result<(), StateMerkleError> {
        append_writes_to_write_batch(&mut batch, self.nodes.cf_handle()?, nodes_writes)?;
        append_writes_to_write_batch(&mut batch, self.leaf_paths.cf_handle()?, leaf_paths_writes)?;
        // `MerkleDB::new` builds `nodes` and `leaf_paths` on one `CoreDB`, so this write covers both
        self.nodes.core.commit_write_batch(batch).await?;

        self.nodes.sync_cache(nodes_writes);
        self.leaf_paths.sync_cache(leaf_paths_writes);
        Ok(())
    }
}

/// Finds the longest Merkle path among `node_entries` that is a prefix of `search_path`.
///
/// `node_entries` yields entries of the nodes column in ascending DB key order, starting from the first bit of `search_path`. Returns the root path when no entry is a prefix.
/// An `Err` entry fails the search. RocksDB yields it in place of the remaining entries, and one of those may be a longer prefix.
fn find_longest_prefix_in_node_entries(
    search_path: &MerklePath,
    node_entries: impl Iterator<Item = Result<NodesColumnEntryBytes, RocksDBError>>,
) -> Result<MerklePath, StateMerkleError> {
    let search_db_key = search_path.as_db_key();
    let mut longest_prefix = MerklePath::root();

    for node_entry in node_entries {
        let (candidate_db_key, _) = node_entry.map_err(CoreDBError::from)?;
        let candidate_path = MerklePath::from_db_key(&candidate_db_key)?;

        // No prefix of `search_path` sorts after it, so the scan ends at the first greater DB key.
        if *candidate_db_key > *search_db_key {
            break;
        }

        if search_path.0.starts_with(&candidate_path.0) {
            // Prefixes arrive in order of length, so this one is longer than the last.
            longest_prefix = candidate_path;
        }
    }

    Ok(longest_prefix)
}

/// Appends the writes of one column family to a write batch. A `None` value deletes the key.
fn append_writes_to_write_batch<K: DBKey, V: CacheItem>(
    batch: &mut WriteBatch,
    cf_handle: &ColumnFamily,
    writes: &[(K, Option<V>)],
) -> Result<(), StateMerkleError> {
    for (key, value) in writes {
        match value {
            Some(value) => batch.put_cf(cf_handle, key.as_db_key(), value.clone().into_db_value()?),
            None => batch.delete_cf(cf_handle, key.as_db_key()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        merkle_path,
        test_utils::{create_branch, open_merkle_db},
        types::{LeafNode, LeafNodeData},
        utils::bits_encode_msb,
    };
    use bitvec::prelude::*;
    use fr_common::{ByteEncodable, Hash32, NodeHash};
    use fr_db::{ColumnFamilyDescriptor, RocksDBOptions};
    use std::error::Error;
    use tempfile::tempdir;

    /// Returns an error created by RocksDB, since `RocksDBError` has no public constructor. Opening a database that does not exist fails without `create_if_missing`.
    fn rocksdb_error() -> Result<RocksDBError, Box<dyn Error>> {
        let temp_dir = tempdir()?;
        let missing_db_path = temp_dir.path().join("missing_db");
        match CoreDB::open(
            missing_db_path,
            RocksDBOptions::default(),
            Vec::<ColumnFamilyDescriptor>::new(),
        ) {
            Err(CoreDBError::RocksDBError(rocksdb_error)) => Ok(rocksdb_error),
            Err(other_error) => Err(other_error.into()),
            Ok(_) => Err("a missing database was opened".into()),
        }
    }

    /// Returns the nodes column entry of a node at `merkle_path`, with an empty value because the search reads keys only.
    fn node_entry(merkle_path: &MerklePath) -> Result<NodesColumnEntryBytes, RocksDBError> {
        Ok((
            merkle_path.as_db_key().into_owned().into_boxed_slice(),
            Box::default(),
        ))
    }

    #[tokio::test]
    async fn test_node_entries() {
        let _temp_dir = tempdir().unwrap();
        let db_path = _temp_dir.path().join("test_merkle_db");
        let merkle_db = open_merkle_db(db_path);
        let merkle_path = merkle_path![0, 0, 1];

        assert_eq!(merkle_db.get_node(&merkle_path).await.unwrap(), None);

        let branch_node = MerkleNode::Branch(
            create_branch(
                &NodeHash::from_slice(&[0xAA; 32]).unwrap(),
                &NodeHash::from_slice(&[0xBB; 32]).unwrap(),
            )
            .unwrap(),
        );
        merkle_db
            .insert_node(&merkle_path, branch_node.clone())
            .await
            .unwrap();
        assert_eq!(
            merkle_db.get_node(&merkle_path).await.unwrap(),
            Some(branch_node)
        );
    }

    #[tokio::test]
    async fn test_leaf_entries() {
        let _temp_dir = tempdir().unwrap();
        let db_path = _temp_dir.path().join("test_merkle_db");
        let merkle_db = open_merkle_db(db_path);
        let state_key = StateKey::from_slice(&[0xCC; 31]).unwrap();
        let state_key_bv = bits_encode_msb(state_key.as_slice());

        let leaf_path = merkle_path![0, 1, 1, 1];
        let leaf_node = LeafNode::new(state_key_bv, LeafNodeData::Regular(Hash32::new([0xDD; 32])));

        assert_eq!(merkle_db.get_leaf(&state_key).await.unwrap(), None);

        merkle_db
            .insert_leaf(&state_key, leaf_path, leaf_node.clone())
            .await
            .unwrap();

        assert_eq!(
            merkle_db.get_leaf(&state_key).await.unwrap(),
            Some(leaf_node)
        );
    }

    #[test]
    fn test_find_longest_prefix_in_node_entries_fails_on_iterator_error(
    ) -> Result<(), Box<dyn Error>> {
        // The search path starts with the bits `1011`.
        let search_path = MerklePath(bits_encode_msb(&[0b1011_0000; 31]));
        let iterator_error = rocksdb_error()?;
        // The iterator fails after the prefixes `1` and `10`, where a longer prefix `101` could follow.
        let node_entries = vec![
            node_entry(&merkle_path![1]),
            node_entry(&merkle_path![1, 0]),
            Err(iterator_error.clone()),
        ];

        let search_result =
            find_longest_prefix_in_node_entries(&search_path, node_entries.into_iter());

        assert!(
            matches!(
                &search_result,
                Err(StateMerkleError::CoreDBError(CoreDBError::RocksDBError(returned_error)))
                    if *returned_error == iterator_error
            ),
            "expected the iterator error, got {search_result:?}"
        );
        Ok(())
    }
}
