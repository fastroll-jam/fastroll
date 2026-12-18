use rocksdb::{
    ColumnFamily, ColumnFamilyDescriptor, DBIterator, IteratorMode, Options, WriteBatch,
    WriteOptions, DB,
};
use std::{path::Path, sync::Arc};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreDBError {
    #[error("Column family not found: {0}")]
    ColumnFamilyNotFound(String),
    #[error("RocksDB error: {0}")]
    RocksDBError(#[from] rocksdb::Error),
    #[error("Tokio join error: {0}")]
    JoinError(#[from] tokio::task::JoinError),
}

/// A single RocksDB handle with multiple column families.
pub struct CoreDB {
    /// RocksDB instance.
    db: Arc<DB>,
}

impl CoreDB {
    /// Opens or creates a RocksDB instance at the given `path` with column families.
    pub fn open<P: AsRef<Path>>(
        path: P,
        opts: Options,
        cf_descriptors: impl IntoIterator<Item = ColumnFamilyDescriptor>,
    ) -> Result<Self, CoreDBError> {
        // Open DB with the CF descriptors
        Ok(Self {
            db: Arc::new(DB::open_cf_descriptors(&opts, path, cf_descriptors)?),
        })
    }

    pub(crate) fn cf_handle(&self, cf_name: &str) -> Result<&ColumnFamily, CoreDBError> {
        self.db
            .cf_handle(cf_name)
            .ok_or(CoreDBError::ColumnFamilyNotFound(cf_name.to_string()))
    }

    pub fn iterator_cf(
        &'_ self,
        cf_name: &str,
        mode: IteratorMode,
    ) -> Result<DBIterator<'_>, CoreDBError> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .ok_or(CoreDBError::ColumnFamilyNotFound(cf_name.to_string()))?;
        Ok(self.db.iterator_cf(cf, mode))
    }

    /// Reads the value of `key` in the column family `cf_name`. Returns `None` only when the key is absent.
    ///
    /// A missing column family and a RocksDB read error fail the read, so that callers never take them for an absent key (e.g. a Merkle node that would drop out of a state commit).
    pub(crate) async fn get_entry(
        &self,
        cf_name: &'static str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, CoreDBError> {
        let db = self.db.clone();
        let key_vec = key.to_vec();
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, CoreDBError> {
            let cf = db
                .cf_handle(cf_name)
                .ok_or(CoreDBError::ColumnFamilyNotFound(cf_name.to_string()))?;
            Ok(db.get_cf(&cf, &key_vec)?)
        })
        .await?
    }

    pub(crate) async fn put_entry(
        &self,
        cf_name: &'static str,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), CoreDBError> {
        let db = self.db.clone();
        let key_vec = key.to_vec();
        let val_vec = val.to_vec();
        tokio::task::spawn_blocking(move || -> Result<(), CoreDBError> {
            let cf = db
                .cf_handle(cf_name)
                .ok_or(CoreDBError::ColumnFamilyNotFound(cf_name.to_string()))?;
            db.put_cf(&cf, &key_vec, val_vec)?;
            Ok(())
        })
        .await?
    }

    pub(crate) async fn delete_entry(
        &self,
        cf_name: &'static str,
        key: &[u8],
    ) -> Result<(), CoreDBError> {
        let db = self.db.clone();
        let key_vec = key.to_vec();
        tokio::task::spawn_blocking(move || -> Result<(), CoreDBError> {
            let cf = db
                .cf_handle(cf_name)
                .ok_or(CoreDBError::ColumnFamilyNotFound(cf_name.to_string()))?;
            db.delete_cf(&cf, key_vec)?;
            Ok(())
        })
        .await?
    }

    #[allow(dead_code)]
    pub(crate) fn push_to_write_batch(
        &self,
        batch: &mut WriteBatch,
        cf_name: &'static str,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), CoreDBError> {
        batch.put_cf(&self.cf_handle(cf_name)?, key, val);
        Ok(())
    }

    /// Commits every write of the `WriteBatch` to the DB in one atomic write.
    /// The batch may hold writes of several column families. RocksDB applies all of them or none, also when the process dies during the write.
    pub async fn commit_write_batch(&self, batch: WriteBatch) -> Result<(), CoreDBError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<(), CoreDBError> {
            let write_opts = WriteOptions::default();
            db.write_opt(batch, &write_opts)?;
            Ok(())
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocksdb::{DBCompressionType, ErrorKind};
    use std::{error::Error, fs};
    use tempfile::tempdir;

    const TEST_CF_NAME: &str = "test_cf";

    /// Opens or creates a DB at `db_path` with the column family `TEST_CF_NAME`, which stores values uncompressed.
    fn open_core_db_with_test_cf(db_path: &Path) -> Result<CoreDB, CoreDBError> {
        let mut db_opts = Options::default();
        db_opts.create_if_missing(true);
        db_opts.create_missing_column_families(true);
        let mut cf_opts = Options::default();
        cf_opts.set_compression_type(DBCompressionType::None);
        CoreDB::open(
            db_path,
            db_opts,
            [ColumnFamilyDescriptor::new(TEST_CF_NAME, cf_opts)],
        )
    }

    /// Flips one octet in the middle of `value` in every table file of the DB at `db_path`, so that a read of the block that holds it fails its checksum.
    fn corrupt_value_in_table_files(db_path: &Path, value: &[u8]) -> Result<(), Box<dyn Error>> {
        let mut corrupted_file_count = 0;
        for dir_entry in fs::read_dir(db_path)? {
            let file_path = dir_entry?.path();
            if file_path
                .extension()
                .is_none_or(|extension| extension != "sst")
            {
                continue;
            }
            let mut file_bytes = fs::read(&file_path)?;
            let Some(value_offset) = file_bytes
                .windows(value.len())
                .position(|window| window == value)
            else {
                continue;
            };
            file_bytes[value_offset + value.len() / 2] ^= 0xFF;
            fs::write(&file_path, file_bytes)?;
            corrupted_file_count += 1;
        }
        if corrupted_file_count == 0 {
            return Err("no table file holds the value".into());
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_get_entry_of_missing_column_family_returns_error() -> Result<(), Box<dyn Error>> {
        let temp_dir = tempdir()?;
        let core_db = open_core_db_with_test_cf(&temp_dir.path().join("test_db"))?;

        let read_result = core_db.get_entry("missing_cf", b"key").await;

        assert!(
            matches!(read_result, Err(CoreDBError::ColumnFamilyNotFound(_))),
            "expected a missing column family error, got {read_result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_get_entry_of_corrupted_table_file_returns_error() -> Result<(), Box<dyn Error>> {
        let temp_dir = tempdir()?;
        let db_path = temp_dir.path().join("test_db");
        let value = vec![0xAB; 1024];
        {
            let core_db = open_core_db_with_test_cf(&db_path)?;
            core_db.put_entry(TEST_CF_NAME, b"key", &value).await?;
            // Moves the value from the memtable to a table file, which the corruption below targets
            core_db.db.flush_cf(core_db.cf_handle(TEST_CF_NAME)?)?;
        }
        corrupt_value_in_table_files(&db_path, &value)?;
        let core_db = open_core_db_with_test_cf(&db_path)?;

        let read_result = core_db.get_entry(TEST_CF_NAME, b"key").await;

        assert!(
            matches!(
                &read_result,
                Err(CoreDBError::RocksDBError(rocksdb_error)) if rocksdb_error.kind() == ErrorKind::Corruption
            ),
            "expected a RocksDB corruption error, got {read_result:?}"
        );
        Ok(())
    }
}
