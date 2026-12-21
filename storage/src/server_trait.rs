use crate::node_storage::NodeStorageError;
use async_trait::async_trait;
use fr_block::types::block::Block;
use fr_codec::prelude::*;
use fr_common::BlockHeaderHash;

/// Trait of node data server that specifies APIs required by the networking protocol.
#[async_trait]
pub trait NodeServerTrait {
    /// Gets up to `max_blocks` blocks of the best chain for a CE 128 block request.
    /// Ascending exclusive starts at the child of `header_hash`. Descending inclusive starts at `header_hash` and continues with its ancestors.
    /// FastRoll has no finality yet, so the best chain stands for the blocks that can be finalized.
    async fn get_blocks(
        &self,
        header_hash: &BlockHeaderHash,
        direction: BlockRequestDirection,
        max_blocks: u32,
    ) -> Result<Vec<Block>, NodeStorageError>;
}

/// Direction of a CE 128 block request, encoded as one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockRequestDirection {
    /// Starts at a child of the given block, then a grandchild, and so on.
    AscendingExclusive = 0,
    /// Starts at the given block, then its parent, and so on.
    DescendingInclusive = 1,
}

impl JamEncode for BlockRequestDirection {
    fn size_hint(&self) -> usize {
        1
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        dest.write(&[*self as u8]);
        Ok(())
    }
}

impl JamDecode for BlockRequestDirection {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError> {
        match input.read_byte()? {
            0 => Ok(Self::AscendingExclusive),
            1 => Ok(Self::DescendingInclusive),
            byte => Err(JamCodecError::InputError(format!(
                "Invalid block request direction byte {byte}"
            ))),
        }
    }
}
