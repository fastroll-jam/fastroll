//! CE 128 Block Request

use crate::{
    error::NetworkError,
    streams::{
        ce_streams::{CeStream, NodeRole},
        stream_kinds::CeStreamKind,
    },
};
use async_trait::async_trait;
use fr_block::types::block::Block;
use fr_codec::prelude::*;
use fr_common::{BlockHeaderHash, HASH_SIZE};
use fr_storage::{
    node_storage::NodeStorage,
    server_trait::{BlockRequestDirection, NodeServerTrait},
};

/// Size of an encoded block request, which holds the header hash, the direction byte and the 4-byte maximum block count.
pub const BLOCK_REQUEST_ENCODED_SIZE: usize = HASH_SIZE + 1 + 4;

/// The most blocks that a block response of this node holds.
/// JAMNP-S and the GP set no limit, so the value is FastRoll's own.
pub const MAX_BLOCKS_PER_BLOCK_RESPONSE: u32 = 128;

/// The largest block response message content that this node reads, and the size up to which it adds blocks to a response.
/// JAMNP-S and the GP set no limit, so the value is FastRoll's own.
/// A response always holds its first block, even one larger than this.
pub const MAX_BLOCK_RESPONSE_SIZE: usize = 64 * 1024 * 1024;

/// Arguments of a CE 128 block request, sent by the initiator as one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRequestInitArgs {
    pub header_hash: BlockHeaderHash,
    pub direction: BlockRequestDirection,
    /// The most blocks the response may hold, encoded in 4 fixed bytes
    pub max_blocks: u32,
}

impl JamEncode for BlockRequestInitArgs {
    fn size_hint(&self) -> usize {
        BLOCK_REQUEST_ENCODED_SIZE
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.header_hash.encode_to(dest)?;
        self.direction.encode_to(dest)?;
        self.max_blocks.encode_to_fixed(dest, 4)?;
        Ok(())
    }
}

impl JamDecode for BlockRequestInitArgs {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError> {
        Ok(Self {
            header_hash: BlockHeaderHash::decode(input)?,
            direction: BlockRequestDirection::decode(input)?,
            max_blocks: u32::decode_fixed(input, 4)?,
        })
    }
}

/// Protocol of CE 128, by which a node requests a sequence of blocks from another node.
pub struct BlockRequest;

#[async_trait]
impl CeStream for BlockRequest {
    const INITIATOR_ROLE: NodeRole = NodeRole::Node;
    const ACCEPTOR_ROLE: NodeRole = NodeRole::Node;
    const CE_STREAM_KIND: CeStreamKind = CeStreamKind::BlockRequest;
    const MAX_REQUEST_SIZE: usize = BLOCK_REQUEST_ENCODED_SIZE;
    const MAX_RESPONSE_SIZE: usize = MAX_BLOCK_RESPONSE_SIZE;

    type InitArgs = BlockRequestInitArgs;
    type RespArgs = Vec<Block>;
    type RespType = Vec<Block>;
    type Storage = NodeStorage;

    /// Decodes the blocks of a response, which are encoded back to back with their count implied by the message size.
    /// Rejects a response with more blocks than requested.
    fn decode_response(
        init_args: &Self::InitArgs,
        mut response: &[u8],
    ) -> Result<Self::RespType, NetworkError> {
        let mut blocks = Vec::new();
        while !response.is_empty() {
            if blocks.len() == init_args.max_blocks as usize {
                return Err(NetworkError::TooManyBlocksInResponse {
                    max_blocks: init_args.max_blocks,
                });
            }
            blocks.push(Block::decode(&mut response)?);
        }
        Ok(blocks)
    }

    fn decode_request(mut request: &[u8]) -> Result<Self::InitArgs, NetworkError> {
        if request.len() != BLOCK_REQUEST_ENCODED_SIZE {
            return Err(NetworkError::UnexpectedMessageSize {
                size: request.len(),
                expected: BLOCK_REQUEST_ENCODED_SIZE,
            });
        }
        Ok(BlockRequestInitArgs::decode(&mut request)?)
    }

    /// Gets the requested blocks of the best chain, at most `MAX_BLOCKS_PER_BLOCK_RESPONSE` of them.
    async fn process(
        storage: &Self::Storage,
        init_args: Self::InitArgs,
    ) -> Result<Self::RespArgs, NetworkError> {
        let max_blocks = init_args.max_blocks.min(MAX_BLOCKS_PER_BLOCK_RESPONSE);
        Ok(storage
            .get_blocks(&init_args.header_hash, init_args.direction, max_blocks)
            .await?)
    }

    /// Encodes the blocks back to back.
    /// Leaves out the blocks from the first one that would make the response larger than `MAX_BLOCK_RESPONSE_SIZE`.
    fn encode_response_args(blocks: Self::RespArgs) -> Result<Vec<u8>, NetworkError> {
        let mut response = Vec::new();
        for block in &blocks {
            let response_size_before_block = response.len();
            block.encode_to(&mut response)?;
            // The first block is always sent
            if response_size_before_block > 0 && response.len() > MAX_BLOCK_RESPONSE_SIZE {
                response.truncate(response_size_before_block);
                break;
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod block_request_codec_tests {
    use super::*;
    use fr_common::ByteEncodable;
    use std::error::Error;

    #[test]
    fn test_block_request_init_args_codec() -> Result<(), Box<dyn Error>> {
        let init_args = BlockRequestInitArgs {
            header_hash: BlockHeaderHash::from_slice(&[0xAA; 32])?,
            direction: BlockRequestDirection::AscendingExclusive,
            max_blocks: 0x0102_0304,
        };
        // The header hash, the direction byte 0 and `max_blocks` in 4 little-endian bytes
        let mut expected_request = vec![0xAA; 32];
        expected_request.push(0);
        expected_request.extend_from_slice(&[0x04, 0x03, 0x02, 0x01]);

        let request = init_args.encode()?;
        assert_eq!(request, expected_request);
        assert_eq!(BlockRequest::decode_request(&request)?, init_args);

        // Neither ascending nor descending
        let mut request_with_direction_2 = request;
        request_with_direction_2[HASH_SIZE] = 2;
        assert!(matches!(
            BlockRequest::decode_request(&request_with_direction_2),
            Err(NetworkError::JamCodecError(_))
        ));
        Ok(())
    }

    #[test]
    fn test_block_response_decoding() -> Result<(), Box<dyn Error>> {
        let blocks = vec![Block::default(), Block::default()];
        let response = BlockRequest::encode_response_args(blocks.clone())?;
        let init_args = |max_blocks| BlockRequestInitArgs {
            header_hash: BlockHeaderHash::default(),
            direction: BlockRequestDirection::DescendingInclusive,
            max_blocks,
        };

        assert_eq!(
            BlockRequest::decode_response(&init_args(2), &response)?,
            blocks
        );
        // More blocks than requested
        assert!(matches!(
            BlockRequest::decode_response(&init_args(1), &response),
            Err(NetworkError::TooManyBlocksInResponse { .. })
        ));
        // A truncated last block
        assert!(matches!(
            BlockRequest::decode_response(&init_args(2), &response[..response.len() - 1]),
            Err(NetworkError::JamCodecError(_))
        ));
        Ok(())
    }
}

#[cfg(test)]
mod block_request_loopback_tests {
    use super::*;
    use crate::{
        endpoint::QuicEndpoint, manager::NetworkManager, peers::AllValidatorPeers,
        streams::ce_streams::responder::CE_STREAM_REJECTED_ERROR_CODE,
    };
    use fr_common::ByteEncodable;
    use fr_crypto::types::Ed25519PubKey;
    use fr_storage::test_utils::{header_hashes_of, linear_chain_storage};
    use quinn::{ReadError, ReadToEndError};
    use std::{
        error::Error,
        net::{Ipv6Addr, SocketAddr, SocketAddrV6},
        sync::Arc,
    };
    use tokio::sync::mpsc;

    /// Connects to a new endpoint that serves the streams of its connection by `NetworkManager::accept_streams`.
    /// Returns the client endpoint, which must outlive the connection.
    async fn connect_to_block_server(
        storage: NodeStorage,
    ) -> Result<(QuicEndpoint, quinn::Connection), Box<dyn Error>> {
        let localhost = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        let server_endpoint = QuicEndpoint::new(localhost);
        let SocketAddr::V6(server_addr) = server_endpoint.local_addr()? else {
            return Err("The server endpoint has no IPv6 address".into());
        };
        let storage = Arc::new(storage);
        tokio::spawn(async move {
            let Some(incoming) = server_endpoint.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let SocketAddr::V6(client_addr) = conn.remote_address() else {
                return;
            };
            // Only UP streams use the block import channel and the validator peers
            let (block_import_mpsc_sender, _block_import_mpsc_recv) = mpsc::channel(1);
            NetworkManager::accept_streams(
                conn,
                client_addr,
                block_import_mpsc_sender,
                Arc::new(AllValidatorPeers::default()),
                storage,
            )
            .await;
        });

        let client_endpoint = QuicEndpoint::new(localhost);
        let conn = client_endpoint
            .connect(server_addr, &Ed25519PubKey::default())
            .await?;
        Ok((client_endpoint, conn))
    }

    /// Sends the stream kind byte and `raw_bytes` on a new stream, then FIN, and reads the response stream to its end.
    async fn send_raw_stream(
        conn: &quinn::Connection,
        stream_kind_byte: u8,
        raw_bytes: &[u8],
    ) -> Result<Result<Vec<u8>, ReadToEndError>, Box<dyn Error>> {
        let (mut send_stream, mut recv_stream) = conn.open_bi().await?;
        let mut stream_bytes = vec![stream_kind_byte];
        stream_bytes.extend_from_slice(raw_bytes);
        send_stream.write_all(&stream_bytes).await?;
        send_stream.finish()?;
        Ok(recv_stream.read_to_end(MAX_BLOCK_RESPONSE_SIZE).await)
    }

    /// Checks whether the acceptor reset the stream with the rejection error code.
    fn is_rejected(read_result: &Result<Vec<u8>, ReadToEndError>) -> bool {
        matches!(
            read_result,
            Err(ReadToEndError::Read(ReadError::Reset(error_code)))
                if *error_code == CE_STREAM_REJECTED_ERROR_CODE
        )
    }

    /// Builds a message whose size prefix is `content_size`, which may differ from the size of `content`.
    fn message_with_size_prefix(content_size: u32, content: &[u8]) -> Vec<u8> {
        let mut message = content_size.to_le_bytes().to_vec();
        message.extend_from_slice(content);
        message
    }

    #[tokio::test]
    async fn test_block_request_serves_both_directions() -> Result<(), Box<dyn Error>> {
        // A chain longer than one response
        let (_temp_dir, storage, header_hashes) =
            linear_chain_storage(MAX_BLOCKS_PER_BLOCK_RESPONSE + 2).await?;
        let (_client_endpoint, conn) = connect_to_block_server(storage).await?;
        let request_blocks = |header_hash: &BlockHeaderHash, direction, max_blocks| {
            BlockRequest::request(
                conn.clone(),
                BlockRequestInitArgs {
                    header_hash: header_hash.clone(),
                    direction,
                    max_blocks,
                },
            )
        };
        let best_block_index = header_hashes.len() - 1;
        let max_blocks_per_response = MAX_BLOCKS_PER_BLOCK_RESPONSE as usize;

        let blocks = request_blocks(
            &header_hashes[0],
            BlockRequestDirection::AscendingExclusive,
            3,
        )
        .await?;
        assert_eq!(header_hashes_of(&blocks)?, header_hashes[1..=3]);

        let blocks = request_blocks(
            &header_hashes[best_block_index],
            BlockRequestDirection::DescendingInclusive,
            2,
        )
        .await?;
        let expected_hashes: Vec<_> = header_hashes[best_block_index - 1..=best_block_index]
            .iter()
            .rev()
            .cloned()
            .collect();
        assert_eq!(header_hashes_of(&blocks)?, expected_hashes);

        // The best block has no child, so the response is one empty message
        let blocks = request_blocks(
            &header_hashes[best_block_index],
            BlockRequestDirection::AscendingExclusive,
            10,
        )
        .await?;
        assert!(blocks.is_empty());

        // The server caps `max_blocks`
        let blocks = request_blocks(
            &header_hashes[0],
            BlockRequestDirection::AscendingExclusive,
            u32::MAX,
        )
        .await?;
        assert_eq!(
            header_hashes_of(&blocks)?,
            header_hashes[1..=max_blocks_per_response]
        );

        let blocks = request_blocks(
            &header_hashes[best_block_index],
            BlockRequestDirection::DescendingInclusive,
            u32::MAX,
        )
        .await?;
        let expected_hashes: Vec<_> = header_hashes
            [best_block_index + 1 - max_blocks_per_response..=best_block_index]
            .iter()
            .rev()
            .cloned()
            .collect();
        assert_eq!(header_hashes_of(&blocks)?, expected_hashes);
        Ok(())
    }

    #[tokio::test]
    async fn test_block_request_resets_malformed_or_unknown_requests() -> Result<(), Box<dyn Error>>
    {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(4).await?;
        let (_client_endpoint, conn) = connect_to_block_server(storage).await?;

        let valid_init_args = BlockRequestInitArgs {
            header_hash: header_hashes[0].clone(),
            direction: BlockRequestDirection::AscendingExclusive,
            max_blocks: 1,
        };
        let valid_request = valid_init_args.encode()?;
        let request_size = BLOCK_REQUEST_ENCODED_SIZE as u32;
        let mut request_with_direction_2 = valid_request.clone();
        request_with_direction_2[HASH_SIZE] = 2;
        let unknown_block_request = BlockRequestInitArgs {
            header_hash: BlockHeaderHash::from_slice(&[0xAA; 32])?,
            ..valid_init_args.clone()
        }
        .encode()?;
        let mut request_with_trailing_byte = message_with_size_prefix(request_size, &valid_request);
        request_with_trailing_byte.push(0);

        let raw_requests = [
            (
                "size prefix below 37",
                message_with_size_prefix(
                    request_size - 1,
                    &valid_request[..BLOCK_REQUEST_ENCODED_SIZE - 1],
                ),
            ),
            (
                "size prefix of u32::MAX",
                message_with_size_prefix(u32::MAX, &[]),
            ),
            (
                "truncated content",
                message_with_size_prefix(request_size, &valid_request[..10]),
            ),
            (
                "direction byte 2",
                message_with_size_prefix(request_size, &request_with_direction_2),
            ),
            (
                "trailing byte after the message",
                request_with_trailing_byte,
            ),
            (
                "unknown block",
                message_with_size_prefix(request_size, &unknown_block_request),
            ),
        ];
        for (case, raw_request) in raw_requests {
            let read_result =
                send_raw_stream(&conn, CeStreamKind::BlockRequest as u8, &raw_request).await?;
            assert!(is_rejected(&read_result), "{case}: {read_result:?}");
        }

        // The connection still serves a valid request
        let blocks = BlockRequest::request(conn.clone(), valid_init_args).await?;
        assert_eq!(header_hashes_of(&blocks)?, header_hashes[1..=1]);
        Ok(())
    }

    #[tokio::test]
    async fn test_unsupported_stream_kinds_are_reset() -> Result<(), Box<dyn Error>> {
        let (_temp_dir, storage, header_hashes) = linear_chain_storage(2).await?;
        let (_client_endpoint, conn) = connect_to_block_server(storage).await?;

        // CE 129 is a kind this node does not serve, and 130 is no stream kind
        for stream_kind_byte in [CeStreamKind::StateRequest as u8, 130] {
            let read_result = send_raw_stream(&conn, stream_kind_byte, &[]).await?;
            assert!(
                is_rejected(&read_result),
                "stream kind {stream_kind_byte}: {read_result:?}"
            );
        }

        // The connection still serves a block request
        let init_args = BlockRequestInitArgs {
            header_hash: header_hashes[0].clone(),
            direction: BlockRequestDirection::AscendingExclusive,
            max_blocks: 1,
        };
        let blocks = BlockRequest::request(conn.clone(), init_args).await?;
        assert_eq!(header_hashes_of(&blocks)?, header_hashes[1..=1]);
        Ok(())
    }
}
