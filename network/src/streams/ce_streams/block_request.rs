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
use fr_storage::{node_storage::NodeStorage, server_trait::BlockRequestDirection};

/// Size of an encoded block request, which holds the header hash, the direction byte and the 4-byte maximum block count.
pub const BLOCK_REQUEST_ENCODED_SIZE: usize = HASH_SIZE + 1 + 4;

/// The most blocks that a block response of this node holds.
/// JAMNP-S and the GP set no limit, so the value is FastRoll's own.
pub const MAX_BLOCKS_PER_BLOCK_RESPONSE: u32 = 128;

/// The largest block response message content that this node reads, and the size up to which it adds blocks to a response.
/// JAMNP-S and the GP set no limit, so the value is FastRoll's own.
/// A first block exceeding this limit causes the request to be rejected.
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
    type RespType = Vec<Block>;
    type Storage = NodeStorage;

    /// Decodes the blocks of a response, which are encoded back to back with their count implied by the message size.
    /// Checks the requested count, starting point and direction of the blocks.
    fn decode_response(
        init_args: &Self::InitArgs,
        mut response: &[u8],
    ) -> Result<Self::RespType, NetworkError> {
        let mut blocks = Vec::new();
        let mut expected_hash = init_args.header_hash.clone();
        while !response.is_empty() {
            if blocks.len() == init_args.max_blocks as usize {
                return Err(NetworkError::TooManyBlocksInResponse {
                    max_blocks: init_args.max_blocks,
                });
            }
            let block = Block::decode(&mut response)?;
            let (matching_hash, next_expected_hash) = match init_args.direction {
                BlockRequestDirection::AscendingExclusive => {
                    (block.header.parent_hash().clone(), block.header.hash()?)
                }
                BlockRequestDirection::DescendingInclusive => {
                    (block.header.hash()?, block.header.parent_hash().clone())
                }
            };
            if matching_hash != expected_hash {
                return Err(NetworkError::UnexpectedBlockInResponse {
                    expected_hash,
                    actual_hash: matching_hash,
                });
            }
            expected_hash = next_expected_hash;
            blocks.push(block);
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

    /// Encodes up to `MAX_BLOCKS_PER_BLOCK_RESPONSE` blocks of the best chain.
    async fn process(
        storage: &Self::Storage,
        init_args: Self::InitArgs,
    ) -> Result<Vec<u8>, NetworkError> {
        let max_blocks = init_args.max_blocks.min(MAX_BLOCKS_PER_BLOCK_RESPONSE);
        let headers = storage
            .get_block_headers(&init_args.header_hash, init_args.direction, max_blocks)
            .await?;
        let mut response = Vec::new();
        for header in headers {
            let block = storage.block_with_extrinsics(header).await?;
            if !append_block(&mut response, &block, MAX_BLOCK_RESPONSE_SIZE)? {
                break;
            }
        }
        Ok(response)
    }
}

/// Adds a whole block to the response if it fits. Reports whether it was added.
fn append_block(
    response: &mut Vec<u8>,
    block: &Block,
    max_response_size: usize,
) -> Result<bool, NetworkError> {
    let previous_len = response.len();
    block.encode_to(response)?;
    let size = response.len();
    if size <= max_response_size {
        return Ok(true);
    }
    response.truncate(previous_len);
    if previous_len == 0 {
        return Err(NetworkError::MessageTooLarge {
            size,
            max: max_response_size,
        });
    }
    Ok(false)
}

#[cfg(test)]
mod block_request_codec_tests {
    use super::*;
    use fr_block::types::block::BlockHeader;
    use fr_common::ByteEncodable;
    use std::error::Error;

    fn encode_blocks(blocks: &[Block]) -> Result<Vec<u8>, JamCodecError> {
        let mut response = Vec::new();
        for block in blocks {
            block.encode_to(&mut response)?;
        }
        Ok(response)
    }

    #[test]
    fn test_block_response_size_limit() -> Result<(), Box<dyn Error>> {
        let block = Block::default();
        let encoded_block = block.encode()?;
        let exact_limit = encoded_block.len();
        let mut response = Vec::new();
        assert!(append_block(&mut response, &block, exact_limit)?);
        assert!(!append_block(&mut response, &block, exact_limit)?);
        assert_eq!(response, encoded_block);

        response.clear();
        assert!(matches!(
            append_block(&mut response, &block, exact_limit - 1),
            Err(NetworkError::MessageTooLarge { .. })
        ));
        assert!(response.is_empty());
        Ok(())
    }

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
        let parent = Block::default();
        let child = Block {
            header: BlockHeader::from_parent_hash(parent.header.hash()?),
            ..Block::default()
        };
        let child_hash = child.header.hash()?;
        let blocks = vec![child, parent];
        let response = encode_blocks(&blocks)?;
        let init_args = |max_blocks| BlockRequestInitArgs {
            header_hash: child_hash.clone(),
            direction: BlockRequestDirection::DescendingInclusive,
            max_blocks,
        };

        assert_eq!(
            BlockRequest::decode_response(&init_args(2), &response)?,
            blocks
        );
        let ascending_request = BlockRequestInitArgs {
            header_hash: blocks[1].header.parent_hash().clone(),
            direction: BlockRequestDirection::AscendingExclusive,
            max_blocks: 2,
        };
        let ascending_blocks = vec![blocks[1].clone(), blocks[0].clone()];
        let ascending_response = encode_blocks(&ascending_blocks)?;
        assert_eq!(
            BlockRequest::decode_response(&ascending_request, &ascending_response)?,
            ascending_blocks
        );
        for (request, wrong_direction_response) in [
            (init_args(2), &ascending_response),
            (ascending_request, &response),
        ] {
            assert!(matches!(
                BlockRequest::decode_response(&request, wrong_direction_response),
                Err(NetworkError::UnexpectedBlockInResponse { .. })
            ));
        }

        let broken_chain = encode_blocks(&[blocks[0].clone(), blocks[0].clone()])?;
        assert!(matches!(
            BlockRequest::decode_response(&init_args(2), &broken_chain),
            Err(NetworkError::UnexpectedBlockInResponse { .. })
        ));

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
        let server_endpoint = QuicEndpoint::new(localhost)?;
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

        let client_endpoint = QuicEndpoint::new(localhost)?;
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
