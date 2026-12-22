use fr_block::types::block::BlockHeaderError;
use fr_codec::JamCodecError;
use fr_common::BlockHeaderHash;
use fr_crypto::error::CryptoError;
use fr_storage::node_storage::NodeStorageError;
use quinn::{
    ClosedStream, ConnectError, ConnectionError, ReadError, ReadExactError, ReadToEndError,
    WriteError,
};
use thiserror::Error;
use tokio::{sync::mpsc::error::SendError, task::JoinError};

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Failed to bind QUIC endpoint: {0}")]
    BindEndpoint(#[from] std::io::Error),
    #[error("JamCodecError: {0}")]
    JamCodecError(#[from] JamCodecError),
    #[error("CryptoError: {0}")]
    CryptoError(#[from] CryptoError),
    #[error("BlockHeaderError: {0}")]
    BlockHeaderError(#[from] BlockHeaderError),
    #[error("NodeStorageError: {0}")]
    NodeStorageError(#[from] NodeStorageError),
    #[error("quinn ConnectError: {0}")]
    ConnectError(#[from] ConnectError),
    #[error("quinn ConnectionError: {0}")]
    ConnectionError(#[from] ConnectionError),
    #[error("quinn ClosedStream: {0}")]
    ClosedStream(#[from] ClosedStream),
    #[error("quinn WriteError: {0}")]
    WriteError(#[from] WriteError),
    #[error("quinn ReadError: {0}")]
    ReadError(#[from] ReadError),
    #[error("quinn ReadToEndError: {0}")]
    ReadToEndError(#[from] ReadToEndError),
    #[error("quinn ReadExactError: {0}")]
    ReadExactError(#[from] ReadExactError),
    #[error("tokio JoinError: {0}")]
    JoinError(#[from] JoinError),
    #[error("tokio SendError<Vec<u8>>: {0}")]
    SendError(#[from] SendError<Vec<u8>>),
    #[error("Invalid local address")]
    InvalidLocalAddr,
    #[error("Invalid peer address format: should be SocketAddrV6")]
    InvalidPeerAddrFormat,
    #[error("Invalid stream kind value: {0}")]
    InvalidStreamKind(u8),
    #[error("Invalid UP stream kind value: {0}")]
    InvalidUpStreamKind(u8),
    #[error("Invalid CE stream kind value: {0}")]
    InvalidCeStreamKind(u8),
    #[error("The socket address is not a known validator peer")]
    PeerSocketAddrNotFound,
    #[error("A connection with the peer is not yet established")]
    PeerConnectionNotFound,
    #[error("Message content size {size} exceeds the limit {max}")]
    MessageTooLarge { size: usize, max: usize },
    #[error("Message content size {size} differs from the expected size {expected}")]
    UnexpectedMessageSize { size: usize, expected: usize },
    #[error("The peer sent data after the last message instead of finishing the stream")]
    TrailingStreamData,
    #[error("The peer did not send its CE request and finish the stream in time")]
    CeRequestTimeout,
    #[error("The block response holds no block")]
    EmptyBlockResponse,
    #[error("The block response holds more blocks than the {max_blocks} requested")]
    TooManyBlocksInResponse { max_blocks: u32 },
    #[error("The block response references {actual_hash} where {expected_hash} was expected")]
    UnexpectedBlockInResponse {
        expected_hash: BlockHeaderHash,
        actual_hash: BlockHeaderHash,
    },
}
