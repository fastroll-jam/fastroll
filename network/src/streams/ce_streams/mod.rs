use crate::{
    error::NetworkError,
    streams::{
        message::{expect_finish, read_message, write_message},
        stream_kinds::CeStreamKind,
    },
};
use async_trait::async_trait;
use fr_codec::prelude::*;
use fr_storage::server_trait::NodeServerTrait;
use std::fmt::Debug;

pub mod block_request;
pub mod responder;

pub enum NodeRole {
    Node,
    Builder,
    Validator,
    Guarantor,
    Assurer,
    Auditor,
}

/// Protocol of a CE stream kind with one request message and one response message, each followed by FIN.
#[async_trait]
pub trait CeStream {
    const INITIATOR_ROLE: NodeRole;
    const ACCEPTOR_ROLE: NodeRole;
    const CE_STREAM_KIND: CeStreamKind;
    /// The largest request message content that the acceptor reads.
    const MAX_REQUEST_SIZE: usize;
    /// The largest response message content that the initiator reads.
    const MAX_RESPONSE_SIZE: usize;

    type InitArgs: JamEncode + Send;
    type RespArgs: Send;
    type RespType: Debug;
    type Storage: NodeServerTrait + Sync;

    /// Sends a request on a new stream and returns the decoded response.
    async fn request(
        conn: quinn::Connection,
        init_args: Self::InitArgs,
    ) -> Result<Self::RespType, NetworkError> {
        let (mut send_stream, mut recv_stream) = conn.open_bi().await?;
        // Send a single-byte stream kind identifier to the peer so that it can accept the stream.
        send_stream.write_all(&[Self::CE_STREAM_KIND as u8]).await?;
        write_message(&mut send_stream, &init_args.encode()?).await?;
        send_stream.finish()?;
        tracing::debug!("[{}] Sent CE stream request", Self::CE_STREAM_KIND);

        let response = read_message(&mut recv_stream, Self::MAX_RESPONSE_SIZE).await?;
        expect_finish(&mut recv_stream).await?;
        tracing::debug!("[{}] Received response", Self::CE_STREAM_KIND);
        Self::decode_response(&init_args, &response)
    }

    /// Decodes the response message to the request `init_args`.
    fn decode_response(
        init_args: &Self::InitArgs,
        response: &[u8],
    ) -> Result<Self::RespType, NetworkError>;

    /// Reads the request message and the FIN after it, then decodes the request.
    async fn read_request(
        recv_stream: &mut quinn::RecvStream,
    ) -> Result<Self::InitArgs, NetworkError> {
        let request = read_message(recv_stream, Self::MAX_REQUEST_SIZE).await?;
        expect_finish(recv_stream).await?;
        Self::decode_request(&request)
    }

    /// Decodes a request message, rejecting any content but one well-formed request.
    fn decode_request(request: &[u8]) -> Result<Self::InitArgs, NetworkError>;

    /// Processes a request and sends the response as one message, then FIN.
    async fn process_and_respond(
        send_stream: &mut quinn::SendStream,
        storage: &Self::Storage,
        init_args: Self::InitArgs,
    ) -> Result<(), NetworkError> {
        let resp_args = Self::process(storage, init_args).await?;
        let response = Self::encode_response_args(resp_args)?;
        write_message(send_stream, &response).await?;
        send_stream.finish()?;
        Ok(())
    }

    /// Processes a request into the arguments of its response.
    async fn process(
        storage: &Self::Storage,
        init_args: Self::InitArgs,
    ) -> Result<Self::RespArgs, NetworkError>;

    /// Encodes the arguments of a response into the response message content.
    fn encode_response_args(args: Self::RespArgs) -> Result<Vec<u8>, NetworkError>;
}
