use crate::{
    error::NetworkError,
    streams::{
        ce_streams::{block_request::BlockRequest, CeStream},
        stream_kinds::CeStreamKind,
    },
};
use fr_storage::node_storage::{NodeStorage, NodeStorageError};
use quinn::{RecvStream, SendStream, VarInt};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

/// The time a peer has to send its request message and finish its send half, once the acceptor reads the stream kind byte.
const CE_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Application error code with which the acceptor resets and stops a stream to reject the request.
/// JAMNP-S defines no error codes, so the value carries no meaning.
pub(crate) const CE_STREAM_REJECTED_ERROR_CODE: VarInt = VarInt::from_u32(0);

pub struct CeStreamResponder;
impl CeStreamResponder {
    /// Serves a CE stream that a peer opened, once its stream kind byte is read.
    pub async fn run(
        stream_kind: CeStreamKind,
        mut send_stream: SendStream,
        mut recv_stream: RecvStream,
        node_storage: Arc<NodeStorage>,
    ) {
        match stream_kind {
            CeStreamKind::BlockRequest => {
                Self::serve::<BlockRequest>(&mut send_stream, &mut recv_stream, &node_storage).await
            }
            _ => {
                tracing::debug!(
                    "[{stream_kind}] Rejecting a stream of a kind this node does not serve"
                );
                reject_stream(&mut send_stream, &mut recv_stream);
            }
        }
    }

    /// Reads a request, then processes it and sends the response.
    /// Rejects the request by resetting the stream on any failure, without closing the connection.
    async fn serve<T: CeStream + Send>(
        send_stream: &mut SendStream,
        recv_stream: &mut RecvStream,
        storage: &T::Storage,
    ) {
        let init_args = match timeout(CE_REQUEST_READ_TIMEOUT, T::read_request(recv_stream))
            .await
            .unwrap_or(Err(NetworkError::CeRequestTimeout))
        {
            Ok(init_args) => init_args,
            Err(e) => {
                tracing::debug!("[{}] Rejecting a request: {e}", T::CE_STREAM_KIND);
                reject_stream(send_stream, recv_stream);
                return;
            }
        };

        if let Err(e) = T::process_and_respond(send_stream, storage, init_args).await {
            if is_caused_by_peer(&e) {
                tracing::debug!("[{}] Rejecting a request: {e}", T::CE_STREAM_KIND);
            } else {
                tracing::error!("[{}] Failed to serve a request: {e}", T::CE_STREAM_KIND);
            }
            reject_stream(send_stream, recv_stream);
        }
    }
}

/// Checks whether a failure to process a request and respond comes from the peer, e.g. a request for an unknown block or a stopped stream.
fn is_caused_by_peer(error: &NetworkError) -> bool {
    matches!(
        error,
        NetworkError::NodeStorageError(
            NodeStorageError::HeaderNotFoundFromDB(_) | NodeStorageError::BlockNotInBestChain(_)
        ) | NetworkError::WriteError(_)
    )
}

/// Resets the send half and stops the receive half of a stream, which the peer reads as the rejection of its request.
pub(crate) fn reject_stream(send_stream: &mut SendStream, recv_stream: &mut RecvStream) {
    // A half that is already closed needs no reset or stop, so the errors are ignored
    let _ = send_stream.reset(CE_STREAM_REJECTED_ERROR_CODE);
    let _ = recv_stream.stop(CE_STREAM_REJECTED_ERROR_CODE);
}
