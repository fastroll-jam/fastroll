//! Reads and writes the messages of JAMNP-S streams.
//! A message is the content size as a little-endian `u32`, followed by the content.

use crate::error::NetworkError;
use quinn::{RecvStream, SendStream};

/// Reads one message and returns its content.
/// Rejects a content size above `max_content_size` before allocating for it.
pub(crate) async fn read_message(
    recv_stream: &mut RecvStream,
    max_content_size: usize,
) -> Result<Vec<u8>, NetworkError> {
    let mut content_size_bytes = [0u8; 4];
    recv_stream.read_exact(&mut content_size_bytes).await?;
    let content_size = u32::from_le_bytes(content_size_bytes) as usize;
    if content_size > max_content_size {
        return Err(NetworkError::MessageTooLarge {
            size: content_size,
            max: max_content_size,
        });
    }
    let mut content = vec![0u8; content_size];
    recv_stream.read_exact(&mut content).await?;
    Ok(content)
}

/// Requires the peer to finish its send half with no data after the last message.
pub(crate) async fn expect_finish(recv_stream: &mut RecvStream) -> Result<(), NetworkError> {
    let mut trailing_byte = [0u8; 1];
    match recv_stream.read(&mut trailing_byte).await? {
        None => Ok(()),
        Some(_) => Err(NetworkError::TrailingStreamData),
    }
}

/// Writes one message holding `content`.
pub(crate) async fn write_message(
    send_stream: &mut SendStream,
    content: &[u8],
) -> Result<(), NetworkError> {
    let content_size = u32::try_from(content.len()).map_err(|_| NetworkError::MessageTooLarge {
        size: content.len(),
        max: u32::MAX as usize,
    })?;
    send_stream.write_all(&content_size.to_le_bytes()).await?;
    send_stream.write_all(content).await?;
    Ok(())
}
