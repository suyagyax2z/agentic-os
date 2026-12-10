//! Bounded length-prefixed framing for the MCP Unix-socket transport.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum JSON payload size: 1 MiB, excluding the frame header.
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Errors encountered while reading or writing a frame.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    EmptyFrame,
    FrameTooLarge { size: usize, maximum: usize },
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Read one frame.
///
/// Returns `Ok(None)` only when EOF occurs before any header byte.
/// A truncated header or payload is an error.
pub async fn read_frame<R>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; 4];

    let first = reader.read(&mut header[..1]).await?;

    if first == 0 {
        return Ok(None);
    }

    reader.read_exact(&mut header[1..]).await?;

    let size = u32::from_be_bytes(header) as usize;

    if size == 0 {
        return Err(FrameError::EmptyFrame);
    }

    if size > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge {
            size,
            maximum: MAX_FRAME_SIZE,
        });
    }

    let mut payload = vec![0_u8; size];
    reader.read_exact(&mut payload).await?;

    Ok(Some(payload))
}

/// Write one length-prefixed frame.
pub async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }

    if payload.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            maximum: MAX_FRAME_SIZE,
        });
    }

    let size = u32::try_from(payload.len()).map_err(|_| FrameError::FrameTooLarge {
        size: payload.len(),
        maximum: MAX_FRAME_SIZE,
    })?;

    writer.write_all(&size.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn reads_and_writes_a_frame() {
        let (mut left, mut right) = duplex(128);

        write_frame(&mut left, br#"{"jsonrpc":"2.0"}"#)
            .await
            .unwrap();

        let payload = read_frame(&mut right).await.unwrap().unwrap();

        assert_eq!(payload, br#"{"jsonrpc":"2.0"}"#);
    }

    #[tokio::test]
    async fn clean_eof_between_frames_returns_none() {
        let (writer, mut reader) = duplex(16);
        drop(writer);

        assert!(read_frame(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_zero_length_frame() {
        let (mut writer, mut reader) = duplex(16);

        writer.write_all(&0_u32.to_be_bytes()).await.unwrap();

        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::EmptyFrame)
        ));
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_payload_read() {
        let (mut writer, mut reader) = duplex(16);

        let oversized = (MAX_FRAME_SIZE as u32 + 1).to_be_bytes();
        writer.write_all(&oversized).await.unwrap();

        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn rejects_truncated_header() {
        let (mut writer, mut reader) = duplex(16);

        writer.write_all(&[0, 0]).await.unwrap();
        drop(writer);

        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn rejects_truncated_payload() {
        let (mut writer, mut reader) = duplex(16);

        writer.write_all(&5_u32.to_be_bytes()).await.unwrap();
        writer.write_all(b"abc").await.unwrap();
        drop(writer);

        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::Io(error))
                if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn rejects_empty_write() {
        let (mut writer, _reader) = duplex(16);

        assert!(matches!(
            write_frame(&mut writer, b"").await,
            Err(FrameError::EmptyFrame)
        ));
    }

    #[tokio::test]
    async fn rejects_oversized_write() {
        let (mut writer, _reader) = duplex(16);
        let payload = vec![0_u8; MAX_FRAME_SIZE + 1];

        assert!(matches!(
            write_frame(&mut writer, &payload).await,
            Err(FrameError::FrameTooLarge { .. })
        ));
    }
}
