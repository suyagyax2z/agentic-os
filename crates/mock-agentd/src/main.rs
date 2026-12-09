use agent_ipc::*;
use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::var("AGENTD_SOCKET").unwrap_or(DEFAULT_SOCKET.into());
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    eprintln!("mock agentd listening on {path}");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = handle(stream).await {
                eprintln!("connection error: {e}");
            }
        });
    }
}

async fn handle(stream: UnixStream) -> Result<()> {
    // Identity comes from the kernel, never from the message.
    let uid = stream.peer_cred()?.uid();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd.take(MAX_MESSAGE as u64 + 1));
    let mut buf = Vec::new();
    loop {
        buf.clear();
        reader.get_mut().set_limit(MAX_MESSAGE as u64 + 1);
        let n = reader.read_until(0, &mut buf).await?;
        if n == 0 {
            return Ok(()); // client closed
        }
        let reply = if buf.last() != Some(&0) {
            Reply::err(ERR_INVALID) // too large or truncated
        } else {
            buf.pop();
            match serde_json::from_slice::<Call>(&buf) {
                Ok(c) if c.method == "org.agenticos.agentd.v1.Ping" => ping_reply(uid),
                Ok(_) => Reply::err(ERR_UNKNOWN_METHOD), // deny by default
                Err(_) => Reply::err(ERR_INVALID),
            }
        };
        let mut out = serde_json::to_vec(&reply)?;
        out.push(0);
        wr.write_all(&out).await?;
    }
}
