use agent_ipc::*;
use clap::{Parser, Subcommand};
use std::process::ExitCode;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(name = "agentctl", version)]
struct Cli {
    /// Machine-readable output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show daemon version, API versions and your UID as agentd sees it
    Ping,
}

const EXIT_UNAVAILABLE: u8 = 3;
const EXIT_ERROR: u8 = 1;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let path = std::env::var("AGENTD_SOCKET").unwrap_or(DEFAULT_SOCKET.into());
    let stream = match UnixStream::connect(&path).await {
        Ok(s) => s,
        Err(_) => {
            eprintln!("Cannot connect to agentd at {path}: is the daemon running?");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    match run(cli, stream).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

async fn run(cli: Cli, stream: UnixStream) -> anyhow::Result<()> {
    let method = match cli.cmd {
        Cmd::Ping => "org.agenticos.agentd.v1.Ping",
    };
    let (rd, mut wr) = stream.into_split();
    let mut msg = serde_json::to_vec(&Call {
        method: method.into(),
        parameters: serde_json::json!({}),
    })?;
    msg.push(0);
    wr.write_all(&msg).await?;

    let mut buf = Vec::new();
    BufReader::new(rd).read_until(0, &mut buf).await?;
    buf.pop();
    let reply: Reply = serde_json::from_slice(&buf)?;
    if let Some(err) = reply.error {
        anyhow::bail!("daemon returned {err}");
    }
    let p = reply.parameters.unwrap_or_default();
    if cli.json {
        println!("{p}");
    } else {
        println!("daemon version : {}", p["daemon_version"]);
        println!("API versions   : {}", p["api_versions"]);
        println!("your UID       : {}", p["caller_uid"]);
    }
    Ok(())
}
