//! End-to-end demo: gateway server and client in one process, over a real
//! Unix socket. Same-UID only; see ADR-0022 for the agent-UID limitation.

use std::fs::{self, File};

use mcp_gateway::audit::JsonlAuditSink;
use mcp_gateway::executor::{ToolExecutor, ToolFuture};
use mcp_gateway::frame::{read_frame, write_frame};
use mcp_gateway::gate::ToolCallGate;
use mcp_gateway::policy::PolicyEngine;
use mcp_gateway::registry::ToolRegistry;
use mcp_gateway::server::GatewayServer;
use mcp_gateway::socket::SocketDirectory;
use mcp_gateway::task::{TaskRegistration, TaskRegistry};
use serde_json::{Value, json};
use tokio::net::UnixStream;

struct DemoExecutor;

impl ToolExecutor for DemoExecutor {
    fn execute<'a>(&'a self, _tool_name: &'a str, arguments: Value) -> ToolFuture<'a> {
        let city = arguments["city"].as_str().unwrap_or("unknown").to_owned();
        Box::pin(async move { Ok(json!({ "city": city, "forecast": "sunny" })) })
    }
}

async fn call(stream: &mut UnixStream, request: Value) -> Value {
    write_frame(stream, request.to_string().as_bytes())
        .await
        .expect("write");
    let payload = read_frame(stream).await.expect("read").expect("response");
    serde_json::from_slice(&payload).expect("json")
}

#[tokio::main]
async fn main() {
    let pid = std::process::id();
    let dir_path = std::env::temp_dir().join(format!("mcp-demo-{pid}"));
    let audit_path = std::env::temp_dir().join(format!("mcp-demo-{pid}.audit.jsonl"));

    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

    let mut tasks = TaskRegistry::new();
    tasks
        .register(TaskRegistration::new("demo-task", pid, uid, gid).unwrap())
        .unwrap();

    let mut tools = ToolRegistry::new();
    tools
        .register(
            "weather",
            "Get weather information.",
            json!({
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"],
                "additionalProperties": false
            }),
        )
        .unwrap();
    let policy_path = std::env::temp_dir().join(format!("mcp-demo-{pid}.policy.json"));
    fs::write(
        &policy_path,
        r#"{"permissions":[{"task_id":"demo-task","tool_name":"weather"}]}"#,
    )
    .unwrap();
    let policy = PolicyEngine::from_file(&policy_path).expect("policy file must load");
    let gate = ToolCallGate::new(tools, policy);
    let sink = JsonlAuditSink::new(File::create(&audit_path).unwrap());

    let directory = SocketDirectory::create(&dir_path).unwrap();
    let socket = directory.bind_task_socket("demo-task").unwrap();
    println!("socket: {}", socket.path().display());

    let server = GatewayServer::new(&tasks, &gate, &sink, &DemoExecutor);

    let client = async {
        let mut stream = UnixStream::connect(socket.path()).await.unwrap();

        let init = call(
            &mut stream,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"demo","version":"1"}}}),
        )
        .await;
        println!("\ninitialize -> {init}");

        write_frame(
            &mut stream,
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await
        .unwrap();

        let list = call(
            &mut stream,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await;
        println!("\ntools/list -> {list}");

        let ok = call(
            &mut stream,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
                "name":"weather","arguments":{"city":"Panauti"}}}),
        )
        .await;
        println!("\nallowed call -> {ok}");

        let denied = call(
            &mut stream,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
                "name":"delete_everything","arguments":{}}}),
        )
        .await;
        println!("\nunknown tool -> {denied}");
    };

    tokio::select! {
        _ = server.serve_socket(&socket) => panic!("server stopped"),
        _ = client => {}
    }

    println!("\n--- audit log ({}) ---", audit_path.display());
    print!("{}", fs::read_to_string(&audit_path).unwrap());

    drop(socket);
    let _ = fs::remove_dir(&dir_path);
    let _ = fs::remove_file(&audit_path);
    let _ = fs::remove_file(&policy_path);
}
