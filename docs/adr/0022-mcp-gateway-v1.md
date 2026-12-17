# ADR-0022: MCP Gateway v1

Status: Proposed

## Context

Agentic OS requires a controlled interface through which agents can
discover and invoke approved tools.

The MCP gateway is a separate component from the control-plane IPC
and D-Bus interfaces.

The gateway must ensure that every tool invocation is authorized,
validated, and audited before execution.

## Decision

### 1. Transport

- Use Unix domain sockets for local communication.
- Use a separate socket for each registered task.
- Create and manage task sockets from a trusted daemon-owned runtime directory.
- Do not allow clients to choose or replace socket paths.
- Use JSON-RPC 2.0 message envelopes.
- Frame each message with a 4-byte unsigned big-endian payload length,
  followed by the UTF-8 encoded JSON payload.
- Enforce a maximum payload size of 1 MiB, excluding the 4-byte header.
- Reject zero-length and oversized frames before allocating the payload.
- Treat a clean EOF between frames as connection closure; reject truncated
  headers or payloads.
- Send responses using the same length-prefixed framing.
- Restrict socket permissions to the intended owner.
- Do not trust task identity supplied in request parameters.

This is an internal Unix-socket transport profile. It is not claimed
to be a standard MCP transport.

### 2. Caller identity

- Obtain caller credentials from the operating system.
- Use kernel-provided PID, UID, and GID.
- Associate each socket with a server-side task registration.
- Verify peer credentials against the registered task identity.
- Do not treat a matching UID alone as proof of task identity.
- Never accept caller identity as an authorization claim from JSON.
- Reject connections that cannot be associated with a registered task.

### 3. Protocol operations

#### Protocol compatibility

- Use the MCP 2025-11-25 protocol version for the supported initialization lifecycle and message conventions.
- Advertise the supported protocol version as `2025-11-25`.
- Support only the capabilities and operations explicitly implemented by this gateway.
- Do not claim compatibility with the MCP 2026-07-28 stateless protocol.
- The Unix-socket transport remains an internal Agentic OS transport profile, not a standard MCP transport.

The initial gateway supports:

- initialize
- notifications/initialized
- tools/list
- tools/call

Every request must have a valid JSON-RPC 2.0 envelope.

### 4. Tool registry

- Register tools explicitly.
- Give every tool a unique name.
- Provide a description and JSON Schema input definition.
- Reject duplicate tool registrations.
- Reject unknown tools by default.
- Do not permit arbitrary tool execution.

### 5. Authorization

Before executing a tool:

1. Identify the caller.
2. Resolve the registered task.
3. Look up the requested tool.
4. Check the task's authorization policy.
5. Validate the arguments against the tool input schema.
6. Execute only after all checks succeed.

Authorization failures must not execute the tool.

### 6. Input validation

- Require arguments to match the registered tool schema.
- Reject malformed JSON and invalid parameters.
- Reject unexpected fields when the schema does not allow them.
- Enforce message-size limits.

### 7. Audit logging

Record:

- Timestamp
- Request identifier
- Task identifier
- Caller PID and UID
- Tool name
- Authorization decision
- Execution result

Do not record secrets or sensitive argument values in plaintext.

### 8. Error handling

- Return structured JSON-RPC errors.
- Do not expose internal implementation details.
- Treat unknown tools and unauthorized requests as denied.
- Never execute a request after a failed validation or policy check.

### 9. Testing

Tests must cover:

- Valid initialization
- Tool discovery
- Successful authorized invocation
- Unauthorized invocation
- Unknown tool rejection
- Invalid arguments
- Malformed messages
- Oversized messages
- Audit events for allowed and denied requests

## Proposed: agent socket ownership

Status: proposed, not implemented.

Each agent runs under its own UID, so a socket owned by the gateway's UID
cannot be used by it. Proposed design:

- A privileged helper (agentd-priv in the implementation guide, which does
  not exist in this repository yet) creates each task socket.
- The helper sets the socket owner to the agent's UID and the mode to 0600.
- The socket lives in a directory that other UIDs cannot enter.
- The existing checks stay as a second layer: kernel peer credentials, exact
  match against the task registration, and binding of each socket to its task.
- The gateway never runs as root and does not chown sockets itself.

Open questions: how the helper hands the listening socket to the gateway,
and how the gateway learns the agent's PID, since PID-based identity is not
durable across PID reuse.

## Known limitations

- Socket mode 0600 under the gateway's UID does not let an agent with a
  different UID connect. The proposed fix is in "Proposed: agent socket
  ownership" above and is not implemented. Until then, tests connect as the
  same UID as the gateway.
- Tool execution is abandoned after 60 seconds. This does not undo side
  effects or stop work the tool started elsewhere, and cannot interrupt a
  handler that blocks without yielding.
- Each socket serves at most four connections at once. Reads and writes time
  out after 300 seconds.
- Requests on one connection are handled one at a time.
- JSON-RPC batches are not supported. The type of `params` is not checked
  for every method.
- Connection errors go to stderr, not to structured logs.
- Policy can be loaded from a JSON file (at most 64 KiB; invalid, empty or
  unreadable files are errors). The loader checks content only, not the
  file's owner or permissions, and policy is not reloaded at runtime.

## Consequences

The MCP gateway provides a narrow, auditable tool-execution boundary.

Tool handlers remain separate from transport and authorization logic.

Future tools can be registered without allowing agents unrestricted
access to system resources.

The gateway can evolve independently from the control-plane API.
