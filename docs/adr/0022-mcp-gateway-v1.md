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
- Enforce a maximum message size of 1 MiB.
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
- Enforce message-size and execution limits.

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

## Consequences

The MCP gateway provides a narrow, auditable tool-execution boundary.

Tool handlers remain separate from transport and authorization logic.

Future tools can be registered without allowing agents unrestricted
access to system resources.

The gateway can evolve independently from the control-plane API.
