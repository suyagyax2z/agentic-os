# ADR-0021: Control-plane API v1 (Ping)

Status: Proposed

Context: agentctl, the shell extension and internal services need a
stable way to talk to agentd. Person C builds clients against a mock
daemon while Person B builds the real one.

Decision:
- Transport: JSON messages separated by a zero byte over a Unix socket
  (varlink-style). Max message size 1 MiB.
- Interface name: org.agenticos.agentd.v1
- Method Ping() -> { daemon_version, api_versions[], caller_uid }
- caller_uid comes from SO_PEERCRED, never from the request.
- Errors: org.agenticos.agentd.v1.InvalidRequest, MethodNotFound.
  No internal details are sent to clients.
- Versioning: within v1 only additive changes. Breaking change = v2.
- Unknown methods are denied by default.

Consequences: clients and daemon can be built in parallel. The wire
layer can later move to zlink without changing the message types.

Alternatives considered: gRPC over Unix sockets (heavier dependencies),
DBus only (does not work when the bus is broken).