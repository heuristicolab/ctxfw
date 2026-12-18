<!-- manifest_hash: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471 -->
# Starter Specification Brief: Local MCP Tool Wrapper (`stdio`)

> Copy to `SPEC.axioms.md`, adjust workspace and payload bounds for your MCP server, and verify offline with `ctxfw spec verify SPEC.axioms.md`.

## 1. Domain Entities & Bounded Variables
Deterministic runtime bounds governing local MCP `stdio` tool execution:
- Variable `max_tool_input_bytes`: integer bounded >= 64 and <= 65536 bytes per JSON-RPC tool call.
- Variable `max_tool_output_bytes`: integer bounded >= 64 and <= 262144 bytes per tool response.
- Variable `tool_timeout_ms`: integer bounded >= 100 and <= 30000 milliseconds per invocation.
- Variable `max_path_depth`: integer bounded >= 1 and <= 16 directory levels under workspace root.
- Variable `max_symlink_escapes`: integer bounded >= 0 and <= 0 symlink traversals permitted outside canonical workspace root.
- Variable `max_calls_per_minute`: integer bounded >= 1 and <= 120 invocations per local session.
Bounds: 6 / 6

## 2. Deterministic State Machine (FSM)
Lifecycle states and explicit transition map delta(S, E) for each MCP tool invocation:
- States: `IDLE`, `VALIDATED`, `EXECUTING`, `SANITIZED`, `QUARANTINED`
- State transition delta(IDLE, SCHEMA_AND_PATH_VALID) -> VALIDATED
- State transition delta(IDLE, INVALID_PARAMS_OR_TRAVERSAL) -> QUARANTINED
- State transition delta(VALIDATED, SUBPROCESS_OR_READ_START) -> EXECUTING
- State transition delta(EXECUTING, OUTPUT_SCREENED_OK) -> SANITIZED
- State transition delta(EXECUTING, TIMEOUT_OR_INJECTION_DETECTED) -> QUARANTINED
- Terminal States: `SANITIZED` emits a single JSON-RPC 2.0 frame to `stdout`; `QUARANTINED` returns a structured JSON-RPC error and writes diagnostics exclusively to `stderr`.

## 3. Error Taxonomy & Quarantine
Formal error taxonomy isolating 4 discrete fault domains:
- Class 1 (Transient Fault): Local file lock contention or temporary subprocess busy state -> Bounded retry (max 2) or clean timeout error on `stderr`.
- Class 2 (Deterministic Input Fault): Malformed JSON-RPC frame, unknown parameter, payload > `max_tool_input_bytes` -> Return JSON-RPC `-32602` without invoking backend handlers.
- Class 3 (Business Violation): Rate limit > `max_calls_per_minute` or output > `max_tool_output_bytes` -> Deterministic rejection or bounded truncation with explicit warning metadata.
- Class 4 (Security & Isolation Violation): Path traversal (`..`), symlink escape outside workspace root, shell injection metacharacters, `stdout` frame contamination, or prompt-injection directive -> Immediate `QUARANTINED` abort and forensic `stderr` log.

## 4. Formal Proof & Cryptographic Attestation
Formal proof included: Path canonicalization prior to `VALIDATED` enforces filesystem confinement under the workspace root, and single-channel `stdout` framing prevents JSON-RPC stream corruption. Running `ctxfw spec verify` produces a deterministic SHA-256 attestation hash over the sorted negative invariants.

## 5. Negative Invariants (Floor of 5 Required)
- A local MCP `stdio` server shall never write diagnostic logs, print statements, banners, or stack traces to `stdout`; `stdout` is strictly reserved for JSON-RPC 2.0 frames.
- File-access MCP tools shall never resolve relative paths or follow symlinks outside the configured canonical workspace root directory.
- Tool wrappers shall never pass LLM-supplied arguments or external file contents into `shell=True`, `eval`, or `exec`.
- Tool responses shall never return raw untrusted external content without enforcing `max_tool_output_bytes` and running local lexical prompt-injection screening.
- Offline local MCP tools shall never open undocumented outbound network sockets or transmit workspace source files to third-party endpoints.
- Error handlers shall never silently swallow security or confinement failures; every quarantine event must return an explicit error flag and log to `stderr`.
