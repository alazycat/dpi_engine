# DPI Engine Domain Context

## Core Concepts

### Flow (流)
A network connection identified by 5-tuple: src_ip, dst_ip, src_port, dst_port, protocol.
Flows are managed in sharded hash tables for scalability.
Each flow has associated nDPI detection state and metadata.

### File Transfer (文件传输)
A file being transmitted over a network protocol.
File transfers are detected by protocol-specific handlers and tracked independently.
A flow may contain multiple file transfers (e.g., HTTP pipeline).

### File Detector (文件检测器)
Protocol-agnostic module that manages file transfer lifecycle.
Delegates protocol-specific parsing to registered handlers.
Does NOT know HTTP, FTP, or SMTP details.

### File Protocol Handler (文件协议处理器)
Protocol-specific implementation that:
- Detects file transfer start in protocol responses
- Extracts file metadata (filename, content-type, size)
- Processes protocol-specific encoding (e.g., HTTP chunked, SMTP base64)
- Manages protocol-specific state

Handlers register with File Detector at runtime.

### Protocol State (协议状态)
Opaque state owned by protocol handlers, stored in active_transfer.
Examples: chunked encoding decoder state, FTP command sequence, MIME parser state.
File Detector holds pointer but does not interpret contents.

### IPC Ring
Lock-free ring queue for inter-process communication.
Used to send file data from DPI process to File Restore process.

## Relationships

```
DPI Engine
    └── Flow Table
            └── Flow Entry
                    ├── nDPI Flow (protocol detection)
                    ├── Metadata State (protocol-specific)
                    └── File Transfer (optional)
                            └── Protocol State (opaque)

File Detector
    ├── Handler Registry (protocol_id → handler)
    └── Active Transfers
            └── Protocol State (owned by handler)

File Protocol Handler (HTTP, FTP, SMTP, ...)
    └── Implements: parse, process_data, state management
```

## Key Invariants

1. File Detector does NOT know specific protocols - it delegates to handlers
2. Protocol handlers own their state lifecycle (create/destroy/reset)
3. Handlers register at runtime, not compile time
4. One handler per protocol_id
