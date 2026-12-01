---
name: ADR-001
date: 2026-06-03
status: accepted
---

# ADR-001: File Protocol Handler Seam

## Context

The `file_detector` module was tightly coupled to HTTP protocol:
- Hardcoded `if (flow->protocol_id == NDPI_PROTOCOL_HTTP)` check
- Direct include of `proto_http.h` and call to `parse_http_response()`
- HTTP chunked encoding logic inside `file_detector.c`
- Duplicated `parse_chunk_size()` function in two files

This violated the Open/Closed principle and prevented adding support for other file transfer protocols (FTP, SMTP, SMB) without modifying core detection logic.

## Decision

Introduce a **File Protocol Handler Seam** that decouples file detection from protocol-specific parsing.

### Interface

```c
typedef struct file_protocol_handler {
    uint16_t protocol_id;
    
    bool (*is_file_response_start)(const uint8_t *data, uint32_t len);
    int (*parse_file_response)(const uint8_t *data, uint32_t len,
                                file_transfer_info_t *info, uint32_t *body_offset);
    void *(*create_state)(void);
    void (*destroy_state)(void *state);
    file_process_result_t (*process_data)(void *state,
                                           const uint8_t *data, uint32_t len,
                                           file_data_callback callback, void *user);
    void (*reset_state)(void *state);
} file_protocol_handler_t;
```

### Key Design Choices

1. **Runtime Registration**: Handlers register dynamically, not statically compiled in. Supports plugin architecture and test isolation.

2. **Opaque Protocol State**: State allocated by handler, stored as `void *` in `active_transfer`. Handler owns lifecycle, detector holds pointer.

3. **Callback for Output**: `process_data` uses callback pattern - handler calls `callback(data, len)` when producing file data. Avoids buffer management complexity.

4. **Incremental Processing**: Handlers support partial data via `FILE_PROCESS_NEED_MORE` return. Internal caching is handler's responsibility.

5. **Protocol Ownership**: HTTP chunked encoding logic moves from `file_detector.c` to `http_file_handler`. Duplicated `parse_chunk_size()` consolidated.

## Consequences

### Positive
- File Detector is now protocol-agnostic
- Adding FTP/SMTP/SMB handlers requires no changes to core detector
- Each protocol's complexity is isolated (locality)
- Handlers can be tested independently
- Removing duplicate code improves maintainability

### Negative
- One level of indirection for handler lookup
- Handler registration must occur before detection
- Slightly more complex initialization

### Neutral
- `active_transfer` now holds `void *protocol_state` - requires careful lifecycle management

## Implementation Notes

1. Create `file_protocol_handler.h` with interface definition
2. Create `http_file_handler.c` implementing the interface
3. Modify `file_detector.c` to use handler table
4. Remove HTTP-specific code from `file_detector.c`
5. Remove duplicate `parse_chunk_size()` from `proto_http.c` (use handler's version)

## Related

- Deepening opportunity #3 from architecture review (2026-06-03)
