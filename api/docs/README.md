# Executable API Documentation

This directory contains documentation for the Unicity Aggregator JSON-RPC API and HTTP infrastructure endpoints.

## 🚀 Executable Interactive Documentation

The service provides **executable** interactive API documentation accessible at `/docs` when the service is running.

### ✨ Advanced Features

- **🚀 Live API execution** - Send requests directly from the browser
- **📋 cURL command export** - Copy ready-to-use terminal commands
- **⌨️ Keyboard shortcuts** - Press Ctrl+Enter (or Cmd+Enter) to send requests
- **🎯 Status indicators** - Real-time response times and success/error status
- **↻ Reset functionality** - Restore original example parameters
- **💾 Response persistence** - Responses stay visible until cleared
- **📱 Responsive design** - Works perfectly on desktop and mobile
- **🎨 Professional styling** - Clean, modern interface with color-coded sections

### Accessing Documentation

1. **Local development**: `http://localhost:3000/docs`
2. **Docker setup**: `http://localhost:3333/docs`
3. **Production**: `https://your-domain.com/docs`

## Available Methods

### Core Methods

1. **`certification_request`** - Submit state transition requests
2. **`get_inclusion_proof.v2`** - Retrieve inclusion proofs for certification requests
3. **`get_no_deletion_proof`** - Unsupported (JSON-RPC error `-32601`)
4. **`get_block_height`** - Get current blockchain height and, when available, the shard commitment count
5. **`get_block`** - Retrieve block information
6. **`get_block_records`** - Get all certification requests in a block

### Infrastructure Endpoints

- **`GET /health`** - Service health and leadership status
- **`GET /docs`** - Interactive API documentation
- **`GET /api/v1/trustbases`** - [Trust-base history](#trust-base-history) (optional V2 configuration)

## JSON-RPC 2.0 Protocol

All API methods follow the JSON-RPC 2.0 specification:

```json
{
  "jsonrpc": "2.0",
  "method": "method_name",
  "params": { ... },
  "id": 1
}
```

### Response Format

```json
{
  "jsonrpc": "2.0",
  "result": { ... },
  "id": 1
}
```

### Error Format

```json
{
  "jsonrpc": "2.0",
  "error": {
    "code": -32000,
    "message": "Error description",
    "data": { ... }
  },
  "id": 1
}
```

## 🧪 Testing the API

The executable documentation at `/docs` provides multiple ways to test the API:

### Browser Testing
1. **Edit parameters** in the text areas (JSON format)
2. **🚀 Send Request** - Execute API calls with real responses
3. **📋 Copy as cURL** - Get terminal-ready commands
4. **↻ Reset Example** - Restore original parameter values
5. **🗑️ Clear Response** - Reset response displays

### Keyboard Shortcuts
- **Ctrl+Enter** (or **Cmd+Enter**) - Send request from any parameter field
- **Tab** - Navigate between parameter fields
- All textareas include tooltip hints for shortcuts

### Status Indicators
- **🟢 Success (123ms)** - Request completed successfully
- **🔴 Error (400)** - Request failed with HTTP status
- **🔵 Sending...** - Request in progress
- **⚠️ Parse Error** - Invalid JSON parameters

### Manual Testing

```bash
# Test certification_request
curl -X POST http://localhost:3333/ \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "certification_request",
    "params": "<hex-encoded CertificationRequest CBOR>",
    "id": 1
  }'

# Test get_block_height  
curl -X POST http://localhost:3333/ \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "get_block_height",
    "params": {},
    "id": 2
  }'
```

## Documentation Generation

The API documentation is generated programmatically from method definitions in `internal/gateway/docs.go`:

- **RpcMethodDoc** structs define each method
- **GenerateDocsHTML()** creates the interactive HTML
- **Real examples** with valid hex strings and proper formatting

This ensures documentation stays synchronized with the actual API implementation.

## Trust-base history

By default, `GET /api/v1/trustbases` returns the V1 trust bases. On the integration branch, enable signed V2 history with BFT enabled and an independently authenticated `UTB_GENESIS_ID` (0x-prefixed genesis EntryID). Supply exactly one of the following files.

- `UTB_BUNDLE_FILE` holds the signed history from genesis in a tagged CBOR bundle.
- `UTB_GENESIS_FILE` holds the canonical genesis entry for a fresh chain.

Each replica verifies the history against the pin and persists it in its own Bolt file (`UTB_ENTRIES_DB`, default `utb-entries.db`). Keep that file across restarts. The BFT client verifies new entries from certification responses and fetches missing entries from roots over GetTrustBase. In this mode V1 trust-base files are skipped and the HTTP PUT route is disabled.

```
GET /api/v1/trustbases?from=E[&to=E][&snapshotEnd=E&snapshotEntryId=0x..][&maxEntries=N]
```

The V2 response is a tagged GetTrustBase page (`application/cbor`, tag 39015). The default start is the genesis epoch. Continue from `nextEpoch` and echo the page's `effectiveEnd` and `endEntryID` as `snapshotEnd` and `snapshotEntryId`. Replicas may serve different verified prefixes while catching up. Verify each entry from the last trusted entry.
