# Streaming Security (v3.1.0)

## Implemented in code

- **Chunk size limits**: fixed chunk sizing (`CHUNK_BYTES`) and max chunk validation.
- **Chunk index validation**: sequence/index bounds checked.
- **Per-chunk AAD binding**: stream AAD includes session/counter context and chunk sequence/final marker (`stream:index:final:chunkSize`), preventing chunk reordering/truncation mixups.
- **Authenticated final chunk**: encrypt/decrypt pumps mark and verify final chunk state.
- **Serialized processing**: stream pumps process chunks in order (no async reorder writes).
- **Backpressure handling**: writable drain awaited when needed.
- **Timeout guard**: stream pump timeout (`timeoutMs`, default 30s) to avoid stalled streams.
- **Framed chunk helpers**: `encodeFramedChunk` / `decodeFramedChunk` / `decryptFramedChunkStream` with sequence validation.

## Relevant APIs

- `startStreamEncrypt`
- `decryptStreamChunk`
- `encryptStreamPump`
- `decryptStreamPump`
- `StreamSequenceValidator`

## Notes

- Use streaming for large payloads to keep O(chunk) memory.
- Set transport/proxy timeouts and max request sizes at infra layer too.
