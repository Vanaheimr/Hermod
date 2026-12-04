# Hermod Benchmarks

[BenchmarkDotNet](https://benchmarkdotnet.org/) suite for measuring throughput and heap allocations (`[MemoryDiagnoser]`) on Hermod's protocol hot-paths.

## Benchmarks included

- **`HTTP1Benchmarks`** — HTTP/1.1 GET and POST request header parsing (`HTTPRequest.TryParse`).
- **`WebSocketFrameBenchmarks`** — WebSocket frame encoding, masking, and wire parsing (64 B and 4 KB payloads).
- **`QpackBenchmarks`** — HTTP/3 QPACK static-table & literal header encoding/decoding (`QpackEncoder` / `QpackDecoder`).
- **`NetworkParsingBenchmarks`** — `IPv4Address`, `IPv6Address`, `DomainName`, and `URL` parsing.

## Usage

Always run in **Release** configuration:

```bash
# Interactive benchmark picker
dotnet run -c Release --project HermodBenchmarks

# Run all benchmarks
dotnet run -c Release --project HermodBenchmarks -- --filter *

# Quick smoke run (short job) for a single suite
dotnet run -c Release --project HermodBenchmarks -- --filter *WebSocketFrameBenchmarks* --job short
```
