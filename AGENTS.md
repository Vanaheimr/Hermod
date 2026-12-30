# Working on Hermod

Hermod is a networking library in C# on .NET 11: TCP, UDP, TLS, QUIC, DNS,
HTTP/1.1 to HTTP/3, WebSockets, SMTP, SSH and more, client and server. Most of
it is written here rather than wrapped. Use English for code, comments,
documentation and commit messages.

## Find the right file

[README.md](README.md) lists the protocols. Many directories have a README of
their own: read it before you change something there.

| Area | Where |
| --- | --- |
| Sockets | `Hermod/TCP/`, `Hermod/UDP/`, `Hermod/IP/` |
| TLS, certificates | `Hermod/TLS/`, `Hermod/PKI/`, `Hermod/ACME/` |
| DNS, client and server | `Hermod/DNS/` |
| What all versions of HTTP share, static content | `Hermod/HTTP/` |
| HTTP/1.1 and its WebSockets | `Hermod/HTTP1/` |
| HTTP/2 | `Hermod/HTTP2/` |
| HTTP/3 and QUIC | `Hermod/HTTP3/`, `Hermod/QUIC/` |
| Mail | `Hermod/SMTP/` |
| SSH and SFTP | `Hermod/SSH/` |
| Modbus | `Hermod/Modbus/` |
| Tests, in folders named much as in `Hermod/` | `HermodTests/` |
| Measurements of speed and memory | `HermodBenchmarks/` |

Basic types come from [Styx](https://github.com/Vanaheimr/Styx), one-time
passwords from [TOTP.NET](https://github.com/Vanaheimr/TOTP.NET).

## Build and test

Three more repositories have to be checked out beside this one:

```
Vanaheimr/
├── Hermod/
├── Styx/
├── TOTP.NET/
└── MetrologicalCBOR.NET/
```

```sh
dotnet build HermodTests/HermodTests.csproj --configuration Release -p:TreatWarningsAsErrors=true
dotnet test HermodTests/HermodTests.csproj --configuration Release --no-build --filter "FullyQualifiedName~Tests.DNS&TestCategory!=LiveDNS&TestCategory!=External"
```

- **CI treats warnings as errors.** Build that way before you finish.
- **There are thousands of tests.** Run the ones your change can reach, and
  leave the whole suite to CI.
- **`LiveDNS` and `External` ask servers on the Internet.** Leave them out
  unless you mean to. The nightly run has them.
- CI builds and tests on Windows and on Debian 13, with `master` of the other
  repositories. A red run may come from one of them.

## Rules to keep

- **The specification decides**, not what Hermod does today. Name the RFC and
  its section in the comment.
- **What a peer sends is hostile until it is checked.** Check a length before
  you use it, and put a limit on everything a peer can make grow: headers,
  bodies, streams, connections, time.
- **A handler that throws must not end the connection.** Raise events through
  `EventInvocation.InvokeAllAsync`. The README names the exceptions.
- **Every `await` says `ConfigureAwait(...)`** in `DNS/`, `QUIC/`, `HTTP3/` and
  `SSH/`. `.editorconfig` makes a missing one a warning.
- **`WebSocketConnection.cs` exists twice**, below `HTTP2/` and `HTTP3/`, the
  same but for the namespace. Change both; `WebSocketCopyTests` checks it.
- **Numbers and dates on the wire are culture invariant.** A machine set to
  another language must send and read the same.
- **Many repositories compile against this one.** Say in the commit what a
  changed public member asks of them.
- **Private keys, passwords and session secrets never go into a log.**

## Write tests

- Add a test that fails without the change, and see it fail.
- **Fixtures run in parallel** (`HermodTests/Parallelization.cs`). Mark one
  `[NonParallelizable]` only when it needs something the whole process shares,
  and say what.
- Let a server listen on port 0 and ask it for its port. For a port where
  nothing answers, take `ClosedPort`.
- Wait for what the test checks, with `AsyncTestSync`, a generous limit, and
  never a bare `Thread.Sleep`. A test that only passes on an idle machine is
  broken.
- A lower bound on a measured time is safe on a slow machine, an upper bound
  is not.
- Prefer `FakeTimeProvider`, `FakeDNSClient` and `LossyNetwork` from
  `HermodTests/Helpers/` to the real thing.
- A round trip through our own code does not show that it is right. Use the
  vectors of the RFC, or values from other software.

## Style

Follow the code around you: framework type names (`String`, `UInt16`,
`Boolean`), parameters in PascalCase, aligned columns, `#region` blocks and XML
documentation on public members. Namespaces are block-scoped, with the file's
contents indented inside them, as in Styx and the rest of the family;
`.editorconfig` says so too. Preprocessor directives stay at column 0, also
inside a namespace and a type. New files start with the Apache header of the
existing ones. A comment says why, not what. Shell scripts have LF line
endings.

## Prepare the change

- Update the README of the folder, and [README.md](README.md), when they are
  affected.
- For a change to a hot path, run the benchmark that covers it, before and
  after.
- The subject of a commit says what is true now, the body says why.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
