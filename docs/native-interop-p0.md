# Native interoperability P0 — Rust draft candidate

Base: `5e0a8c77889720e16475529c3a4de840fd12617b`. Companion: https://github.com/josfox-jos/libjos/pull/1.
Normative reference: josfox-jos/jos-spec@a61084bfdc18d0eda7069e38a1b84e1daa4d03b6, sections 2.1 and 8.1 and core schema.

This is the candidate from the local patch generator, applied to pinned source anchors. It has not been compiled locally (Cargo unavailable). No release or merge authorized.

| Gate | Status |
|---|---|
| Strict UTF-8, scalar limits, public header, NUL-aware buffer API | candidate implemented; compile/test pending |
| Insert absent signature for 2.x; legacy 1.0.x fallback | candidate implemented; test pending |
| UTF-16 property order and surrogate pair escapes | candidate implemented; test pending |
| Integer subset and leading-zero rejection | candidate implemented; full JOS numeric domain remains open |
| Full schema validation, directory hash scope, legacy panic containment | open |
| Keep default artifact meta.version independent of SDK version | candidate implemented; golden test pending |
| Existing C99/Swift companion | 100/100 local C99 expanded suite; SwiftPM 3/3; independent review pending |
| Crate archive provenance and checksums | registry metadata recorded; download/recompute pending |
| Apple device/simulator, Windows and full polyglot parity | pending |

## Independent double check (two separate reviewers)
A: reproduce published archives and registry checksums, compare VCS provenance and source revisions; run cargo test --workspace --all-targets and cargo build --release -p jos; compile C and C++ against the actual exported symbols. Test ABI ownership and memory. Record toolchain, command, exit status, counts and raw logs.

B: independently derive expected JCS bytes and SHA-256, then run the candidate binary against the C99 companion and official Go/JS/Python SDKs. Check malformed UTF-8 in both fields, missing signature including legacy fallback, empty and over-limit names, NUL, valid replacement character, surrogate pairs, non-BMP key ordering, tamper, schema/number limitations, and version stability. Distinguish fixed atom sealing from full JCS or signature authentication. Do not reuse A's conclusions as evidence.

Both must report PASS/FAIL/BLOCKED per test, actual tested head SHA, evidence, and explicit GO/NO-GO. Do not merge or release, or weaken tests to get green. No independent approval claimed here.
