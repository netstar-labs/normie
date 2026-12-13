<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="normie -- Declared-profile URLs, zero external deps."/></picture>
</p>

<p align="center">
  <a href="#documentation"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-documentation.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-documentation-light.svg"/><img src="./brand/readme/nav-documentation.svg" alt="Documentation"/></picture></a>&nbsp;
  <a href="#why-this-exists"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-why-this-exists.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-why-this-exists-light.svg"/><img src="./brand/readme/nav-why-this-exists.svg" alt="Why This Exists"/></picture></a>&nbsp;
  <a href="#three-profiles-never-one"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-three-profiles.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-three-profiles-light.svg"/><img src="./brand/readme/nav-three-profiles.svg" alt="Three Profiles"/></picture></a>&nbsp;
  <a href="#usage"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-usage.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-usage-light.svg"/><img src="./brand/readme/nav-usage.svg" alt="Usage"/></picture></a>&nbsp;
  <a href="#layout"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-layout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-layout-light.svg"/><img src="./brand/readme/nav-layout.svg" alt="Layout"/></picture></a>&nbsp;
  <a href="#performance"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-performance.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-performance-light.svg"/><img src="./brand/readme/nav-performance.svg" alt="Performance"/></picture></a>
</p>

<p align="center">
  <a href="#three-profiles-never-one"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-gsb-storage-store-key.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-gsb-storage-store-key-light.svg"/><img src="./brand/readme/card-gsb-storage-store-key.svg" width="48.8%" alt="GSB, Storage &amp; Store-Key"/></picture></a>&nbsp;
  <a href="#why-this-exists"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-browser-aligned-grammar.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-browser-aligned-grammar-light.svg"/><img src="./brand/readme/card-browser-aligned-grammar.svg" width="48.8%" alt="Browser-Aligned Grammar"/></picture></a>
</p>

---
<!-- markframe:end -->

Canonicalize untrusted URLs into stable, **declared-profile** lookup keys.

Zero external dependencies. Unicode host mapping is an injected seam, not a
dependency.

<!-- markframe:block:normie-pipeline:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/diagram-normie-pipeline.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/diagram-normie-pipeline-light.svg"/><img src="./brand/readme/diagram-normie-pipeline.svg" width="100%" alt="URL CANONICALIZATION &amp; EXPANSION PIPELINE -- REFANG → UNWRAP → SPLIT → CANON → EXPAND"/></picture>
</p>
<!-- markframe:block:normie-pipeline:end -->

<!-- markframe:block:sec-docs:start -->
<a id="documentation"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-docs.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-docs-light.svg"/><img src="./brand/readme/section-sec-docs.svg" width="100%" alt="01 -- Documentation"/></picture>
</p>
<!-- markframe:block:sec-docs:end -->

- **Start here** — [docs/introduction.md](docs/introduction.md) ·
  [docs/executive-summary.md](docs/executive-summary.md)
- **Deep dive** — [docs/architecture.md](docs/architecture.md)
- **Operations** — [docs/userguide.md](docs/userguide.md) ·
  [PROFILES.md](PROFILES.md) (version stamp + migration)
- **Examples** — [example/README.md](example/README.md)

<!-- markframe:block:sec-why:start -->
<a id="why-this-exists"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-why.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-why-light.svg"/><img src="./brand/readme/section-sec-why.svg" width="100%" alt="02 -- Why This Exists"/></picture>
</p>
<!-- markframe:block:sec-why:end -->

A canonicalizer built on `IndexByte` scanning does not implement a URL grammar,
it implements a guess. Two inputs that a browser resolves to `example.com`:

| input | naive byte-scan | browser | normie |
| --- | --- | --- | --- |
| `http://example.com\@evil.com/` | `evil.com` ✗ | `example.com` | `example.com` ✓ |
| `http://example.com#@evil.com`  | `evil.com` ✗ | `example.com` | `example.com` ✓ |

Both were `Okay = true` in the predecessor. That is the worst failure mode a
blocklist can have — it is not fail-closed. An attacker either seeds your
corpus with an attribution against an innocent domain, or evades a block on
their own by hiding their host where the parser reads a path.

A second class fails closed at the function but **fails open at the system**: a
rejected input is one that never gets checked against the blocklist while the
browser resolves it fine.

| input | naive | browser | normie |
| --- | --- | --- | --- |
| `http://%65xample.com/` | rejected | `example.com` | `example.com` ✓ |
| `http://exa⇥mple.com/` | rejected | `example.com` | `example.com` ✓ |
| `http://2130706433/` | rejected | `127.0.0.1` | `127.0.0.1` ✓ |
| `http://0x7f.0.0.1/` | rejected | `127.0.0.1` | `127.0.0.1` ✓ |
| `http://127.1/` | rejected | `127.0.0.1` | `127.0.0.1` ✓ |

`net/netip.ParseAddr` implements strict dotted-quad only, which is why the last
three vanish from any pipeline built on it. `ParseIPv4` here implements full
`inet_aton` radix rules.

<!-- markframe:block:sec-profiles:start -->
<a id="three-profiles-never-one"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-profiles.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-profiles-light.svg"/><img src="./brand/readme/section-sec-profiles.svg" width="100%" alt="03 -- Three Profiles, Never One"/></picture>
</p>
<!-- markframe:block:sec-profiles:end -->

Conflating the lookup form with the storage form is how the fragment and
userinfo end up in a hash, or how a stored artifact ends up carrying a
password. They are separate contracts and every persisted row carries the
identity of the one that produced it.

<!-- markframe:block:normie-profiles:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/table-normie-profiles.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/table-normie-profiles-light.svg"/><img src="./brand/readme/table-normie-profiles.svg" width="100%" alt="TABLE 1 — PROFILE CONTRACT COMPARISON (STAMP THE PROFILE VERSION ON EVERY ROW)"/></picture>
</p>

<details>
<summary>Copy as Markdown</summary>

| Field | ProfileGSB (gsb/1) | ProfileStorage (canon/1) | ProfileKey (key/1) |
| :--- | :--- | :--- | :--- |
| `purpose` | Safe Browsing keys | artifact graph / UI | URL store key |
| `fragment` | dropped | preserved | dropped |
| `userinfo` | dropped | dropped (recorded) | dropped |
| `default port` | preserved | dropped | dropped |
| `percent` | repeated unescape | RFC 3986 normalize | repeated unescape |
| `escape set` | <=0x20,>=0x7f,#,% | RFC 3986 | <=0x20,>=0x7f,#,% |

<sub>TABLE 1 — PROFILE CONTRACT COMPARISON (STAMP THE PROFILE VERSION ON EVERY ROW)</sub>

</details>
<!-- markframe:block:normie-profiles:end -->

`ProfileKey` is `ProfileGSB` with one change, the default port. It exists so that
`http://h:80/` and `http://h/` are one key, and so that the stamp on a stored key says what
produced it instead of naming a Safe Browsing contract it does not exactly follow. It drops the
author's encoding on purpose (`/%2541` and `/A` are one key); keep the spellings you observed
beside the key if they matter. The scheme stays in `Canonical`; a store that keys without it
builds the key from `Host`, the port and `PathQuery`.

**Stamp the profile on everything.** A hash prefix is unverifiable without it,
and the first time you fix a canonicalization bug, every stored hash is
silently stale with no way to identify which rows to recompute.

<!-- markframe:block:sec-usage:start -->
<a id="usage"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-usage.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-usage-light.svg"/><img src="./brand/readme/section-sec-usage.svg" width="100%" alt="04 -- Usage"/></picture>
</p>
<!-- markframe:block:sec-usage:end -->

```go
r := normie.Canon(raw, &normie.Options{
    Profile: normie.ProfileGSB,
    Refang:  true,  // hxxp://, [.], [dot] — off by default
    Unwrap:  true,  // SafeLinks, URLDefense, AMP — off by default
    IDNA:    idna.ToASCIIErr, // github.com/netstar-labs/idna — pinned UTS-46, matches func(host)(string,error)
})
if !r.Okay() {
    log.Printf("%s: %v (%v)", raw, r.Reason, r.Trace)
    return
}

hashes := expr.Hashes(expr.GSB{}, r.Host, r.PathQuery, r.IP)
```

`Result.Trace` is the evidence behind a verdict. When a consumer disputes an
attribution, the trace shows exactly which rewrite produced the stored host:

```
$ printf 'hxxps://www.Example[.]com/a/../b\n' | REFANG=on normie -trace
https://www.example.com/b   refang(url): hxxps://www.Example[.]com/a/../b -> https://www.Example.com/a/../b ;
                            host-lower(host): www.Example.com -> www.example.com ;
                            path-resolve(path): /a/../b -> /b
```

## Expansion is a strategy, not a constant

GSB's decomposition is a fixed label-count walk that ignores registrable-domain
boundaries entirely — `a.b.example.co.uk` yields the bare public suffix
`co.uk`, which can never be a useful key. It is required for compatibility with
GSB-format feeds and clients, and it must never become the only path.

`expr.PSL` walks real boundaries and stops at the apex. Supply it the offset
function a PSL implementation already computes:

```go
e := expr.PSL{Suffix: func(h string) (int, bool) {
    r := san.ToHost(&h)
    return r.Apex, r.Okay
}}
```

<!-- markframe:block:sec-layout:start -->
<a id="layout"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-layout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-layout-light.svg"/><img src="./brand/readme/section-sec-layout.svg" width="100%" alt="05 -- Layout"/></picture>
</p>
<!-- markframe:block:sec-layout:end -->

| path | contents |
| --- | --- |
| `url.go` | `Split` — WHATWG-shaped grammar. Backslash folding, last-`@` userinfo, `#` as an authority terminator, scheme-vs-port disambiguation. Zero-alloc. |
| `ip.go` | `inet_aton` IPv4, IPv6 with zone stripping, and `IPClass`. Non-routable literals are classified, not discarded — an internal C2 address is an artifact. |
| `escape.go` | Bounded repeated unescape, GSB and RFC 3986 escape sets. |
| `canon.go` | The three profiles, host and path canonicalization, validation. |
| `defang.go` | `Refang` and wrapper `Unwrap`. Both opt-in and both traced: they are lossy guesses about intent, not normalizations. |
| `trace.go` | `Step`, `StepKind`, `Trace`. |
| `doc.go` | package doc, the `Profile` constants, and the `Reason` codes. |
| `expr/` | Expansion strategies and hash prefixes. |
| `cmd/normie/` | stdin/stdout filter. Canonical to stdout, rejects with reasons to stderr. |

<!-- markframe:block:sec-perf:start -->
<a id="performance"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-perf.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-perf-light.svg"/><img src="./brand/readme/section-sec-perf.svg" width="100%" alt="06 -- Performance"/></picture>
</p>
<!-- markframe:block:sec-perf:end -->

`ns/op` is hardware-dependent (figures below from an Apple-silicon dev box);
`B/op` and `allocs/op` are deterministic.

```
BenchmarkSplit               83 ns/op       0 B/op    0 allocs/op
BenchmarkCanonSimple        406 ns/op     243 B/op    7 allocs/op
BenchmarkCanonMixed         521 ns/op     372 B/op    9 allocs/op
BenchmarkCanonEscapeHeavy   819 ns/op     856 B/op   21 allocs/op
```

`Split` is pure slicing. `Canon` allocates because every transformation stage
returns a new string; the next step is a caller-supplied scratch buffer API for
the ingest hot path. Not done yet — correctness first.

## Open items before production trust

These are known-unknown, not backlog. They should be closed before this feeds
anything a partner consumes.

1. **The GSB vector table in `canon_test.go` was written from the specification's
   stated rules, not machine-extracted from the live spec page** — this build
   environment has no egress to it. Re-derive it and diff. Any disagreement is a
   bug in the test file until proven otherwise.

2. **One known divergence is already flagged in that table**: a trailing C0
   control. WHATWG trims leading/trailing C0-and-space, which is what determines
   where a browser actually navigates; the literal GSB steps would escape it as
   `%02`. The code follows WHATWG. Confirm against Chromium.

3. **No differential harness against Chromium yet.** This is the test that finds
   real bugs — spec vectors are thin and would not have caught either
   misattribution above. `SafeBrowsingUrlUtil`/GURL over a large corpus.

4. **Port stripping convention.** The canonical form keeps the port; expression
   expansion excludes it regardless. If an upstream feed strips it, set
   `Options.DropPort`.

5. **IDNA divergence is real and load-bearing.** With no `Options.IDNA` hook,
   non-ASCII host bytes are percent-escaped — spec-literal, and byte-compatible
   with feeds generated that way, but *not* what a browser does, since Chrome
   runs IDNA in GURL before the GSB steps. Any pipeline that must agree with
   browser resolution has to supply the hook — use `idna.ToASCIIErr` from the
   shared, pinned `github.com/netstar-labs/idna` (its `Unicode()` is what
   `Result.HadNonASCII` and the profile stamp let you migrate on; see
   [PROFILES.md](PROFILES.md)).

## Testing

```
go test ./...                                   # 87% / 82% statement coverage
go test -run=XXX -fuzz=FuzzCanon -fuzztime=5m   # idempotence + host stability
go test -run=XXX -bench=. ./...
```

`FuzzCanon` asserts the properties that make a canonical form a key:
idempotence, host stability under re-parse, no structural delimiter surviving
into a host, and pure-ASCII non-control output. It found an unvalidated port
injecting raw bytes into the canonical form in under five seconds
(`testdata/fuzz/FuzzCanon/0ec76e5d7c509f08`, seed `"00X: 0"`, which produced
`http://00x: 0/`). That corpus entry is now a permanent regression.

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).

---

<div align="center">

<sub>Visual modules rendered with [markframe](https://github.com/grassclaw/markframe)</sub>

</div>
