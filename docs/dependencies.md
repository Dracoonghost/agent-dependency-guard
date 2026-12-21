# Candidate dependency inventory

Generated from locked, offline, all-feature Cargo metadata for macOS arm64. Registry checksums are in Cargo.lock. This inventory does not constitute an advisory, license, native code or build script audit. The CLI bundle excludes staging. With the target dependencies cached, `sh packaging/build-preview.sh` builds the CLI and `sh packaging/bundle.sh` assembles the preview. The latter requires Python 3.11 or newer to verify registry archive checksums and collect notices. Inspect THIRD-PARTY-NOTICES.txt for missing attributions before distribution.

| Crate | Version | Rust floor | License expression | Build script | Features |
|---|---|---|---|---|---|
| addr2line | 0.26.1 | 1.88 | Apache-2.0 OR MIT | False | std |
| adler2 | 2.0.1 | ? | 0BSD OR MIT OR Apache-2.0 | False |  |
| agent-dependency-guard | 0.2.0-alpha.7 | 1.95 | Apache-2.0 | False | default, managed, mcp, staging |
| aho-corasick | 1.1.5 | 1.60.0 | Unlicense OR MIT | False | default, perf-literal, std |
| allocator-api2 | 0.2.22 | 1.63 | MIT OR Apache-2.0 | False | alloc |
| annotate-snippets | 0.12.18 | 1.88.0 | MIT OR Apache-2.0 | False | default, std |
| anstream | 1.0.1 | 1.66.0 | MIT OR Apache-2.0 | False | auto, default, wincon |
| anstyle | 1.0.15 | 1.66.0 | MIT OR Apache-2.0 | False | default, std |
| anstyle-parse | 1.0.1 | 1.66.0 | MIT OR Apache-2.0 | False | default, utf8 |
| anstyle-query | 1.1.6 | 1.66.0 | MIT OR Apache-2.0 | False |  |
| anyhow | 1.0.105 | 1.68 | MIT OR Apache-2.0 | True | default, std |
| arbitrary | 1.5.0 | 1.71.0 | MIT OR Apache-2.0 | False |  |
| ascii_tree | 0.1.1 | ? | MIT | False |  |
| async-trait | 0.1.92 | 1.71 | MIT OR Apache-2.0 | False |  |
| atomic-waker | 1.1.2 | 1.36 | Apache-2.0 OR MIT | False |  |
| autocfg | 1.5.2 | 1.0 | Apache-2.0 OR MIT | False |  |
| base64 | 0.22.1 | 1.48.0 | MIT OR Apache-2.0 | False | alloc, default, std |
| base64 | 0.23.1 | 1.71.0 | MIT OR Apache-2.0 | False | alloc, default, simd-unsafe, std |
| bitflags | 2.13.2 | 1.56.0 | MIT OR Apache-2.0 | False | serde, serde_core, std |
| bitvec | 1.1.1 | 1.56 | MIT | False | alloc, atomic, default, serde, std |
| block-buffer | 0.10.4 | ? | MIT OR Apache-2.0 | False |  |
| bstr | 1.14.0 | 1.65 | MIT OR Apache-2.0 | False | alloc, default, serde, std, unicode |
| bumpalo | 3.20.4 | 1.71.1 | MIT OR Apache-2.0 | False | allocator-api2, default |
| bytes | 1.12.2 | 1.57 | MIT | False | default, std |
| cc | 1.14.0 | 1.65.0 | MIT OR Apache-2.0 | False |  |
| cfg-if | 1.0.5 | 1.32 | MIT OR Apache-2.0 | False |  |
| cfg_aliases | 0.2.2 | ? | MIT | False |  |
| chacha20 | 0.10.2 | 1.85 | MIT OR Apache-2.0 | False | rng |
| clap | 4.6.10 | 1.85 | MIT OR Apache-2.0 | False | color, default, derive, error-context, help, std, suggestions, usage |
| clap_builder | 4.6.10 | 1.85 | MIT OR Apache-2.0 | False | color, error-context, help, std, suggestions, usage |
| clap_derive | 4.6.9 | 1.85 | MIT OR Apache-2.0 | False | default |
| clap_lex | 1.1.2 | 1.85 | MIT OR Apache-2.0 | False |  |
| cobs | 0.3.0 | ? | MIT OR Apache-2.0 | False |  |
| colorchoice | 1.0.6 | 1.66.0 | MIT OR Apache-2.0 | False |  |
| countme | 3.0.1 | ? | MIT OR Apache-2.0 | False |  |
| cpp_demangle | 0.5.1 | ? | MIT OR Apache-2.0 | True | alloc, std |
| cpufeatures | 0.2.17 | ? | MIT OR Apache-2.0 | False |  |
| cranelift-assembler-x64 | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True |  |
| cranelift-assembler-x64-meta | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| cranelift-bforest | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| cranelift-bitset | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | enable-serde |
| cranelift-codegen | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | enable-serde, gimli, host-arch, incremental-cache, postcard, pulley, serde, serde_derive, sha2, std, timing, unwind |
| cranelift-codegen-meta | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | pulley |
| cranelift-codegen-shared | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| cranelift-control | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | fuzz |
| cranelift-entity | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | enable-serde, serde, serde_derive |
| cranelift-frontend | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | default, std |
| cranelift-isle | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | default |
| cranelift-native | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | default, std |
| cranelift-srcgen | 0.135.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| crc32fast | 1.5.6 | 1.63 | MIT OR Apache-2.0 | True | default, std |
| crossbeam-deque | 0.8.8 | 1.61 | MIT OR Apache-2.0 | True | default, std |
| crossbeam-epoch | 0.9.21 | 1.61 | MIT OR Apache-2.0 | True | alloc, std |
| crossbeam-utils | 0.8.23 | 1.60 | MIT OR Apache-2.0 | True | std |
| crypto-common | 0.1.7 | ? | MIT OR Apache-2.0 | False | std |
| daachorse | 5.1.0 | 1.77 | MIT OR Apache-2.0 | False | alloc, default |
| darling | 0.24.1 | 1.88.0 | MIT | False | default, suggestions |
| darling_core | 0.24.1 | 1.88.0 | MIT | False | strsim, suggestions |
| darling_macro | 0.24.1 | 1.88.0 | MIT | False |  |
| deranged | 0.5.9 | 1.85.0 | MIT OR Apache-2.0 | False | default |
| digest | 0.10.7 | ? | MIT OR Apache-2.0 | False | alloc, block-buffer, core-api, default, std |
| displaydoc | 0.2.7 | 1.71.0 | MIT OR Apache-2.0 | False |  |
| dyn-clone | 1.0.20 | 1.60 | MIT OR Apache-2.0 | False |  |
| either | 1.19.0 | 1.63.0 | MIT OR Apache-2.0 | False | std, use_std |
| embedded-io | 0.4.0 | ? | MIT OR Apache-2.0 | False | alloc |
| embedded-io | 0.6.1 | ? | MIT OR Apache-2.0 | False | alloc |
| equivalent | 1.0.3 | 1.6 | Apache-2.0 OR MIT | False |  |
| errno | 0.3.15 | 1.56 | MIT OR Apache-2.0 | False | std |
| fastrand | 2.5.0 | 1.63 | Apache-2.0 OR MIT | False | alloc, default, std |
| filetime | 0.2.30 | 1.75.0 | MIT/Apache-2.0 | True |  |
| find-msvc-tools | 0.1.18 | 1.65.0 | MIT OR Apache-2.0 | False |  |
| flate2 | 1.1.11 | 1.67.0 | MIT OR Apache-2.0 | False | any_impl, miniz_oxide, rust_backend |
| fnv | 1.0.7 | ? | Apache-2.0 / MIT | False | default, std |
| foldhash | 0.2.0 | 1.60 | Zlib | False |  |
| form_urlencoded | 1.2.3 | 1.51 | MIT OR Apache-2.0 | False | alloc, default, std |
| funty | 2.0.0 | ? | MIT | False |  |
| futures | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False | alloc, async-await, default, executor, futures-executor, std |
| futures-channel | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False | alloc, default, futures-sink, sink, std |
| futures-core | 0.3.34 | 1.36 | MIT OR Apache-2.0 | False | alloc, default, std |
| futures-executor | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False | std |
| futures-io | 0.3.34 | 1.36 | MIT OR Apache-2.0 | False | std |
| futures-macro | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False |  |
| futures-sink | 0.3.34 | 1.36 | MIT OR Apache-2.0 | False | alloc, default, std |
| futures-task | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False | alloc, std |
| futures-util | 0.3.34 | 1.71 | MIT OR Apache-2.0 | False | alloc, async-await, async-await-macro, channel, futures-channel, futures-io, futures-macro, futures-sink, io, memchr, sink, slab, std |
| generic-array | 0.14.7 | ? | MIT | True | more_lengths |
| getrandom | 0.2.17 | ? | MIT OR Apache-2.0 | False | js, js-sys, wasm-bindgen |
| getrandom | 0.4.4 | 1.85 | MIT OR Apache-2.0 | True | std, sys_rng, wasm_js |
| gimli | 0.33.0 | 1.88 | MIT OR Apache-2.0 | False | read, read-core, std, write |
| gimli | 0.34.1 | 1.88 | MIT OR Apache-2.0 | False | default, endian-reader, read, read-all, read-core, std, write |
| globset | 0.4.22 | 1.88 | Unlicense OR MIT | False | default, log |
| globwalk | 0.9.1 | ? | MIT | False |  |
| hashbrown | 0.14.5 | 1.63.0 | MIT OR Apache-2.0 | False | inline-more |
| hashbrown | 0.16.1 | 1.65.0 | MIT OR Apache-2.0 | False | default-hasher, serde |
| hashbrown | 0.17.2 | 1.85.0 | MIT OR Apache-2.0 | False | default-hasher, serde |
| heck | 0.5.0 | 1.56 | MIT OR Apache-2.0 | False |  |
| hex | 0.4.3 | ? | MIT OR Apache-2.0 | False | alloc, default, std |
| http | 1.6.0 | 1.57.0 | MIT OR Apache-2.0 | False | default, std |
| http-body | 1.1.0 | 1.61 | MIT | False |  |
| http-body-util | 0.1.5 | 1.61 | MIT | False | default |
| httparse | 1.10.1 | ? | MIT OR Apache-2.0 | True | default, std |
| hyper | 1.13.1 | 1.63 | MIT | False | client, default, http1 |
| hyper-rustls | 0.27.11 | 1.85 | Apache-2.0 OR ISC OR MIT | False | http1, ring, tls12, webpki-roots, webpki-tokio |
| hyper-util | 0.1.22 | 1.85 | MIT | False | client, client-legacy, client-proxy, default, http1, tokio |
| icu_collections | 2.4.0 | 1.88 | Unicode-3.0 | False |  |
| icu_locale_core | 2.4.0 | 1.88 | Unicode-3.0 | False | zerovec |
| icu_normalizer | 2.4.0 | 1.88 | Unicode-3.0 | False | compiled_data |
| icu_normalizer_data | 2.4.0 | 1.88 | Unicode-3.0 | True |  |
| icu_properties | 2.4.0 | 1.88 | Unicode-3.0 | False | compiled_data |
| icu_properties_data | 2.4.0 | 1.88 | Unicode-3.0 | True |  |
| icu_provider | 2.4.0 | 1.88 | Unicode-3.0 | False | baked |
| id-arena | 2.3.0 | ? | MIT/Apache-2.0 | False | default, std |
| ident_case | 1.0.1 | ? | MIT/Apache-2.0 | False |  |
| idna | 1.1.0 | 1.57 | MIT OR Apache-2.0 | False | alloc, compiled_data, std |
| idna_adapter | 1.2.2 | 1.86 | Apache-2.0 OR MIT | False | compiled_data |
| ignore | 0.4.35 | 1.88 | Unlicense OR MIT | False |  |
| indexmap | 2.15.0 | 1.85 | Apache-2.0 OR MIT | False | default, serde, std |
| intaglio | 1.15.1 | 1.85.0 | Apache-2.0 OR MIT | False | bytes, cstr, default, osstr, path |
| inventory | 0.3.27 | 1.68 | MIT OR Apache-2.0 | False |  |
| ipnet | 2.12.3 | ? | MIT OR Apache-2.0 | False | alloc, default, std |
| is_terminal_polyfill | 1.70.2 | 1.70.0 | MIT OR Apache-2.0 | False | default |
| itertools | 0.14.0 | 1.63.0 | MIT OR Apache-2.0 | False | default, use_alloc, use_std |
| itertools | 0.15.0 | 1.63.0 | MIT OR Apache-2.0 | False | default, use_alloc, use_std |
| itoa | 1.0.19 | 1.68 | MIT OR Apache-2.0 | False |  |
| jiff | 1.1.1 | 1.85 | Unlicense OR MIT | False | alloc, std |
| jiff-core | 1.1.1 | 1.85 | Unlicense OR MIT | False | alloc, default, std, tz-fat |
| leb128fmt | 0.1.0 | 1.56.0 | MIT OR Apache-2.0 | False |  |
| libc | 0.2.191 | 1.65 | MIT OR Apache-2.0 | True | default, std |
| libm | 0.2.16 | 1.63 | MIT | True | arch, default |
| litemap | 0.8.3 | 1.82 | Unicode-3.0 | False |  |
| log | 0.4.35 | 1.71.0 | MIT OR Apache-2.0 | False | alloc, std |
| logos | 0.16.2 | 1.80.0 | MIT OR Apache-2.0 | False | default, export_derive, logos-derive, std |
| logos-codegen | 0.16.2 | 1.80.0 | MIT OR Apache-2.0 | False |  |
| logos-derive | 0.16.2 | 1.80.0 | MIT OR Apache-2.0 | False |  |
| lru-slab | 0.1.3 | ? | MIT OR Apache-2.0 OR Zlib | False |  |
| mach2 | 0.6.0 | ? | BSD-2-Clause OR MIT OR Apache-2.0 | False | default |
| memchr | 2.8.4 | 1.61 | Unlicense OR MIT | False | alloc, default, std |
| memmap2 | 0.9.12 | 1.65 | MIT OR Apache-2.0 | False |  |
| memoffset | 0.9.1 | ? | MIT | True | default |
| miniz_oxide | 0.9.1 | ? | MIT OR Zlib OR Apache-2.0 | False | default, simd, simd-adler32, with-alloc |
| mio | 1.2.6 | 1.71 | MIT | False | net, os-ext, os-poll |
| num-conv | 0.2.2 | 1.57.0 | MIT OR Apache-2.0 | False |  |
| num-derive | 0.5.1 | 1.71.0 | MIT OR Apache-2.0 | False |  |
| num-traits | 0.2.19 | 1.60 | MIT OR Apache-2.0 | True | default, std |
| object | 0.39.1 | 1.65 | Apache-2.0 OR MIT | True | coff, elf, macho, pe, read_core, std, unaligned, write, write_core, write_std, xcoff |
| once_cell | 1.21.4 | 1.65 | MIT OR Apache-2.0 | False | alloc, default, race, std |
| pastey | 0.2.3 | 1.54 | MIT OR Apache-2.0 | False |  |
| percent-encoding | 2.3.2 | 1.51 | MIT OR Apache-2.0 | False | alloc, default, std |
| pin-project-lite | 0.2.19 | 1.37 | Apache-2.0 OR MIT | False |  |
| polycvss | 0.4.0 | ? | MIT-0 | False |  |
| postcard | 1.2.0 | 1.88 | MIT OR Apache-2.0 | False | alloc, use-std |
| potential_utf | 0.1.6 | 1.82 | Unicode-3.0 | False | zerovec |
| powerfmt | 0.2.1 | 1.79.0 | MIT OR Apache-2.0 | False |  |
| proc-macro2 | 1.0.107 | 1.71 | MIT OR Apache-2.0 | True | default, proc-macro |
| protobuf | 3.7.2 | ? | MIT | True | default |
| protobuf-support | 3.7.2 | ? | MIT | False |  |
| pulley-interpreter | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | decode, disas, encode, interp, std |
| pulley-macros | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| quinn | 0.11.12 | 1.85 | MIT OR Apache-2.0 | True | ring, runtime-tokio, rustls, rustls-ring |
| quinn-proto | 0.11.19 | 1.85 | MIT OR Apache-2.0 | False | ring, rustls-ring |
| quinn-udp | 0.5.16 | 1.85 | MIT OR Apache-2.0 | True | tracing |
| quote | 1.0.47 | 1.71 | MIT OR Apache-2.0 | True | default, proc-macro |
| radium | 0.7.0 | ? | MIT | True |  |
| rand | 0.10.5 | 1.85 | MIT OR Apache-2.0 | False | alloc, default, std, std_rng, sys_rng, thread_rng |
| rand_core | 0.10.1 | 1.85 | MIT OR Apache-2.0 | False |  |
| rand_pcg | 0.10.3 | 1.85 | MIT OR Apache-2.0 | False |  |
| ref-cast | 1.0.27 | 1.71 | MIT OR Apache-2.0 | True |  |
| ref-cast-impl | 1.0.27 | 1.71 | MIT OR Apache-2.0 | False |  |
| regalloc2 | 0.15.4 | ? | Apache-2.0 WITH LLVM-exception | False | checker, default, enable-serde, serde, std |
| regex | 1.13.2 | 1.65 | MIT OR Apache-2.0 | False | default, perf, perf-backtrack, perf-cache, perf-dfa, perf-inline, perf-literal, perf-onepass, std, unicode, unicode-age, unicode-bool, unicode-case, unicode-gencat, unicode-perl, unicode-script, unicode-segment |
| regex-automata | 0.4.19 | 1.65 | MIT OR Apache-2.0 | False | alloc, default, dfa, dfa-build, dfa-onepass, dfa-search, hybrid, meta, nfa, nfa-backtrack, nfa-pikevm, nfa-thompson, perf, perf-inline, perf-literal, perf-literal-multisubstring, perf-literal-substring, std, syntax, unicode, unicode-age, unicode-bool, unicode-case, unicode-gencat, unicode-perl, unicode-script, unicode-segment, unicode-word-boundary |
| regex-syntax | 0.8.12 | 1.65 | MIT OR Apache-2.0 | False | default, std, unicode, unicode-age, unicode-bool, unicode-case, unicode-gencat, unicode-perl, unicode-script, unicode-segment |
| reqwest | 0.12.28 | 1.64.0 | MIT OR Apache-2.0 | False | __rustls, __rustls-ring, __tls, blocking, json, rustls-tls, rustls-tls-webpki-roots, rustls-tls-webpki-roots-no-provider |
| ring | 0.17.14 | 1.66.0 | Apache-2.0 AND ISC | True | alloc, default, dev_urandom_fallback, wasm32_unknown_unknown_js |
| rmcp | 3.16.0 | 1.88 | Apache-2.0 | True | macros, schemars, server, transport-async-rw, transport-io, uuid |
| rmcp-macros | 3.16.0 | 1.88 | Apache-2.0 | False |  |
| rowan | 0.17.0 | ? | MIT OR Apache-2.0 | False |  |
| rustc-demangle | 0.1.28 | ? | MIT/Apache-2.0 | False | std |
| rustc-hash | 1.1.0 | ? | Apache-2.0/MIT | False | default, std |
| rustc-hash | 2.1.5 | 1.77 | Apache-2.0 OR MIT | False | default, std |
| rustix | 1.1.6 | 1.65 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | True | alloc, default, fs, mm, param, process, std |
| rustls | 0.23.49 | 1.71 | Apache-2.0 OR ISC OR MIT | True | ring, std, tls12 |
| rustls-pki-types | 1.16.0 | 1.60 | MIT OR Apache-2.0 | False | alloc, default, std, web, web-time |
| rustls-webpki | 0.103.17 | 1.71 | ISC | False | alloc, ring, std |
| ryu | 1.0.23 | 1.71 | Apache-2.0 OR BSL-1.0 | False |  |
| same-file | 1.0.6 | ? | Unlicense/MIT | False |  |
| schemars | 1.2.3 | 1.74 | MIT | False | default, derive, schemars_derive, std |
| schemars_derive | 1.2.3 | 1.74 | MIT | False |  |
| semver | 1.0.28 | 1.68 | MIT OR Apache-2.0 | False | serde |
| serde | 1.0.230 | 1.71 | MIT OR Apache-2.0 | True | alloc, default, derive, rc, serde_derive, std |
| serde_core | 1.0.230 | 1.71 | MIT OR Apache-2.0 | True | alloc, rc, result, std |
| serde_derive | 1.0.230 | 1.71 | MIT OR Apache-2.0 | False | default |
| serde_derive_internals | 0.30.0 | 1.71 | MIT OR Apache-2.0 | False |  |
| serde_json | 1.0.157 | 1.71 | MIT OR Apache-2.0 | True | alloc, default, indexmap, preserve_order, raw_value, std |
| serde_spanned | 1.1.3 | 1.85 | MIT OR Apache-2.0 | False | alloc, serde, std |
| serde_urlencoded | 0.7.1 | ? | MIT/Apache-2.0 | False |  |
| sha2 | 0.10.9 | ? | MIT OR Apache-2.0 | False | default, std |
| shlex | 2.0.1 | 1.46.0 | MIT OR Apache-2.0 | False | default, std |
| simd-adler32 | 0.3.10 | ? | MIT | False |  |
| slab | 0.4.12 | 1.51 | MIT | False | default, std |
| smallvec | 1.16.6 | ? | MIT OR Apache-2.0 | False | const_generics, const_new, serde, union |
| socket2 | 0.6.7 | 1.70 | MIT OR Apache-2.0 | False | all |
| stable_deref_trait | 1.2.1 | ? | MIT OR Apache-2.0 | False | alloc, std |
| streaming-iterator | 0.1.9 | 1.56 | MIT OR Apache-2.0 | False |  |
| strsim | 0.11.1 | 1.56 | MIT | False |  |
| strum_macros | 0.28.0 | 1.71 | MIT | False |  |
| subtle | 2.6.1 | ? | BSD-3-Clause | False |  |
| syn | 2.0.119 | 1.71 | MIT OR Apache-2.0 | False | clone-impls, default, derive, extra-traits, full, parsing, printing, proc-macro |
| syn | 3.0.10 | 1.71 | MIT OR Apache-2.0 | False | clone-impls, default, derive, extra-traits, fold, full, parsing, printing, proc-macro, visit, visit-mut |
| sync_wrapper | 1.0.3 | ? | Apache-2.0 | False | futures, futures-core |
| synstructure | 0.14.0 | 1.71 | MIT | False | default, proc-macro |
| tap | 1.0.1 | ? | MIT | False |  |
| tar | 0.4.47 | 1.65 | MIT OR Apache-2.0 | False |  |
| target-lexicon | 0.13.6 | ? | Apache-2.0 WITH LLVM-exception | True | default |
| tempfile | 3.27.0 | 1.63 | MIT OR Apache-2.0 | False | default, getrandom |
| termcolor | 1.4.1 | ? | Unlicense OR MIT | False |  |
| text-size | 1.1.1 | ? | MIT OR Apache-2.0 | False |  |
| thiserror | 1.0.69 | 1.61 | MIT OR Apache-2.0 | True |  |
| thiserror | 2.0.21 | 1.77 | MIT OR Apache-2.0 | True | default, std |
| thiserror-impl | 1.0.69 | 1.61 | MIT OR Apache-2.0 | False |  |
| thiserror-impl | 2.0.21 | 1.77 | MIT OR Apache-2.0 | False |  |
| time | 0.3.55 | 1.88.0 | MIT OR Apache-2.0 | False | macros, parsing |
| time-core | 0.1.9 | 1.88.0 | MIT OR Apache-2.0 | False |  |
| time-macros | 0.2.32 | 1.88.0 | MIT OR Apache-2.0 | False | parsing |
| tinystr | 0.8.5 | 1.82 | Unicode-3.0 | False | zerovec |
| tinyvec | 1.13.3 | ? | Zlib OR Apache-2.0 OR MIT | False | alloc, default |
| tokio | 1.54.2 | 1.85 | MIT | False | bytes, default, io-std, io-util, libc, macros, mio, net, rt, rt-multi-thread, socket2, sync, time, tokio-macros, windows-sys |
| tokio-macros | 2.7.2 | 1.71 | MIT | False |  |
| tokio-rustls | 0.26.6 | 1.71 | MIT OR Apache-2.0 | False | ring, tls12 |
| tokio-util | 0.7.20 | 1.85 | MIT | False | codec, default, libc |
| toml | 0.9.12+spec-1.1.0 | 1.76 | MIT OR Apache-2.0 | False | default, display, parse, serde, std |
| toml_datetime | 0.7.5+spec-1.1.0 | 1.76 | MIT OR Apache-2.0 | False | alloc, serde, std |
| toml_parser | 1.1.7+spec-1.1.0 | 1.85 | MIT OR Apache-2.0 | False | alloc, std |
| toml_writer | 1.2.0+spec-1.1.0 | 1.85 | MIT OR Apache-2.0 | False | alloc, std |
| tower | 0.5.3 | 1.64.0 | MIT | False | futures-core, futures-util, pin-project-lite, retry, sync_wrapper, timeout, tokio, util |
| tower-http | 0.6.11 | 1.64 | MIT | False | follow-redirect, futures-util, tower |
| tower-layer | 0.3.3 | ? | MIT | False |  |
| tower-service | 0.3.3 | ? | MIT | False |  |
| tracing | 0.1.45 | 1.71.0 | MIT | False | attributes, default, std, tracing-attributes |
| tracing-attributes | 0.1.32 | 1.71.0 | MIT | False |  |
| tracing-core | 0.1.37 | 1.71.0 | MIT | False | std |
| tree-sitter | 0.26.13 | 1.77 | MIT | True | default, std |
| tree-sitter-javascript | 0.25.0 | ? | MIT | True |  |
| tree-sitter-language | 0.1.9 | 1.90 | MIT | True |  |
| tree-sitter-python | 0.25.0 | ? | MIT | True |  |
| tree-sitter-typescript | 0.23.2 | ? | MIT | True |  |
| try-lock | 0.2.5 | ? | MIT | False |  |
| typenum | 1.20.1 | 1.41.0 | MIT OR Apache-2.0 | False |  |
| unicode-general-category | 1.1.0 | ? | Apache-2.0 | True |  |
| unicode-ident | 1.0.27 | 1.71 | (MIT OR Apache-2.0) AND Unicode-3.0 | False |  |
| unicode-normalization | 0.1.26 | 1.36 | (MIT OR Apache-2.0) AND Unicode-3.0 | False |  |
| unicode-width | 0.2.3 | 1.66 | MIT OR Apache-2.0 | False | cjk, default |
| untrusted | 0.9.0 | ? | ISC | False |  |
| url | 2.5.9 | 1.63 | MIT OR Apache-2.0 | False | default, std |
| utf8_iter | 1.1.0 | 1.83 | Apache-2.0 OR MIT | False |  |
| utf8parse | 0.2.2 | ? | Apache-2.0 OR MIT | False | default |
| utf_types | 1.0.0 | 1.83 | Apache-2.0 OR MIT | False |  |
| uuid | 1.29.3 | 1.89.0 | Apache-2.0 OR MIT | False | default, rng, std, v4 |
| version_check | 0.9.5 | ? | MIT/Apache-2.0 | False |  |
| walkdir | 2.5.1 | ? | Unlicense/MIT | False |  |
| walrus | 0.29.1 | 1.88 | MIT/Apache-2.0 | False |  |
| walrus-macro | 0.26.1 | ? | MIT/Apache-2.0 | False |  |
| want | 0.3.2 | ? | MIT | False |  |
| wasm-encoder | 0.245.1 | 1.82.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | False | component-model, default, std |
| wasm-encoder | 0.254.2 | 1.85.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | False | component-model, default, std |
| wasmparser | 0.245.1 | 1.82.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | False | component-model, default, features, hash-collections, serde, simd, std, validate |
| wasmparser | 0.254.2 | 1.85.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | False | component-model, features, serde, simd, std, validate |
| wasmprinter | 0.254.2 | 1.85.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | False | component-model, default, validate |
| wasmtime | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | cranelift, once_cell, runtime, std, wasmtime-jit-icache-coherence |
| wasmtime-environ | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False | compile, component-model, gc, gc-copying, gc-drc, gc-null, stack-switching, std, threads |
| wasmtime-internal-component-util | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| wasmtime-internal-core | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | serde, std |
| wasmtime-internal-cranelift | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | pulley |
| wasmtime-internal-fiber | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | std |
| wasmtime-internal-jit-debug | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | std |
| wasmtime-internal-jit-icache-coherence | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| wasmtime-internal-unwinder | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | True | cranelift, default |
| wasmtime-internal-versioned-export-macros | 48.0.12 | 1.95.0 | Apache-2.0 WITH LLVM-exception | False |  |
| webpki-roots | 1.0.12 | 1.71 | CDLA-Permissive-2.0 | False |  |
| winnow | 0.7.15 | 1.65.0 | MIT | False |  |
| winnow | 1.0.5 | 1.65.0 | MIT | False |  |
| writeable | 0.6.4 | 1.82 | Unicode-3.0 | False |  |
| wyz | 0.5.1 | ? | MIT | False |  |
| yara-x | 1.25.0 | 1.95.0 | BSD-3-Clause | True | constant-folding, exact-atoms, fast-regexp |
| yara-x-macros | 1.25.0 | 1.95.0 | BSD-3-Clause | False |  |
| yara-x-parser | 1.25.0 | 1.95.0 | BSD-3-Clause | False | serde |
| yoke | 0.8.4 | 1.82 | Unicode-3.0 | False | derive, zerofrom |
| yoke-derive | 0.8.4 | 1.82 | Unicode-3.0 | False |  |
| zerofrom | 0.1.8 | 1.71.1 | Unicode-3.0 | False | derive |
| zerofrom-derive | 0.1.8 | 1.71.1 | Unicode-3.0 | False |  |
| zeroize | 1.9.2 | 1.85 | Apache-2.0 OR MIT | False | alloc, default |
| zerotrie | 0.2.5 | 1.82 | Unicode-3.0 | False | yoke, zerofrom |
| zerovec | 0.11.9 | 1.83 | Unicode-3.0 | False | derive, yoke |
| zerovec-derive | 0.11.7 | 1.83 | Unicode-3.0 | False |  |
| zmij | 1.0.23 | 1.71 | MIT | True |  |
