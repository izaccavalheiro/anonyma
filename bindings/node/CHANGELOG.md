# Changelog

All notable changes to `anonyma-native` are documented in this file. The package follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) independently of `anonyma`.

## [Unreleased]

## [0.1.1] — 2026-11-30

A security fix: personal data written in fullwidth characters is detected.

### Security

- **Fullwidth characters no longer hide personal data from the detectors.** Text written with
  fullwidth forms (U+FF01–U+FF5E), such as `alice＠example.com` or `４１１１ １１１１ １１１１ １１１１`,
  and with the ideographic space (U+3000) passed through the Rust core's detectors unredacted,
  although it reads as ASCII to people and to language models. The core now folds these characters
  to ASCII before detection, as anonyma does, and reports each match at the offsets of the original
  text. A detected value is reported in its ASCII form; the replaced span covers the original
  characters. Reported by Vishal Suwalka (vsuwalka01).

## [0.1.0] — 2026-11-24

anonyma on its Rust core, for Node.js: the same results, 2.4 to 2.9 times faster on single texts and
7 times on batches.

### Added

- `createEngine(options)`: `detect`, `anonymize`, `detectBatch` and `anonymizeBatch` on the Rust
  core, with anonyma's result shapes and offsets in UTF-16 code units; options the core does not
  run throw a `NativeOptionsError`.
- `call()` and `Vault`: the core's JSON API.
