# Changelog

All notable changes to `anonyma` for Python are documented in this file. The package follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) independently of the npm package
`anonyma`, and is released from tags `python-v<version>`. While it is at 0.x, a minor version may
change its API.

## [Unreleased]

## [0.1.0a9] — 2026-11-30

A security fix: personal data written in fullwidth characters is detected.

### Security

- **Fullwidth characters no longer hide personal data from the detectors.** Text written with
  fullwidth forms (U+FF01–U+FF5E), such as `alice＠example.com` or `４１１１ １１１１ １１１１ １１１１`,
  and with the ideographic space (U+3000) passed through the Rust core's detectors unredacted,
  although it reads as ASCII to people and to language models. The core now folds these characters
  to ASCII before detection, as anonyma does, and reports each match at the offsets of the original
  text. A detected value is reported in its ASCII form; the replaced span covers the original
  characters. Reported by Vishal Suwalka (vsuwalka01).

## [0.1.0a8] — 2026-11-24

Small batches no longer cost more than one call per text.

### Changed

- Small batches are no longer slower than one call per text: a batch whose work fits in one piece
  runs on the calling thread instead of waking the thread pool, and a batch is cut into one piece
  per thread (4 KB to 32 KB each) so that every core has work. On 200-byte log lines, a batch of 2
  costs 49 µs instead of 114 µs, and a batch of 256 costs 1.3 ms instead of 4.0 ms (4-core laptop).

## [0.1.0a7] — 2026-11-24

pandas and Polars columns in one batch call.

### Added

- `anonyma.pandas.anonymize_series()` and `detect_series()`, and `anonyma.polars.anonymize_series()`
  and `anonymize_expr()`: a column of text in one batch call, rows that are not strings (or null)
  left as they are, the index and name kept. On 100,000 log lines, 5.9 µs per row against 59.7 for
  `Series.map(engine.anonymize)`. Extras: `anonyma[pandas]`, `anonyma[polars]`.

## [0.1.0a6] — 2026-11-23

The same results, faster: with every category, 1 MB of log text costs 114 ns per byte instead of 194.

### Changed

- Detection reads long texts faster with the same results: the patterns of national-id, passport,
  bank-account, tax-id, tracking-number, health-insurance, medical-record, company-registration,
  drivers-license, license-plate and prescription that begin with a word boundary are tried only
  where one can start (a run of digits or capitals long enough), instead of each scanning the whole
  text. With every category, 1 MB of log text costs 137 ns per byte instead of 194.
- Whether a label comes shortly before a value is now found by binary search among the labels of
  the text, instead of by checking every label for every candidate value: the same results, and
  1 MB of log text with every category costs 114 ns per byte instead of 139.

## [0.1.0a5] — 2026-11-23

Batches, on every core, and a fix for long texts with capital letters, which took quadratic time.

### Added

- `Anonyma.detect_batch(texts)` and `Anonyma.anonymize_batch(texts)`: `detect()` and `anonymize()`
  on each text, in order, in one call with the GIL released. Short texts are joined, scanned once
  and split back, as the TypeScript package's `detectBatch()` does: the same results, at about half
  the cost per text for log lines and rows.
- `detect_batch()` and `anonymize_batch()` spread a batch over every core (rayon): on 4 cores,
  200-byte texts cost about 15 µs each in a batch of 1,000, against 37–40 µs on one core.

### Changed

- Detection skips the patterns that count only after a label (generic account, member and record
  numbers, ten national-id formats, ...) when the text holds no such label. Results are unchanged;
  a call on a 200-character text without labels takes about 30% less time.

### Fixed

- Detecting addresses, names, phone numbers, IBANs, IPv4 addresses and US SSNs in a text with
  capital letters took time and memory proportional to the length of the text times the number of
  candidates: each candidate lower-cased the whole text again. A 119 KB text with 1,000 labelled
  addresses allocated 240 MB; it now allocates a few times its own size. Long untrusted text can
  no longer make detection quadratic this way.
- With presets, a rule for a category the presets do not cover now adds that category; it was
  ignored. The rules of the other categories still override the presets' strategies
  ([#47](https://github.com/izaccavalheiro/anonyma/issues/47)).
- Card numbers written in groups no longer include the space or hyphen after them when a word
  follows ([#48](https://github.com/izaccavalheiro/anonyma/issues/48)).
- Twelve digits in groups of four that are part of a longer number written in groups (a card number)
  are no longer reported as an Aadhaar number
  ([#49](https://github.com/izaccavalheiro/anonyma/issues/49)).

## [0.1.0a4] — 2026-11-23

The same results as 0.1.0a3, in one pass over the text: long texts with many values no longer take
seconds.

### Fixed

- Detection, `scan()`, anonymization and tokenization took time proportional to the length of the
  text times the number of matches, seconds for a megabyte with thousands of values: offsets were
  converted to code points by counting from the start of the text for each match, and every
  replacement moved the rest of the text. Both now take one pass over the text.

## [0.1.0a3] — 2026-11-23

The Rust core detects all 27 categories and serves every preset in full, CCPA included, with no
`allow_partial=True`. It also runs the span engine of the TypeScript package, `scan()`. It passes
all 282 cases of the conformance suite.

### Added

- Detection of `api-key` (AWS, Stripe, GitHub, Slack, Google, `sk-` keys, JSON Web Tokens, and
  labelled tokens), `tracking-number` (UPS, Amazon, USPS, DHL, labelled numbers) and
  `case-number` (US federal case numbers, labelled case numbers). The Rust core detects all 27
  categories, and every preset, CCPA included, works without `allow_partial=True`.
- `scan()`: the span engine of the TypeScript package (`compilePipeline(...).scan()`), with its
  precise detectors: e-mail addresses (and obfuscated ones in aggressive mode), SSNs (Unicode
  dashes, after a label, bare ones in aggressive mode), IBANs (each country's length), IPv4
  addresses (not netmasks, versions or section numbers), IPv6 addresses (not MAC-style
  identifiers or scopes) and payment cards (issuer ranges and groupings; masked cards in
  aggressive mode). The redaction labels are allow-listed, and overlaps are resolved by covering:
  a weaker detection keeps the characters no stronger one claims, as residual spans.

## [0.1.0a2] — 2026-11-23

The Rust core detects 24 of the 27 categories, with every validator, and serves every preset but
CCPA in full: `Anonyma(presets=["lgpd", "hipaa"])` needs no `allow_partial=True`. It passes all
234 cases of the conformance suite. Built with PyO3 0.30.

### Added

- Detection of `phone` (North American, international, and the national formats of Brazil,
  France, the United Kingdom, Spain, Italy and German-speaking countries; seven-digit numbers in
  aggressive mode), `url`, `date-of-birth`, `name` (after a greeting, a title or a context keyword)
  and `address` (US, European and Brazilian streets, UK postcodes, post office boxes, labelled
  addresses), ported to the Rust core and conformance-tested.
- Detection of `national-id` in full (twenty country formats, and check digits in strict mode),
  `passport` and `drivers-license`; the validators `nhs`, `npi`, `imei`, `dea`, `vin`, `nino`,
  `aadhaar`, `bsn`, `pt-nif`, `es-dni`, `it-fiscal-code`, `fr-nir`, `cn-resident-id`, `au-tfn` and
  `se-personnummer`.
- Detection of `cryptocurrency`, `social-media`, `medical-record`, `health-insurance`,
  `prescription`, `vin` (with its aggressive variant), `license-plate` and `company-registration`.
- Every preset but CCPA (which needs `api-key`) works without `allow_partial=True`: GDPR, LGPD,
  HIPAA, PIPEDA, PCI-DSS, SOX and FERPA.

## [0.1.0a1] — 2026-11-23

First release, an alpha. Wheels for CPython 3.10 and later (stable ABI) on Linux (x86_64,
aarch64), macOS (x86_64, arm64) and Windows (x64). No runtime dependencies.

### Added

- `Anonyma`: detection and anonymization on the Rust core (`anonyma-core`), configured with
  presets (`Anonyma(presets=["lgpd", "hipaa"])`, combined by protection), categories, a strategy
  per category (`redact`, `mask`, `pseudonymize`), aggressive and strict detection.
- `shield_prompt()` and `restore()`: vault tokens (`{{EMAIL_1}}`) for LLM prompts, numbered across
  the turns of a conversation, restored whole (`{{PERSON_1}}` never inside `{{PERSON_10}}`).
- `Anonyma.tokenize()` and `detokenize()`: classic tokens (`[EMAIL_0001]`) with their mapping.
- `validate()`: the checksums `luhn`, `verhoeff`, `iban`, `cpf`, `cnpj` (numeric and
  alphanumeric), `aba-routing` and `pix`.
- `ReceiptIssuer`: anonymization receipts signed with HMAC-SHA-256, holding category counts and
  digests, never the data; `canonicalize()` and `sha256_hex()`.
- Integrations: `anonyma.integrations.chat` (OpenAI and Anthropic message lists),
  `anonyma.integrations.openai` (`shielded_chat_completions()`), and
  `anonyma.integrations.langchain` (`shield_and_restore()`, with `pip install 'anonyma[langchain]'`).
- Type hints throughout (`py.typed`); offsets in code points.

### Known limitations

- The Rust core detects `email`, `ipv4`, `ipv6`, `credit-card`, `ssn`, `iban`, `tax-id` and
  `bank-account` in full, and the CPF of `national-id`. Other categories (`name`, `phone`,
  `address`, ...) are not ported yet: asking for one raises `UnsupportedCategoriesError` unless
  `allow_partial=True`, so data is never let through silently. This is why every preset needs
  `allow_partial=True` for now.
- It passes 116 of the 121 cases of the conformance suite; the 5 it skips anonymize with a whole
  preset.
