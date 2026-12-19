# ADR 0003 — Deterministic Secret Detection Engine

- Status: Accepted
- Date: 2026-12-18
- Career: 4
- Rule set version: `1.0.0`

## Context

Career 4 requires a deterministic secret detector with positive/negative tests
per released rule, optional documented high-entropy heuristics, exclusion
configuration with visible warnings, redaction before any output/persistence,
and measured false positives on a representative fixture set. Raw secret values
must never appear in reports, logs or terminal output.

## Decision

1. **New crate `crates/rss-secrets`** implements `rss_core::Engine` for
   repository targets with engine name `secrets`. It depends on `rss-core`,
   `regex`, `serde`, `async-trait`, `sha2`, and `hex` (no network, no unsafe).
2. **Twelve released rules** (`RSS-SECRET-001`…`012`) use compiled Rust `regex`
   patterns evaluated line by line. Provider-specific patterns (AWS, GitHub
   classic and fine-grained, GitLab, Slack, Stripe live, Google, JWT, PEM
   private key header, Bearer) are high-confidence except medium-confidence JWT
   and Bearer. One generic assignment rule and one entropy heuristic cover
   broader cases. Full catalogue and bounds are in `docs/SECRET_RULES.md`.
3. **Overlap precedence**: pattern rules outrank generic assignment, which
   outranks entropy; the first selected non-overlapping candidate wins. This
   keeps one actionable finding per literal/span without leaking raw values.
4. **Entropy heuristic** (`RSS-SECRET-012`) is opt-in by configuration
   (`entropy_enabled`, default true), with validated thresholds
   (`entropy_threshold` 3.0–8.0, `entropy_min_length` 8–1024), ASCII
   token-like quoted literals only, mixed lower/upper/digit, ≥10 distinct
   characters, placeholder filters, and manifest/lockfile exclusion.
5. **Evidence never carries raw values.** Matched values are converted to a
   truncated SHA-256 fingerprint via `Redactor::fingerprint`; evidence contains
   a fixed non-disclosing summary plus `fingerprint`, `detection` and
   `rule_version` attributes. Finding IDs derive deterministically from rule,
   location and fingerprint. The central `Redactor` runs again over the
   complete report before CLI output.
6. **Exclusions** use existing `SecretsConfig` fields:
   `exclusions` (rule ids) and `exclude_paths` (discovery glob semantics,
   compiled as a `RegexSet`). Unknown rule ids and active exclusions/path
   exclusions/disabled entropy produce structured diagnostics; configured
   values are redacted before appearing in diagnostic messages.
7. **CLI `rss scan`** wires the engine end-to-end: discovery → orchestrator →
   JSON or text report; progress on stderr; redaction and control-character
   escaping on all text; Ctrl-C cancellation; completed scan exits `0`, other
   scan statuses exit `3`, invalid usage/config exits `2`. CI fail-on policy
   remains Career 8 per roadmap.

## Alternatives considered

- **gitleaks/trufflehog integration**: heavier external dependency, license and
  rule-supply-chain review, and harder to guarantee our redaction/evidence
  contract. Rejected for initial native rules; patterns remain documented and
  extensible.
- **Entropy over every token**: unacceptable false-positive volume and could
  flag package integrity hashes/URLs; rejected in favor of quoted mixed-class
  literals outside manifests/lockfiles.
- **Showing masked prefix/suffix**: leaks partial credential material and
  complicates guarantee of "no raw form"; rejected for fingerprint-only
  evidence.
- **Multi-line/streaming regex or Aho-Corasick library**: unnecessary for the
  initial catalogue and increases dependency surface; line-oriented regex is
  linear-time and deterministic. Revisit if rule volume grows.

## Consequences and limitations

- Small synthetic evaluation corpora show 12/12 recall and 0 false positives
  across 8 benign files; real repositories may contain literal fixtures and
  documentation examples that trigger medium-confidence rules, requiring
  exclusions.
- Rules match shapes only, do not verify credentials, do not inspect git
  history, binary files, archives, obfuscated/split values or multi-line
  secrets beyond PEM header detection.
- Config exclusions and entitlement behavior are visible only via diagnostics;
  there is no per-file excluded list to avoid noisy output.
- `rss scan` currently always runs the secrets engine (subject to
  `scan.disabled_engines`); future engines plug into the same orchestrator.
- Policy-based exit code `1` and SARIF/HTML reporting are deferred to Career 8.
