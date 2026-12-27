## Summary

<!-- What problem does this PR solve, and why? Link related issues (e.g. "Fixes #123"). -->

## Changes

<!-- Files and behavior changed. Keep the PR focused; call out anything reviewers should examine closely. -->

## Tests

<!-- List the commands you ran and their results. -->

- [ ] `gofmt -l .` (no output)
- [ ] `go vet ./...`
- [ ] `go test -count=1 ./...`
- [ ] `go test -race -count=1 ./...`

New or updated tests:

<!-- Describe tests added or changed. For new vectors or test data, cite the upstream source, version/date, license, and how SHA256SUMS and notices were updated (see docs/TEST_INVENTORY.md and docs/THIRD_PARTY_NOTICES.md). -->

## Documentation

- [ ] No documentation changes needed
- [ ] Updated docs (list them: e.g. `README.md`, `docs/API.md`, `docs/CLI.md`, `docs/SPEC_COMPLIANCE.md`, `docs/COMPATIBILITY.md`, `SECURITY.md`)

## Compatibility and API

Does this change any of the following? Check all that apply.

- [ ] Public API (exported identifiers, signatures, or contracts)
- [ ] Sentinel errors or their fixed `fpe:` texts / `errors.Is` behavior
- [ ] CLI flags, stdin/stdout formats, or exit codes
- [ ] Key-file format
- [ ] FF1 algorithm output for identical key, radix/alphabet, tweak, and input
- [ ] Validation rules or accepted inputs
- [ ] Minimum Go version

- [ ] This PR contains no breaking change.
- [ ] This PR contains a breaking change (describe it and the major-version plan per `docs/COMPATIBILITY.md` §7-8).

## Security

- [ ] Validation and error behavior follow `docs/API.md` (strict profile; no new panics; no secrets in errors)
- [ ] No key, tweak, plaintext, or ciphertext material in logs, errors, CLI argv, or test output
- [ ] No new constant-time or certification claims; non-claims in `SECURITY.md` remain accurate
- [ ] Dependencies remain Go standard library only (no new `require` lines, CGO, assembly, or build tags)

## Checklist

- [ ] PR is focused and excludes unrelated changes
- [ ] Expected outputs, goldens, and test vectors were not modified to make tests pass; no tests skipped or deleted
- [ ] New test data has documented provenance and compatible licensing; notices and checksums updated as needed
- [ ] Documentation updated for user-visible changes
- [ ] No secrets, keys, or private data in commits, diff, or PR description
- [ ] No benchmark or performance claims added in this project phase (existing benchmarks are retained)
