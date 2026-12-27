# Support

`fpe` is a small, maintainer-led open-source project (Apache License 2.0).
Support is provided on a best-effort basis by the maintainer; there is no SLA,
guaranteed response time, or commercial support offering.

## Before you ask

Please read the documentation first. Most questions about the API, validation
rules, CLI behavior, and compatibility are answered there:

- [README.md](README.md) — overview, installation, quick start, and CLI basics
- [docs/API.md](docs/API.md) — public API, validation order, error model, and contracts
- [docs/CLI.md](docs/CLI.md) — CLI usage, flags, formats, and exit codes
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — SP 800-38G profile, interoperability, and versioning policy
- [docs/SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md) — specification compliance profile
- [SECURITY.md](SECURITY.md) — threat model, security properties, and non-claims
- [docs/RELEASE.md](docs/RELEASE.md) — release engineering and artifact verification

Also search the existing GitHub issues before opening a new one.

## Bugs and feature requests

Use [GitHub Issues](https://github.com/FachengG/fpe/issues):

- **Bug reports** — open an issue with the **Bug report** template. Include the
  fpe version or commit, your Go version (`go version`), OS and architecture,
  whether you are using the Go library or the CLI, a minimal reproducible
  example, and relevant stderr. Redact everything.
- **Usage questions and feature ideas** — open an issue with the
  **Feature request** template, stating the question or idea in the use-case
  field (blank issues are disabled so that every report starts with the right
  template). Note that v1 implements FF1 only, keeps the public API minimal,
  and avoids breaking changes; see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

### Never include secrets

Do not include any of the following in an issue, comment, or example:

- real keys (including key files) or secrets;
- real plaintext or real ciphertext of sensitive data;
- real tweaks associated with production data;
- full logs or dumps that may contain any of the above.

Use synthetic data and example-only keys and tweaks. If you must show output,
show only the minimum redacted stderr needed to explain the problem.

## Security vulnerabilities

**Do not open a public issue, pull request, or discussion for a security
vulnerability.** Follow [SECURITY.md](SECURITY.md) and report privately through
GitHub's private vulnerability reporting:

<https://github.com/FachengG/fpe/security/advisories/new>

Reports are handled privately on a best-effort basis, with no SLA or guaranteed
response time. Use synthetic test keys only; never send production keys or
sensitive data in a report.

## Supported versions

The repository is currently pre-release (v0.x, before the first tagged
release). Until the first tagged release, only the latest commit on the `main`
branch is supported; there are no backports to older commits, and a fix may
require updating to the latest `main`.

After the first tagged release (v1 and later), the latest minor release line is
supported (for example, the newest `v1.x` line), with fixes made in the latest
minor release. The minimum Go version is Go 1.26.0 for v1. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the full versioning and
compatibility policy.

## Scope of support

The maintainer can help with questions about documented behavior, bug reports
with a reproducible example, and review of well-scoped pull requests. Support
does not include debugging private applications, custom deployments, or
third-party integrations, and no compatibility, security, or compliance
guarantee is offered beyond what the documentation states.
