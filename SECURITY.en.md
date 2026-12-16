# Security policy

[Русский](SECURITY.md) | **English**

The project is in owner-approved Bootstrap until 2026-12-30. Independent security and engineering reviewers
are not yet appointed. No engineering certification or complete malware audit is claimed.

Use GitHub Security → Report a vulnerability when enabled. Otherwise ask the owner for a private reporting
channel without posting exploit details or secrets publicly. Target acknowledgement is seven days; there is
no guaranteed SLA. Supported code is the latest main version; previews have explicit limitations.

Project data stays local by default. No hidden telemetry or paid AI API is enabled. External PR code runs on
temporary GitHub-hosted runners without secrets or retained checkout credentials. A BASE-only policy job
reads candidate bytes and posts a scoped commit status; it never executes candidate code.

Hash-pinned actions/dependencies, static analysis, dependency advisories and secret scans reduce risk but
cannot prove safety. Review requested permissions and use synthetic examples before production work.
If exposure is suspected, stop use, record version/hash and revoke affected credentials through their provider.
Independent engineering verification and licensed solver integration acceptance remain separate requirements.
