# Contributing

[Русский](CONTRIBUTING.md) | **English**

Start with an engineering problem, anonymized example and measurable acceptance criteria. Non-programmers
can contribute examples, testing, requirements and documentation. Propose a project in hub Issues, then use
app-template for a new application; existing C# applications keep their current architecture and build tools.

Work in a fork/branch and submit a focused pull request. Read AGENTS.md first. Document inputs, outputs,
units, coordinate/sign conventions, permissions, methodology, limitations and licensing. AI may help produce
the specification, architecture, implementation, tests and PR, but cannot approve its own changes.

Python infrastructure: install requirements-dev.lock with --require-hashes, run pytest, Ruff, metadata/workflow
validation, secret_scan.py, Bandit (MEDIUM/HIGH gate) and pip-audit. C# applications: run test.cmd and
tools/smart-mesher/build.cmd test on Windows with .NET Framework 4.8. Live solver checks use the documented
manual integration procedure and a separately licensed installation, with synthetic data only.

Engineering changes need reproducible references, boundary cases, explicit tolerances and independent
technical/engineering conclusions for the exact commit. Software tests do not establish engineering validity.
Author claims in app.yaml do not grant catalog admission. Preview apps remain experimental until verified.

Contributions to original materials are Apache-2.0; submit only work you are entitled to license. Do not include
secrets, private project files, closed standards or proprietary SDKs. Report vulnerabilities through private
vulnerability reporting; if unavailable, ask the owner for a private channel without disclosing exploit details.
