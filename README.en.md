**English** | [Русский](README.md)

# freeCADelka Security

Reusable policies, local verification and GitHub administration tools, with a deterministic prototype of
the proposed AI Auditor. No LLM adapter or paid API is connected. The prototype inspects text patterns,
metadata and sensitive PR paths; it never executes candidate code or issues an engineering certificate.

Use `python tools/ecosystem.py audit ../app-template`, metadata/workflow validation and secret_scan.py.
The independent BASE policy reads PR blobs through GitHub's API, checks trusted reviewer pools and posts
an exact-HEAD commit status. External PR tests use temporary hosted runners and no secrets.

deploy.py defaults to an offline plan. Applying requires an owner account, reviewed publication manifest,
the exact organization and an explicit time-limited Bootstrap exception. Production requires real different
technical/engineering reviewers and removes the owner's main-branch bypass. Transfer tooling uses GitHub's
official repository transfer and verifies identity, history, refs and redirects against a full Git backup.

Read docs/deployment.md, docs/threat-model.md and docs/ai-auditor.md for operational limits. In particular,
the initial catalog admission registry remains empty until its independent verifier is implemented.
[Contributing](CONTRIBUTING.en.md) · [Security policy](SECURITY.en.md). Apache-2.0.
