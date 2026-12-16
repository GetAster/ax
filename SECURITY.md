# Security policy

Report suspected vulnerabilities privately through
[Report a vulnerability](https://github.com/GetAster/ax/security/advisories/new)
on GitHub, or by email to **security@getaster.now**.
Please do not put exploit details, credentials or private message contents in a
public issue.

Include the ax version, operating system, affected command or service, the access
needed to reproduce the issue, and a minimal reproduction using disposable data.
Describe the expected and observed behavior and the potential impact. Redact
keys, tokens, personal information and unrelated logs.

Security fixes target the latest published release. When reporting a problem in
an older version, include that version so we can assess its impact. We do not
promise a response deadline or coordinated disclosure date in advance; we will
agree next steps with the reporter.

For the execution and identity boundaries, see [the security model](docs/security.md).
Exec grants authorize the caller to run programs under the target job account.
Request environment overrides can change program lookup or loader behavior in
that job, for example through `PATH` or `LD_PRELOAD` on Unix. Treat a grant for
the open execution profile as authority to run code with that account's access.
Messaging hook processes receive selected account and OS variables plus the
owner's explicit adapter environment.

For the pinned release key, what it signs and how a stale feed affects update
discovery, see [signing and freshness](docs/update.md#signing-and-freshness).
