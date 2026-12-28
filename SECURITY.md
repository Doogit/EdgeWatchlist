# Security policy

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's private vulnerability reporting on this repository: the **Security** tab, then **Report a vulnerability**.

Include what you found, how to reproduce it and what it affects. One person maintains this non-commercial project, so replies are best effort.

## Scope

In scope:

- Code in this repository: the matcher, the CLI, the web page, the Edge Functions, the database migrations and the GitHub Actions workflows.
- Anything that could send a user's inventory off their machine, expose a secret, or let someone write to the database or the published files.

Out of scope:

- A wrong verdict for a CVE. Open a normal issue with the CVE ID and the version; the CVE data is already public.
- Vulnerabilities in the vendors' products themselves. Report those to the vendor.

## Supported versions

Only `main` and the latest release on the [releases page](https://github.com/Doogit/EdgeWatchlist/releases) are supported.
