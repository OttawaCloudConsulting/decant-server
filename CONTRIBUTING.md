# Contributing to decant

Contributions are welcome. This page covers the legal side: what licence your contribution is under, and how you confirm you may contribute it.

To report a bug, use **Report a bug** in Decant Desktop or the Decant Server web console, or read the [Report a bug guide](https://ottawacloudconsulting.github.io/decant-docs/report-a-bug/) for what is shared and how to collect logs. Report suspected security vulnerabilities privately through [SECURITY.md](SECURITY.md).

## Licence of contributions

decant is licensed under the GNU Affero General Public License, version 3 or any later version (`AGPL-3.0-or-later`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).

You keep the copyright in what you contribute. By contributing, you license your work to the project and to everyone who receives it under `AGPL-3.0-or-later`. There is no contributor licence agreement and no copyright assignment.

Some files hold the work of others and keep its licence. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists them. `internal/vercmp/maven.go`, and the two lists of Maven test versions in `scripts/vercmp-crosscheck/maven.go`, are under Apache-2.0, and changes to them are contributed under Apache-2.0. `scripts/slice-e2e/seedaudit/pyrand.go` is under PSF-2.0, and changes to it are contributed under PSF-2.0. Test data recorded from other projects stays under its own terms.

## Sign your commits off

Every commit must carry a `Signed-off-by` line with your real name and an email address you can be reached at:

```text
Signed-off-by: Ada Lovelace <ada@example.org>
```

`git commit -s` adds it. The line states that you agree to the Developer Certificate of Origin, version 1.1, for that commit:

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

If your employer owns what you write, get its permission before you sign off.

## Code and data from other projects

Do not copy code, tests, data or text from another project into a contribution unless its licence allows use in an `AGPL-3.0-or-later` project. MIT, BSD, ISC and Apache-2.0 do. GPL-2.0-only does not. Never copy from a proprietary product, a decompiled binary or a private document.

When a contribution does include such material:

- Say so in the pull request, with the source and its licence.
- Keep the original copyright and licence notices.
- Add an entry to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

If a tool generated part of your contribution, you are still the one who certifies that it may be submitted. Check that it does not reproduce someone else's code.

## New dependencies

CI checks the Go modules of the main module and of `scripts/oidc-diff`, and the console's npm lockfile. It accepts a dependency only under MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, the Unlicense or CC0-1.0, and for Go modules also SQLite's blessing. Anything else needs a written approval in the pull request and an entry in the workflow's ignore list. CI does not check the lockfiles under `scripts/vercmp-crosscheck` and `scripts/slice-e2e`, which are not shipped, or the licences inside the Trivy binary.

The container image build collects the licence files of every Go module in the shipped binaries. It fails if a module has no licence text, so a new dependency without one cannot ship.
