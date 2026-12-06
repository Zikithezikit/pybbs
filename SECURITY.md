# Security policy

pybbs is cryptographic code. Please treat a possible weakness in it
accordingly.

## Supported versions

There is no release yet. Once 1.0.0 is out, the latest 1.x release is the
supported one.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub's private
vulnerability reporting:

> <https://github.com/Zikithezikit/pybbs/security/advisories/new>

It is also reachable from the repository's Security tab, under "Report a
vulnerability".

What helps:

- A description of the weakness and what you think its impact is.
- The affected version or commit, and the ciphersuite involved.
- A minimal reproduction with freshly generated keys. Please do not paste
  real key material, signatures over private data or undisclosed messages.
- For a timing finding: how you showed or estimated the leak (code path,
  compiler and version, measurement setup).

## Response

This is an independently maintained, unfunded project. Reports are
acknowledged on a best-effort basis, usually within a few days. Disclosure is
coordinated: you are kept informed, credited in the advisory if you wish, and
the advisory is published when a fix is released.
