# Security policy

## Reporting a problem

Please don't open a public issue for a security problem. Report it privately
through GitHub's **Report a vulnerability** button on the repository's
Security tab. Include the steps to reproduce it and what you expected to
stay hidden.

## What Need2Know protects against, and what it doesn't

Need2Know is a best-effort privacy layer, not a security boundary. It hides
the values its detectors recognize before Claude sees them, and it keeps the
real values in memory only, never on disk or in logs.

It does not protect against:

- values the detectors don't recognize, including prefixed secret variables
  such as `DB_PASSWORD=` and credentials inside URLs;
- a model that recovers hidden values on purpose, for example by moving a
  placeholder to a new context, confirming guesses, or calling
  `report_wrong_redaction`;
- Claude reaching the same files another way, such as a shell or another
  filesystem server;
- a `NEED2KNOW_ROOT` that is too broad, such as your home folder.

See [Limitations](README.md#limitations) for details. Reports that improve any
of these are welcome.
