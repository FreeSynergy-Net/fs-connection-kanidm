# Changelog

## Unreleased

- Scaffold of the repo (AI-written, Claude Sonnet 5.5): licences, check, windows and release callers, README and the cards in CHECKLIST.md.
- New crate `fs-connection-kanidm-live` (AI-written, Claude Sonnet 5.5): the server part of the throwaway live run of the signed Kanidm release: run directory and XDG dirs below one root, the signature (gpg in its own home) and digest checks, the rendered configuration with a port from port 0, throwaway certificates, a child known by pid, start time and program and signalled only while all match, one record file that holds no secret, and the example `live_run` that a runner calls. Rows for every pure part.
