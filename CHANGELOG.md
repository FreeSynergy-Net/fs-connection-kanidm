# Changelog

## 0.1.0

- (AI-written, Claude Sonnet 5.5) The live run reads the four release files ONCE (`stage_release`: one open handle each, a link or a file of another kind refused, 0600 copies in a folder of the run root); the signature, the digest and the unpacking work on the copies only. A `RunGuard` removes the run root and the lock and stops only the own child on EVERY way out (a `?` after the start no longer leaves `tls/key.pem` or the lock); the server log goes into the records through `log_for_records` (withheld when it holds a secret of the run). `gpg` is taken from an absolute place (`gpg_program`). `toml` 1 and `sha2` 0.11.
- Scaffold of the repo (AI-written, Claude Sonnet 5.5): licences, check, windows and release callers, README and the cards in CHECKLIST.md.
- New crate `fs-connection-kanidm-live` (AI-written, Claude Sonnet 5.5): the server part of the throwaway live run of the signed Kanidm release: run directory and XDG dirs below one root, the signature (gpg in its own home) and digest checks, the rendered configuration with a port from port 0, throwaway certificates, a child known by pid, start time and program and signalled only while all match, one record file that holds no secret, and the example `live_run` that a runner calls. Rows for every pure part.
