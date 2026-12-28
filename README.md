# fs-connection-kanidm

The connection to Kanidm for FreeSynergy: it brings a Kanidm server to the state the groups of FreeSynergy decide (groups decide, Kanidm never decides) and mirrors people as accounts, through Kanidm's own client library, unchanged.

**Status: scaffold, no code yet.** The adapter steps KA-0 and KA-1 of the old repo `fs-lib-identity` are to be carried here (the old library is not continued: the rule is no library, a connection to an external service is a connection). The carry waits for two core-line contracts that do not exist yet; see CHECKLIST.md.

Written with AI help (Claude Sonnet 5.5). Licence: Apache-2.0 or MIT.

## The live run

`crates/fs-connection-kanidm-live` is the server part of the throwaway live run of the signed Kanidm release (paper `PAPER-kanidm-live-run-c8-2026-12-28.md`): its own run directory with its own XDG dirs, a loopback port, throwaway certificates, a child that is killed by its own pid only, and one record file. The example `live_run` is what a runner calls. The adapter of the connection is not carried yet (cards CK-1 and CK-2).
