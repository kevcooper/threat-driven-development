---
description: Vet a third-party package before adding it (publisher, age, maintainers, downloads, licence)
argument-hint: "<ecosystem>:<name>[@version] ..."
allowed-tools: Bash, Read
---

Run `python3 "${CLAUDE_PLUGIN_ROOT}/bin/tdd" dep-check $ARGUMENTS`.

Report to the user, leading with the trust signals: who publishes it, when it was first published,
and how many maintainers it has. Then the risk flags, downloads and licence. Say whether a
first-party or established alternative exists. Don't recommend adding a flagged package; lay out
the facts and let the user decide. Don't install anything. If they approve it in a Threat Driven
Development repo, record that with `tdd dep-allow` and update the supply-chain threat.
