# Reloading the egress configuration

The egress allow lists (where the gateway may connect to on behalf of agents, for SSH and Git LFS destinations and for the API proxy) can change while the gateway keeps running. A reload re-reads the configuration file the gateway started with, validates all of it and swaps the lists in one step. If anything is wrong, the lists in force stay as they are.

Nothing else is a source of these lists. No API, console or token can set them (ADR-0059), and a reload applies exactly what the file says (ADR-0069).

## Which keys reload

| Reloadable (no restart) | Restart only |
|---|---|
| `egress.allow_cidrs`, `egress.allow_special_cidrs`, `egress.source_addresses`, `git.lfs.allow_cidrs`, `git.lfs.allow_special_cidrs`, `api_proxy.allow_cidrs`, `api_proxy.allow_special_cidrs` | Every other key, for example `ssh.dial_timeout`, `ssh.ban.allow_cidrs`, `api_proxy.enabled`, `git.lfs.enabled`, the listeners, `mode`, `kek.*` and `data_dir`. |

- **All or nothing.** The whole file is validated first. If it is invalid, or it changes any restart-only key, nothing is applied. The rejection names the keys by path and never prints values.
- **Environment overrides** (`HALLPASS_EGRESS_*`, `HALLPASS_GIT_LFS_*`, `HALLPASS_API_PROXY_*`) apply on reload exactly as at startup. The environment of a running process does not change, so a key that the environment sets keeps that value whatever the file says. A reload that changes such a key reports it as shadowed. Keep the egress lists in the file.
- **`egress.source_addresses`** affects the certificates issued after the reload and the `from=` lines suggested after it. Certificates already issued keep their `source-address` until they expire, and `from=` lines already installed on destinations do not change.
- **Clients outside the egress guard are not affected:** OIDC discovery and the remote-backup S3 client (they have their own `allow_private_network`), the Slack and Telegram notifiers and the event shipper.
- **Stored addresses.** A server whose stored IP address the new policy denies stays in the inventory, and connections to it are refused. The reload reports how many such servers there are, not which.
- **A configuration file is required.** A gateway started without a file (only `HALLPASS_*` variables) has nothing to re-read. A `SIGHUP` to such a gateway is rejected with `read_error` ("no configuration file to reload"), recorded and audited as a failed reload. `hallpass reload` itself needs a file too: with neither `--config` nor `HALLPASS_CONFIG` it exits 2 (usage error) and signals nothing.
- **Size.** Files over 1 MiB are refused.

## How to reload

| Method | Command | What you get back |
|---|---|---|
| systemd (recommended) | `systemctl reload hallpass` | The unit's `ExecReload=` runs `hallpass reload --pid $MAINPID`, which waits for the result. systemctl fails when the reload is rejected or times out. |
| CLI on the host | `hallpass reload --config /etc/hallpass/hallpass.yaml` | Waits for the result and exits with the code below. |
| Signal | `kill -HUP <pid>` of `hallpass serve` | Nothing to wait for. Read the outcome in the log, the audit trail or `hallpass reload --status`. |
| Container | see [container.md](container.md#reloading-the-egress-configuration) | Same exit codes, run inside the container. |

Notes:

- `hallpass reload` first validates the file itself, with one read and the same code as the server. A file that does not validate exits 1 without signalling anything. This check is advisory: a root shell does not see the unit's `Environment=`, so the server's result is the one that counts.
- Signals that arrive during a reload collapse into one more reload after it.
- A signal during startup is kept until the gateway serves, so a `hallpass reload` that waits for it may time out (exit 4) while the reload still runs afterwards.
- A reload during shutdown is refused (`refused`, exit 4). Nothing is loaded.
- There is no file watch and no API trigger in v1. Editors and configuration management write files in steps, so a reload is always an explicit act.

## Exit codes of `hallpass reload`

| Exit | Meaning | What to do |
|---:|---|---|
| 0 | Applied, or unchanged. | Nothing. |
| 1 | Rejected: the file is invalid. The old configuration stays. | Fix the file, reload again. |
| 2 | Usage error, including no configuration file (neither `--config` nor `HALLPASS_CONFIG`). | Fix the command. |
| 3 | Rejected: restart required, because restart-only keys changed. The old configuration stays. | Restart the service: `systemctl restart hallpass`. |
| 4 | No running server, refused during shutdown, timed out, or the status could not be read. | Check `systemctl status hallpass`, then `hallpass reload --status`. |

`--timeout` (default 30 s) bounds the wait. It is kept well below the unit's `TimeoutStartSec=`, which bounds `ExecReload=`. `--verbose` adds the PID, the attempt number and the SHA-256 of the file. Output never includes configuration values.

## Checking the last attempt: `--status`

`hallpass reload --status --config FILE` sends no signal. It reads `<data_dir>/reload-status.json` and reports the last finished attempt only when that attempt is for the **current** file (same SHA-256) and the **running** server. It uses the codes above. For an attempt that does not match, for example because the file changed after it, the server restarted or the attempt timed out, it exits 4 and says that no attempt matches the current file.

`--status` exits **4, never 1**, when the current file fails the local pre-check (invalid, or not readable as the invoking user): it cannot tell a bad file from an environment that differs from the unit's, so it reports that no result can be given. Exit 1 from `--status` means the server itself rejected the attempt for this file.

> **Upgrading from a server that predates the identity check.** `--status` and a reload without `--pid` use the lock probe, which needs the server's PID namespace and process identity in `reload-status.json`. A server started before the upgrade does not write them, so both exit 4 with "predates the identity check" until that server restarts once. Restart once after upgrading the binary. `systemctl reload` (`--pid $MAINPID`) is unaffected.

Use it after a failed `systemctl reload`, because systemctl reports only that the reload failed, not the code. The Ansible pattern in [configuration-management.md](configuration-management.md) does exactly that.

## What a narrowing does to live sessions

A reload that narrows a list takes effect on existing connections at once:

- **Live SSH channels** to a destination that is no longer allowed end at once with the reason `egress_changed`. The agent gets exit 87 and the notice `access ended (egress_changed)`. The channel is audited as ended, and it counts in `hallpass_enforcer_terminations_total{reason="egress_changed"}`.
- **Git LFS:** pooled connections of the LFS upstream to a denied address are closed. A transfer in flight on one fails, and the next request is refused. The LFS channel itself ends through its SSH upstream.
- **API proxy:** pooled connections to a denied address are closed, and the next request is refused. API tunnel channels stay open, because every request dials again through the current lists.
- **Channels being opened** during the reload are checked against the new lists.

A widening applies to new connections only. Live channels and pooled connections are not changed by it.

## GET /api/v1/system/egress and the reload state

`GET /api/v1/system/egress` is read-only. It needs an API token with `inventory.address.read`. It reports the lists the running guards use now, not the values from startup, together with the reload state:

```json
{
  "allow_cidrs": ["192.0.2.0/24"],
  "allow_special_cidrs": [],
  "source_addresses": ["198.51.100.10"],
  "git_lfs": {"enabled": true, "allow_cidrs": ["0.0.0.0/0", "::/0"], "allow_special_cidrs": []},
  "api_proxy": {"enabled": false, "allow_cidrs": [], "allow_special_cidrs": []},
  "reload": {
    "generation": 2,
    "attempt": 3,
    "loaded_at": "2026-12-05T08:00:00Z",
    "last_attempt_at": "2026-12-05T09:30:00Z",
    "last_result": "rejected",
    "last_error": "invalid_value: egress.allow_cidrs",
    "last_applied_at": "2026-12-05T08:45:00Z"
  }
}
```

- `generation` is the policy generation in force. It starts at 1 and changes when a reload applies a change. `attempt` counts every attempt since the process started.
- `last_error` holds an error class and a key path only, never a value.
- The console's egress view shows the same data.

## Failures and the audit trail

Every attempt writes one audit event: `config.reloaded` (success, with `changed`) or `config.reload_failed` (failure, including `refused`). The actor is `system` and the trigger is `signal`. The plain details hold the attempt number, the generation, the file's SHA-256, the names of the changed keys, the error class and key path, and counts. Address ranges and full error texts go only into the sealed sensitive details, as other address data does. The same attempt updates the metrics in [observability.md](observability.md#configuration-reload), and it is written to `<data_dir>/reload-status.json` (mode 0600), which holds no ranges and no error text.

**A rejected reload keeps the previous lists.** If the rejected file would have narrowed them, the wider lists stay in force. The failure is therefore loud on purpose: the CLI exits non-zero, `hallpass_config_last_reload_successful` drops to 0 and the audit log records it. Fix the file and reload again. The gauge returns to 1 with the next applied or unchanged reload, so keep the alert in [observability.md](observability.md#suggested-alerts).

## Changing a restart-only key

Restart-only keys need a restart, and a restart ends every live session through the normal graceful drain. A reload of such a file is rejected with exit 3, which tells configuration management when to restart. The steps are in [configuration-management.md](configuration-management.md).

## Related

- [configuration.md](configuration.md): the reference for every key.
- [configuration-management.md](configuration-management.md): a template, validation, reload handler and restart on exit code 3 only.
- [container.md](container.md#reloading-the-egress-configuration): reloads in the container image.
- [observability.md](observability.md): reload metrics and an alert.
- [docs/DECISIONS.md](../DECISIONS.md), ADR-0069: the design and its decisions.
