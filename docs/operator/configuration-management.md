# Configuration management

Apply configuration changes to a running gateway with a reload instead of a restart. A reload changes the egress lists without ending any session, so only a change that needs a restart ends sessions. This page shows the Ansible pattern. The same three steps work in any tool (Puppet, Chef, Salt, a shell script).

1. **Template the file and validate it before it is installed.** The `validate` step runs `hallpass config check` on the rendered file, so a broken file is never installed.
2. **Notify a handler that runs `systemctl reload hallpass`.**
3. **If the reload fails,** ask HallPass why with `hallpass reload --status`. **Restart only on exit code 3** (restart-only keys changed). Exit 1 and 4 stop the play, for a person to look at.

Why the reload decides, and not the validation: `config check` validates the file on its own. It does not see the running configuration, so it cannot tell whether a change needs a restart. The reload can, and it reports that with exit code 3 (see [reload.md](reload.md)).

## Ansible

The play runs with `become: true`. The file, the unit and the paths are the defaults of [install.md](install.md).

`tasks/main.yml`:

```yaml
- name: Install the HallPass configuration
  ansible.builtin.template:
    src: hallpass.yaml.j2
    dest: /etc/hallpass/hallpass.yaml
    owner: root
    group: hallpass
    mode: "0640"
    validate: /usr/local/bin/hallpass config check --config %s
  notify: hallpass config changed
```

`handlers/main.yml`:

```yaml
# Every handler listens to the same topic. A notified topic runs its handlers once, at the end of the play,
# in the order they are defined here: reload, then status, then the failure stop, then the restart.
- name: Reload hallpass
  listen: hallpass config changed
  ansible.builtin.command: systemctl reload hallpass
  register: hallpass_reload
  changed_when: true      # a reload that succeeds changes the running gateway
  failed_when: false      # a failure is judged by the next handler, which can tell why

- name: Ask HallPass why the reload failed
  listen: hallpass config changed
  ansible.builtin.command: /usr/local/bin/hallpass reload --status --config /etc/hallpass/hallpass.yaml
  become_user: hallpass
  register: hallpass_status
  changed_when: false
  failed_when: false
  when: hallpass_reload.rc != 0

- name: Stop the play for a person (exit 1, 4 or anything but 0 and 3)
  listen: hallpass config changed
  ansible.builtin.fail:
    msg: >-
      hallpass reload failed (systemctl exit {{ hallpass_reload.rc }}, status exit {{ hallpass_status.rc }});
      not restarting. See docs/operator/reload.md.
  when:
    - hallpass_reload.rc != 0
    - hallpass_status.rc | default(0) not in [0, 3]

- name: Restart hallpass (restart-only keys changed, status exit 3)
  listen: hallpass config changed
  ansible.builtin.systemd:
    name: hallpass
    state: restarted
  when:
    - hallpass_reload.rc != 0
    - hallpass_status.rc | default(0) == 3
```

What happens for each result. `systemctl reload` runs `hallpass reload --pid $MAINPID` but does not pass its exit code on, so the second handler asks again with `hallpass reload --status`, which gives the code of the last attempt for the current file:

- **Reload succeeds (`systemctl` exits 0).** The status, failure and restart handlers are skipped. Nothing else to do. (This is the same as exit code 0 of the CLI: applied or unchanged.)
- **Status exit 0** after a failing `systemctl reload`. The attempt for this file was applied or unchanged, so the failure was in `systemctl` and not in the file, for example a timeout that the server finished afterwards. The play continues without a restart. Look at `systemctl status hallpass` if it keeps happening.
- **Status exit 1 (the file is rejected).** The failure handler fails the play. The old lists stay in force. Fix the file. `--status` itself never exits 1 for a file that fails the local pre-check (see below), so exit 1 means the server rejected the file.
- **Status exit 3 (restart-only keys changed).** The failure handler is skipped and the restart handler restarts the service, which loads the whole file. This is the only case that restarts.
- **Status exit 4 (no running server, shutdown in progress, timeout, no attempt matches the current file, or the local pre-check of the file fails).** The failure handler fails the play. A restart would not help, and for "no running server" it would hide the cause.
- **Any other exit (for example 2, a usage error).** The play fails as well.

`failed_when: false` on the first two handlers is deliberate: the rule is applied by the `when` conditions of the next two, so a failed reload is never swallowed. Because the skipped status handler has no `rc`, the conditions use `default(0)`.

Points to keep in mind:

- **Restart on exit 3 only.** Exit 1 (the file is invalid), exit 4 (no running server, timeout, no matching attempt, or the file fails the local pre-check) and anything else are not solved by a restart. A restart would hide the cause and, for exit 4, it would start a gateway that is not running.
- **`--status` exits 4, never 1, when the current file fails the local pre-check.** The pre-check runs as the invoking user, whose environment can differ from the unit's, so `--status` cannot tell a bad file from a different environment and reports "no result" (4). The play stops either way.
- **Keep egress lists in the file.** Values set in the environment cannot be reloaded.
- **The `--config` path** must be the path in the unit's `HALLPASS_CONFIG`.
- **The validation step sees the root shell's environment,** not the unit's `Environment=`. If your file relies on `HALLPASS_*` variables, set them for the validation task as well.
- **A restart ends every live session** through the graceful drain. Plan restart-only changes for a window.

> **Restart once after upgrading the binary.** `hallpass reload --status` uses the lock probe, which needs the server's PID namespace and process identity. Against a server started before the upgrade it exits 4 with "predates the identity check", so the pattern above stops the play for a person instead of restarting. `systemctl reload` (`--pid $MAINPID`) is unaffected, but the `--status` follow-up is. Restart the service once after the upgrade, then the pattern works as described.

## Without a configuration-management tool

Validate the new file, install it, then reload. Restart only on exit code 3:

```sh
umask 077
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
# ... write the candidate file to "$tmp/hallpass.yaml" ...
hallpass config check --config "$tmp/hallpass.yaml" || exit 1   # validate the candidate first
install -o root -g hallpass -m 0640 "$tmp/hallpass.yaml" /etc/hallpass/hallpass.yaml
if ! systemctl reload hallpass; then
  rc=0
  hallpass reload --status --config /etc/hallpass/hallpass.yaml || rc=$?
  case "$rc" in
    0) ;;                                  # applied after all; nothing to do
    3) systemctl restart hallpass ;;       # restart-only keys changed
    *) echo "reload failed (status exit $rc); not restarting" >&2; exit 1 ;;
  esac
fi
```

The candidate lives in a private directory (`umask 077`, `mktemp -d`), removed on exit, because the file holds configuration.

## Related

- [reload.md](reload.md): triggers, exit codes, what a narrowing does to live sessions.
- [configuration.md](configuration.md): which keys reload.
