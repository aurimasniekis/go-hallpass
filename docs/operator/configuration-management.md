# Configuration management

Apply configuration changes to a running gateway with a reload instead of a restart. A reload changes the egress lists without ending any session, so only a change that needs a restart ends sessions. This page shows the Ansible pattern. The same three steps work in any tool (Puppet, Chef, Salt, a shell script).

1. **Template the file and validate it before it is installed.** The `validate` step runs `hallpass config check` on the rendered file, so a broken file is never installed.
2. **Notify a handler that runs `systemctl reload hallpass`.**
3. **If the reload fails,** ask HallPass why with `hallpass reload --status`. **Restart only on exit code 3** (restart-only keys changed). Any other failure stops the play, for a person to look at.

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
  notify: Reload hallpass
```

`handlers/main.yml`:

```yaml
# Handlers run once, at the end of the play, in the order listed.
- name: Reload hallpass
  ansible.builtin.command: systemctl reload hallpass
  register: hallpass_reload
  changed_when: false
  failed_when: false

- name: Ask HallPass why the reload failed
  ansible.builtin.command: >-
    /usr/local/bin/hallpass reload --status --config /etc/hallpass/hallpass.yaml
  become_user: hallpass
  register: hallpass_status
  changed_when: false
  failed_when: false
  when: hallpass_reload.rc != 0

- name: Restart hallpass (restart-only keys changed, exit 3)
  ansible.builtin.systemd:
    name: hallpass
    state: restarted
  when: hallpass_reload.rc != 0 and hallpass_status.rc == 3

- name: Stop the play for a person (any other reload failure)
  ansible.builtin.fail:
    msg: "hallpass reload failed (status exit {{ hallpass_status.rc }}); not restarting. See docs/operator/reload.md."
  when: hallpass_reload.rc != 0 and hallpass_status.rc != 3
```

Points to keep in mind:

- **Restart on exit 3 only.** Exit 1 (the file is invalid), exit 4 (no running server, timeout, or no matching attempt) and anything else are not solved by a restart. A restart would hide the cause and, for exit 4, it would start a gateway that is not running.
- **Keep egress lists in the file.** Values set in the environment cannot be reloaded.
- **The `--config` path** must be the path in the unit's `HALLPASS_CONFIG`.
- **The validation step sees the root shell's environment,** not the unit's `Environment=`. If your file relies on `HALLPASS_*` variables, set them for the validation task as well.
- **A restart ends every live session** through the graceful drain. Plan restart-only changes for a window.

## Without a configuration-management tool

Validate the new file, install it, then reload. Restart only on exit code 3:

```sh
hallpass config check --config /tmp/new-hallpass.yaml || exit 1   # validate the candidate first
install -o root -g hallpass -m 0640 /tmp/new-hallpass.yaml /etc/hallpass/hallpass.yaml
if ! systemctl reload hallpass; then
  rc=0
  hallpass reload --status --config /etc/hallpass/hallpass.yaml || rc=$?
  if [ "$rc" -eq 3 ]; then
    systemctl restart hallpass
  else
    echo "reload failed (status exit $rc); not restarting" >&2
    exit 1
  fi
fi
```

Use a private temporary directory for the candidate file (`umask 077`), as the file holds configuration.

## Related

- [reload.md](reload.md): triggers, exit codes, what a narrowing does to live sessions.
- [configuration.md](configuration.md): which keys reload.
