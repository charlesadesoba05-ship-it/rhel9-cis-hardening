# RHEL 9 CIS Hardening with Ansible

[![CI](https://github.com/charlesadesoba05-ship-it/rhel9-cis-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/charlesadesoba05-ship-it/rhel9-cis-hardening/actions/workflows/ci.yml)

An Ansible role that applies the **CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0** to RHEL 9, Rocky Linux 9 and AlmaLinux 9 servers, and writes a report for each host that says what passed, what it changed, and what a person still needs to look at.

## Why it is built this way

- **Audit before you change anything.** Run it in check mode first. Nothing on the server changes, and you still get a full report of what would change.
- **A report per host, every run.** Each control gets its own line: Pass, Fixed, Would fix, Needs review or Skipped, with the actual change, like `mode: 0644 -> 0000` or `removed: PASS_MAX_DAYS 99999; added: PASS_MAX_DAYS 365`. Markdown for people, JSON for tools.
- **Level 1 or Level 2.** One setting picks the CIS profile.
- **Hard to lock yourself out.** Before touching SSH it checks that the Ansible login user is not root (for `PermitRootLogin no`) and is in the allowed groups (for `AllowGroups`). sshd and sudoers files are validated with `sshd -t` and `visudo -cf` before they are saved, and `sshd -T` is used afterwards to confirm sshd really uses the new settings.
- **Careful by default.** Unneeded services are masked instead of uninstalled, file permissions are only ever tightened, and the host is never rebooted unless you allow it.
- **Judgment calls are flagged, not forced.** Things like NOPASSWD sudo rules, duplicate UIDs, world-writable files or extra open firewall services are reported for review instead of being "fixed" blindly.

## What it covers

252 controls across all seven sections of the benchmark: 195 at Level 1 Server, plus 57 more when you turn on Level 2. About 20 of them are checks that report for review, and the rest are fixed automatically.

| Section | What the role does |
|---|---|
| 1 Initial setup | Blocks unused filesystem kernel modules, sets `nodev,nosuid,noexec` on `/tmp` and `/dev/shm`, turns on dnf `gpgcheck`, keeps SELinux on, locks GRUB config files, process hardening sysctls, disables core dumps, moves the crypto policy off LEGACY, sets login banners |
| 2 Services | Masks (or removes) 19 services that should not run on a server, removes telnet/ftp/tftp clients, local-only mail, chrony, cron and at permissions and allow lists |
| 3 Network | Blocks unused network protocol modules, 28 IPv4 and IPv6 kernel network settings |
| 4 Firewall | Installs and starts firewalld after allowing your services, masks conflicting firewalls, flags extra allowed services |
| 5 Access | 20 SSH controls (settings go in a drop-in file), sudo logging and pty, `su` restricted to an empty group, faillock, password quality and history through authselect, password aging, shell timeout and umask, checks for extra UID 0 accounts |
| 6 Logging | journald and rsyslog settings, auditd with 33 rule sets (Level 2), AIDE with a daily check |
| 7 Maintenance | Permissions on passwd, shadow, group and related files, scans for world-writable and unowned files, duplicate users and groups |

Control IDs in task names (for example `5.1.21 | Ensure sshd PermitRootLogin is disabled`) match the benchmark, so any finding can be looked up in the CIS PDF.

## Quick start

```bash
git clone https://github.com/charlesadesoba05-ship-it/rhel9-cis-hardening.git
cd rhel9-cis-hardening
python3 -m pip install ansible-core
make deps                                            # ansible.posix and community.general

cp inventory/hosts.ini.example inventory/hosts.ini  # add your servers
vi group_vars/all.yml                                # see "Before you apply" below

make audit                                           # check mode, nothing changes
less reports/<host>/latest.md                        # read the report
make apply                                           # make the changes
```

`make audit` and `make apply` run `ansible-playbook site.yml --check --diff` and `ansible-playbook site.yml --diff`. Use `LIMIT=web01` to target one host. Tags let you run one section, for example `ansible-playbook site.yml --check --tags section5`.

## Try it on a throwaway VM first

The included Vagrantfile starts a Rocky Linux 9 VM (needs Vagrant and VirtualBox):

```bash
vagrant up
ansible-playbook -i inventory/vagrant.yml site.yml --check --diff   # audit
ansible-playbook -i inventory/vagrant.yml site.yml --diff           # apply
ansible-playbook -i inventory/vagrant.yml site.yml --check --diff   # run again: should be mostly Pass
vagrant destroy -f
```

## The report

Each run writes `reports/<host>/cis-report-<time>-<check|apply>.md` and `.json`, and copies the newest to `latest.md` and `latest.json`. The terminal also prints one line per host:

```
CIS report for <host>: <n> pass, <n> would fix, <n> need review, <n> failed, <n> skipped -> reports/<host>/...
```

Some rows from a test run against an AlmaLinux 9 image:

| Control | Title | Result | Details |
|---|---|---|---|
| 5.4.1.1 | Ensure password expiration is configured | Fixed | removed: PASS_MAX_DAYS 99999; added: PASS_MAX_DAYS 365 |
| 5.3.3.1.1 | Ensure password failed attempts lockout is configured | Fixed | removed: # deny = 3; added: deny = 5 |
| 5.4.3.3 | Ensure default user umask is configured in /etc/login.defs | Fixed | removed: UMASK 022; added: UMASK 027 |
| 2.3.2 | Ensure chrony is configured | Needs review | No server or pool line found in /etc/chrony.conf. Add your NTP servers. |
| 5.3.2.1 | Ensure PAM is managed by an active authselect profile | Needs review | No authselect profile is active. Pick one with 'authselect select sssd' (or local) first. |
| 1.3.1.5 | Ensure the SELinux mode is enforcing | Skipped | Level 2 control. Set cis_level: 2 to apply it. |

What the results mean:

| Result | Meaning |
|---|---|
| Pass | Already compliant, nothing changed |
| Would fix | Check mode: this would be changed on a real run |
| Fixed | Changed on this run |
| Needs review | A check found something a person has to decide on, or a fix could not finish. The details say what |
| Failed | A task failed and stopped |
| Skipped | Not applied, with the reason (Level 2 only, turned off in settings, software not installed) |

## Before you apply on a real server

Read the check mode report first, then look at these settings in `group_vars/all.yml` or `host_vars/<host>.yml`. Every option is documented in `roles/cis/defaults/main.yml`.

| Setting | Why it matters |
|---|---|
| `cis_level` | `1` for Level 1 Server, `2` adds auditd, SELinux enforcing and other Level 2 controls |
| `cis_services_keep` | Services this host really runs. Web servers need `"2.1.18"`, NFS servers `"2.1.10"` and so on |
| `cis_firewall_allowed_services` / `_ports` | Section 4 starts firewalld. Anything not listed here gets blocked |
| `cis_ssh_allow_groups` | Groups allowed to log in over SSH. The Ansible user must be in one (the role checks) |
| `cis_is_router` | Set to `true` on Docker, Kubernetes, VPN or router hosts that need IP forwarding |
| `cis_tmp_noexec`, `cis_dev_shm_noexec` | Some software runs code from `/tmp` or `/dev/shm`. Turn these off for it |
| `cis_cron_allow_users`, `cis_at_allow_users` | Only users listed here (and root) can use crontab and at |
| `cis_aide_init` | The first AIDE database reads every file. Expect a few minutes on a big server |
| `cis_auditd_settings` | At Level 2, a full audit disk drops the host to single user mode, as CIS asks. Give `/var/log/audit` room |
| `cis_allow_reboot` | Kernel boot options (audit, SELinux) need a reboot. The role tells you, and only reboots if this is `true` |

## How the report plugin works

`callback_plugins/cis_report.py` is an Ansible callback plugin enabled in `ansible.cfg`. It reads the control ID from the start of each task name, or from a `cis_id` field on loop items, so one task can cover many controls and each still gets its own row. When a control has several tasks, the worst result wins. In check mode a change becomes "Would fix". A skipped task is explained from the condition that stopped it. When a task is marked with `cis_skip_means_pass` and only its last condition failed, the setting was already in place, so it counts as Pass.

The plugin has its own test that runs on any Linux machine, no RHEL needed: `make test`.

## Testing

- `make lint` runs yamllint and ansible-lint on the strictest (production) profile.
- `make test` runs a playbook that produces every result type, in check mode and in apply mode, and compares the JSON reports with what is expected.
- GitHub Actions runs both on every push, and runs the plugin test on ansible-core 2.15, 2.18 and 2.22.

## Not covered

Some controls are left out on purpose because they need a site decision or are risky to automate: creating partitions, setting a GRUB password, GNOME settings, the finer crypto sub-policies, remote log shipping, password aging for existing accounts, and the SUID/SGID review. Run a full CIS scanner (CIS-CAT or OpenSCAP) for an official score.

## Project layout

```
site.yml                         playbook
ansible.cfg                      enables the report plugin
roles/cis/defaults/main.yml      every setting, with comments
roles/cis/tasks/section1-7.yml   one file per benchmark section
roles/cis/handlers/main.yml      service reloads and the reboot notice
callback_plugins/cis_report.py   the report plugin
tests/                           report plugin test
inventory/, group_vars/          example inventory and site settings
Vagrantfile                      Rocky Linux 9 test VM
```

## License

MIT
