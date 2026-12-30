# Copyright (c) 2026 Charles Adesoba
# MIT License (see LICENSE)
"""Ansible callback that turns a hardening run into a per-host CIS report.

Every task whose name starts with a CIS control ID, for example
"5.1.21 | Ensure sshd PermitRootLogin is disabled", is grouped under that
control. Loop items can carry their own ID in a ``cis_id`` key, so one task
can cover several controls. At the end of the play the plugin writes a JSON
file and a Markdown file per host that list what passed, what was changed (or
would be changed in check mode) and what needs a person to look at it.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: cis_report
type: aggregate
short_description: Write a per-host CIS compliance and change report
description:
  - Groups task results by the CIS control ID at the start of each task name.
  - Writes a JSON report and a Markdown report for each host when the playbook ends.
  - In check mode the report shows what would change. In normal mode it shows what was changed.
requirements:
  - Enable it in ansible.cfg with C(callbacks_enabled = cis_report).
options:
  report_dir:
    description: Folder where the reports are written. One sub folder is made per host.
    default: reports
    type: path
    env:
      - name: CIS_REPORT_DIR
    ini:
      - section: callback_cis_report
        key: report_dir
"""

import difflib
import json
import os
import re
from datetime import datetime, timezone

from ansible import context
from ansible.plugins.callback import CallbackBase

PASS = "pass"
FIXED = "fixed"
WOULD_FIX = "would_fix"
REVIEW = "review"
FAILED = "failed"
SKIPPED = "skipped"

LABELS = {
    PASS: "Pass",
    FIXED: "Fixed",
    WOULD_FIX: "Would fix",
    REVIEW: "Needs review",
    FAILED: "Failed",
    SKIPPED: "Skipped",
}

# When a control has several tasks, the worst result wins.
RANK = {SKIPPED: 0, PASS: 1, FIXED: 2, WOULD_FIX: 2, REVIEW: 3, FAILED: 4}

ID_PART = r"\d+(?:\.(?:\d+|x))+"
# Tasks inside a role are named "<role> : <task name>", so allow that prefix.
NAME_RE = re.compile(r"^\s*(?:[\w.\-]+ : )?(?P<ids>%s(?:\s*,\s*%s)*)\s*\|\s*(?P<rest>.*)$" % (ID_PART, ID_PART))
ITEM_ID_RE = re.compile(r"^\s*(%s(?:\s*,\s*%s)*)\b" % (ID_PART, ID_PART))
TAG_WORDS = {"AUDIT", "PATCH"}

# Known reasons a control was skipped on purpose. Checked against the
# condition Ansible reports as false.
SKIP_REASONS = (
    ("cis_level | int >= 2", "Level 2 control. Set cis_level: 2 to apply it."),
    ("cis_level | int >= item", "Level 2 control. Set cis_level: 2 to apply it."),
    ("cis_level", "Not used at the chosen CIS level. Another task covers this control."),
    ("cis_section_", "This section is turned off in the settings."),
    ("_keep", "Left alone on purpose (listed in the keep settings)."),
    ("cis_is_router", "Skipped because cis_is_router is true."),
    ("cis_service_action", "Handled by the other service action."),
    ("ansible_check_mode", "Only checked when changes are applied."),
    ("ansible_architecture", "Not supported on this CPU architecture."),
)

MAX_DETAILS = 8
MAX_DETAIL_LEN = 200


def _get(obj, public, private):
    """Read a CallbackTaskResult attribute on old and new ansible-core."""
    value = getattr(obj, public, None)
    if value is None:
        value = getattr(obj, private, None)
    return value


def _sort_key(control_id):
    parts = []
    for piece in control_id.split("."):
        parts.append(int(piece) if piece.isdigit() else 10 ** 6)
    return parts


def _short(text):
    text = " ".join(str(text).split())
    if len(text) > MAX_DETAIL_LEN:
        text = text[: MAX_DETAIL_LEN - 3] + "..."
    return text


def _split_ids(text):
    return [p.strip() for p in str(text).split(",") if p.strip()]


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "cis_report"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self, *args, **kwargs):
        super(CallbackModule, self).__init__(*args, **kwargs)
        self.hosts = {}
        self.other = {}
        self.pending = {}
        self.playbook = ""
        self.started = datetime.now(timezone.utc)
        self.check_mode = False
        self.diff_mode = False

    # ------------------------------------------------------------------ setup
    def set_options(self, task_keys=None, var_options=None, direct=None):
        super(CallbackModule, self).set_options(task_keys=task_keys, var_options=var_options, direct=direct)
        self.report_dir = self.get_option("report_dir")

    def v2_playbook_on_start(self, playbook):
        self.playbook = os.path.basename(getattr(playbook, "_file_name", "") or "")
        args = context.CLIARGS or {}
        self.check_mode = bool(args.get("check", False))
        self.diff_mode = bool(args.get("diff", False))

    # ---------------------------------------------------------------- results
    # Loop items arrive one by one before the task result, so we hold them
    # until the task finishes. The hook that fired tells us ok/failed/skipped,
    # which works the same on old and new ansible-core.
    def v2_runner_item_on_ok(self, result):
        self._hold_item(result, "ok")

    def v2_runner_item_on_failed(self, result):
        self._hold_item(result, "failed")

    def v2_runner_item_on_skipped(self, result):
        self._hold_item(result, "skipped")

    def _hold_item(self, result, kind):
        task = _get(result, "task", "_task")
        host = _get(result, "host", "_host").get_name()
        res = dict(_get(result, "result", "_result") or {})
        self.pending.setdefault((host, getattr(task, "_uuid", id(task))), []).append((kind, res))

    def v2_runner_on_ok(self, result):
        self._record(result, "ok", ignored=False)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._record(result, "failed", ignored=ignore_errors)

    def v2_runner_on_skipped(self, result):
        self._record(result, "skipped", ignored=False)

    def v2_runner_on_unreachable(self, result):
        host = _get(result, "host", "_host").get_name()
        self.other.setdefault(host, []).append({"task": "(connection)", "status": FAILED, "detail": "Host was unreachable"})
        self.hosts.setdefault(host, {})

    def _record(self, result, kind, ignored):
        task = _get(result, "task", "_task")
        host = _get(result, "host", "_host").get_name()
        res = _get(result, "result", "_result") or {}
        self.hosts.setdefault(host, {})
        held = self.pending.pop((host, getattr(task, "_uuid", id(task))), None)

        name = task.get_name() if hasattr(task, "get_name") else str(task)
        parsed = NAME_RE.match(name)
        task_ids, title = [], name
        if parsed:
            task_ids = _split_ids(parsed.group("ids"))
            parts = [p.strip() for p in parsed.group("rest").split("|")]
            parts = [p for p in parts if p and p.upper() not in TAG_WORDS]
            title = parts[0] if parts else name

        check = self._effective_check(task)
        if held is not None:
            items = held
        else:
            raw = res.get("results") if isinstance(res.get("results"), list) else []
            items = [(self._guess_kind(i), i) for i in raw if isinstance(i, dict)]

        recorded = False
        if items:
            for item_kind, item_res in items:
                ids, item_title = self._item_ids(item_res)
                if not ids:
                    continue
                status, detail = self._status(item_res, item_kind, ignored, task, check)
                for cid in ids:
                    self._add(host, cid, item_title or title, name, status, detail)
                recorded = True
            if not recorded and task_ids:
                for item_kind, item_res in items:
                    status, detail = self._status(item_res, item_kind, ignored, task, check)
                    label = item_res.get("_ansible_item_label", item_res.get("item", ""))
                    if detail and label:
                        detail = "%s: %s" % (_short(label), detail)
                    for cid in task_ids:
                        self._add(host, cid, title, name, status, detail)
                recorded = True

        if not recorded:
            status, detail = self._status(res, kind, ignored, task, check)
            if task_ids:
                for cid in task_ids:
                    self._add(host, cid, title, name, status, detail)
            elif status in (FAILED, REVIEW):
                # Plain helper tasks only show up when something went wrong.
                self.other.setdefault(host, []).append({"task": name, "status": status, "detail": detail})

    def _effective_check(self, task):
        value = getattr(task, "check_mode", None)
        if isinstance(value, bool):
            return value
        return self.check_mode

    def _item_ids(self, item_res):
        """Find a CIS ID for one loop item: a cis_id key, a nested item, or the label."""
        candidates = [item_res.get("item")]
        inner = item_res.get("item")
        if isinstance(inner, dict):
            candidates.append(inner.get("item"))
        if isinstance(inner, (list, tuple)) and inner:
            candidates.append(inner[0])
        for cand in candidates:
            if isinstance(cand, dict) and cand.get("cis_id"):
                return _split_ids(cand["cis_id"]), cand.get("cis_title")
        label = item_res.get("_ansible_item_label")
        if isinstance(label, str):
            found = ITEM_ID_RE.match(label)
            if found:
                return _split_ids(found.group(1)), None
        return [], None

    @staticmethod
    def _guess_kind(res):
        """Used only when item hooks did not fire. Covers old and new result shapes."""
        if res.get("failed") or res.get("unreachable") or "exception" in res:
            return "failed"
        if res.get("skipped") or "skip_reason" in res:
            return "skipped"
        return "ok"

    def _status(self, res, kind, ignored, task, check):
        if res.get("unreachable"):
            return FAILED, "Host was unreachable"
        if kind == "failed":
            return (REVIEW if ignored else FAILED), self._message(res)
        if kind == "skipped":
            return self._skip_status(res, task)
        if res.get("changed"):
            return (WOULD_FIX if check else FIXED), self._changes(res)
        return PASS, ""

    def _skip_status(self, res, task):
        msg = str(res.get("msg") or res.get("skip_reason") or "")
        if msg.strip().lower().startswith("no items in the list"):
            # A loop over found files that found none: nothing to fix.
            return PASS, "Nothing to change."
        if "check mode" in msg.lower():
            # command/shell tasks report "skipped" in check mode even though
            # their when condition said a fix is needed.
            return WOULD_FIX, "A command would run to fix this."
        cond = str(res.get("false_condition") or "").strip()
        for needle, reason in SKIP_REASONS:
            if needle in cond:
                return SKIPPED, reason
        task_vars = getattr(task, "vars", None) or {}
        if task_vars.get("cis_skip_means_pass") and self._is_last_condition(task, cond):
            return PASS, "Already in place, nothing to change."
        if cond:
            return SKIPPED, "Condition not met: %s" % _short(cond)
        return SKIPPED, _short(msg) if msg else ""

    @staticmethod
    def _is_last_condition(task, cond):
        when = getattr(task, "when", None) or []
        if not isinstance(when, (list, tuple)):
            when = [when]
        if not when:
            return True
        if not cond:
            return True
        return str(when[-1]).strip() == cond

    @staticmethod
    def _message(res):
        for key in ("msg", "stderr", "module_stderr", "stdout"):
            value = res.get(key)
            if value:
                return _short(value)
        return "Task failed"

    def _changes(self, res):
        if res.get("censored"):
            return "Changed (output hidden by no_log)"
        details = []
        diffs = res.get("diff")
        if isinstance(diffs, dict):
            diffs = [diffs]
        for diff in diffs or []:
            if not isinstance(diff, dict):
                continue
            before, after = diff.get("before"), diff.get("after")
            if isinstance(before, dict) and isinstance(after, dict):
                for key in sorted(set(before) | set(after)):
                    if key == "path" or before.get(key) == after.get(key):
                        continue
                    details.append("%s: %s -> %s" % (key, before.get(key, "-"), after.get(key, "-")))
            elif isinstance(before, str) and isinstance(after, str):
                for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0):
                    if line.startswith(("+++", "---", "@@")):
                        continue
                    if line.startswith("+"):
                        details.append("added: " + line[1:].strip())
                    elif line.startswith("-"):
                        details.append("removed: " + line[1:].strip())
            elif diff.get("prepared"):
                details.append(str(diff.get("prepared")))
        if not details:
            for key in ("msg", "state", "cmd"):
                value = res.get(key)
                if value and key == "cmd":
                    value = " ".join(value) if isinstance(value, list) else value
                    details.append("ran: %s" % value)
                    break
                if value and isinstance(value, str):
                    details.append(value)
                    break
        if len(details) > MAX_DETAILS:
            extra = len(details) - MAX_DETAILS
            details = details[:MAX_DETAILS] + ["and %d more" % extra]
        return "; ".join(_short(d) for d in details)

    def _add(self, host, cid, title, task_name, status, detail):
        controls = self.hosts.setdefault(host, {})
        entry = controls.setdefault(cid, {"id": cid, "title": title, "status": status, "tasks": []})
        if title and (not entry["title"] or entry["title"] == cid):
            entry["title"] = title
        if RANK[status] > RANK[entry["status"]]:
            entry["status"] = status
        entry["tasks"].append({"task": task_name, "status": status, "detail": detail})

    # ---------------------------------------------------------------- reports
    def v2_playbook_on_stats(self, stats):
        if not self.hosts:
            return
        finished = datetime.now(timezone.utc)
        stamp = finished.strftime("%Y%m%d-%H%M%S")
        for host in sorted(self.hosts):
            report = self._build(host, finished)
            folder = os.path.join(self.report_dir, re.sub(r"[^A-Za-z0-9._-]", "_", host))
            try:
                os.makedirs(folder, exist_ok=True)
                base = os.path.join(folder, "cis-report-%s-%s" % (stamp, report["mode"]))
                markdown = self._markdown(report)
                for path, text in (
                    (base + ".json", json.dumps(report, indent=2)),
                    (base + ".md", markdown),
                    (os.path.join(folder, "latest.json"), json.dumps(report, indent=2)),
                    (os.path.join(folder, "latest.md"), markdown),
                ):
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(text + "\n")
            except OSError as err:
                self._display.warning("cis_report: could not write report for %s: %s" % (host, err))
                continue
            s = report["summary"]
            self._display.display(
                "CIS report for %s: %d pass, %d %s, %d need review, %d failed, %d skipped -> %s"
                % (
                    host,
                    s[PASS],
                    s[WOULD_FIX] if self.check_mode else s[FIXED],
                    "would fix" if self.check_mode else "fixed",
                    s[REVIEW],
                    s[FAILED],
                    s[SKIPPED],
                    base + ".md",
                )
            )

    def _build(self, host, finished):
        controls = sorted(self.hosts[host].values(), key=lambda c: _sort_key(c["id"]))
        summary = dict((key, 0) for key in LABELS)
        for control in controls:
            summary[control["status"]] += 1
        return {
            "host": host,
            "mode": "check" if self.check_mode else "apply",
            "diff_mode": self.diff_mode,
            "playbook": self.playbook,
            "started": self.started.isoformat(timespec="seconds"),
            "finished": finished.isoformat(timespec="seconds"),
            "summary": summary,
            "controls": controls,
            "other_problems": self.other.get(host, []),
        }

    @staticmethod
    def _cell(text):
        return str(text).replace("|", "\\|").replace("\n", " ")

    def _detail(self, control):
        notes = []
        # Show the notes from the tasks that decided the result first.
        for task in sorted(control["tasks"], key=lambda t: -RANK[t["status"]]):
            if task["detail"] and task["detail"] not in notes:
                notes.append(task["detail"])
        return "<br>".join(self._cell(n) for n in notes[:4])

    def _markdown(self, report):
        s = report["summary"]
        lines = ["# CIS RHEL 9 report: %s" % report["host"], ""]
        if report["mode"] == "check":
            lines.append("- **Run mode:** check mode (audit only, nothing was changed)")
        else:
            lines.append("- **Run mode:** apply (changes were made)")
        lines += [
            "- **Playbook:** %s" % (report["playbook"] or "-"),
            "- **Started:** %s" % report["started"],
            "- **Finished:** %s" % report["finished"],
            "",
            "## Summary",
            "",
            "| Result | Controls |",
            "|---|---:|",
        ]
        for key in (PASS, FIXED, WOULD_FIX, REVIEW, FAILED, SKIPPED):
            if key in (FIXED, WOULD_FIX) and not s[key]:
                continue
            lines.append("| %s | %d |" % (LABELS[key], s[key]))

        attention = [c for c in report["controls"] if c["status"] in (FAILED, REVIEW, WOULD_FIX, FIXED)]
        lines += ["", "## Needs attention" if report["mode"] == "check" else "## Changed or needs attention", ""]
        if attention:
            lines += ["| Control | Title | Result | Details |", "|---|---|---|---|"]
            for c in sorted(attention, key=lambda c: (-RANK[c["status"]], _sort_key(c["id"]))):
                lines.append("| %s | %s | %s | %s |" % (c["id"], self._cell(c["title"]), LABELS[c["status"]], self._detail(c)))
        else:
            lines.append("Nothing to report. Every control that ran passed.")

        lines += ["", "## All controls", "", "| Control | Title | Result | Details |", "|---|---|---|---|"]
        for c in report["controls"]:
            lines.append("| %s | %s | %s | %s |" % (c["id"], self._cell(c["title"]), LABELS[c["status"]], self._detail(c)))

        if report["other_problems"]:
            lines += ["", "## Other problems", "", "| Task | Result | Details |", "|---|---|---|"]
            for p in report["other_problems"]:
                lines.append("| %s | %s | %s |" % (self._cell(p["task"]), LABELS[p["status"]], self._cell(p["detail"])))
        lines += ["", "_Control IDs follow the CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0._"]
        return "\n".join(lines)
