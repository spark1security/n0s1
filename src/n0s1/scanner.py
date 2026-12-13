import copy
import hashlib
import logging
import json
import math
import os
import pathlib
import re
import time
import toml
import yaml
from datetime import datetime, timezone

try:
    import controllers.spark1 as spark1
except:
    import n0s1.controllers.spark1 as spark1

try:
    import controllers.platform_controller as platform_controller
except:
    import n0s1.controllers.platform_controller as platform_controller

try:
    import reporting.report_sarif as report_sarif
except:
    import n0s1.reporting.report_sarif as report_sarif

try:
    import reporting.report_gitlab as report_gitlab
except:
    import n0s1.reporting.report_gitlab as report_gitlab

try:
    import decoders
except:
    import n0s1.decoders as decoders

global n0s1_version, DEBUG

try:
    here = pathlib.Path(__file__).parent.resolve()
    init_file = pathlib.Path(here / "__init__.py")
    n0s1_version = re.search(r'^__version__ = [\'"]([^\'"]*)[\'"]', init_file.read_text(), re.M).group(1)
except Exception:
    n0s1_version = "0.0.1"

install_path = os.path.dirname(os.path.abspath(__file__))

regex_file_default_value = f"{install_path}/config/regex.yaml"
config_file_default_value = f"{install_path}/config/config.yaml"
report_file_default_value = "n0s1_report.json"
report_format_default_value = "n0s1"
post_comment_default_value = False
skip_comment_default_value = False
show_matched_secret_on_logs_default_value = False
ai_analysis_default_value = False
private_default_value = False
debug_default_value = False
secret_manager_default_value = "a secret manager tool"
contact_help_default_value = "contact@spark1.us"
USAGE_TIMEOUT = 5   # seconds, for the usage call of a scan without an n0s1 API key
label_default_value = "n0s1bot_auto_comment_e869dd5fa15ca0749a350aac758c7f56f56ad9be1"
timeout_default_value = None
limit_default_value = None
insecure_default_value = False
map_default_value = None
map_file_default_value = None
scope_default_value = None
api_key_default_value = None
server_default_value = None
email_default_value = None
owner_default_value = None
repo_default_value = None
branch_default_value = None
scan_path_default_value = None
report_uuid_default_value = None
n0s1_token_default_value = None
wait_default_value = None
allow_secret_upload_default_value = False
revoke_default_value = None
confirm_revoke_default_value = False
cancel_default_value = False
run_revocations_default_value = True

# Report fields owned by the n0s1 backend. On every `analyze` call they are
# copied from the backend's report into the local report file, which is the
# client-side source of truth (see n0s1_tasks in the backend report schema).
_SERVER_OWNED_REPORT_KEYS = ("n0s1_tasks",)
_SERVER_OWNED_FINDING_KEYS = ("ai_report", "leak_status", "leak_reason")
_ACTIVE_TASK_STATES = ("queued", "running")
_MIN_POLL_SECONDS = 5


def _merge_server_fields(local_report, remote_report, n0s1_tasks=None):
    """Return the local report with the backend-owned fields refreshed.

    The local report stays the base, so local-only data is kept. Only the
    server-owned per-finding fields and top-level keys are taken from the
    backend; secrets (sensitive_secret) are never copied.
    """
    if not isinstance(remote_report, dict):
        remote_report = {}
    if not isinstance(local_report, dict) or not local_report:
        merged = copy.deepcopy(remote_report)
        for finding in (merged.get("findings") or {}).values() if isinstance(merged.get("findings"), dict) else []:
            if isinstance(finding, dict):
                finding.pop("sensitive_secret", None)
    else:
        merged = copy.deepcopy(local_report)
        local_findings = merged.get("findings")
        remote_findings = remote_report.get("findings")
        if isinstance(local_findings, dict) and isinstance(remote_findings, dict):
            for finding_id, remote_finding in remote_findings.items():
                local_finding = local_findings.get(finding_id)
                if not isinstance(local_finding, dict) or not isinstance(remote_finding, dict):
                    continue
                for key in _SERVER_OWNED_FINDING_KEYS:
                    if key in remote_finding:
                        local_finding[key] = copy.deepcopy(remote_finding[key])
    for key in _SERVER_OWNED_REPORT_KEYS:
        value = remote_report.get(key)
        if key == "n0s1_tasks" and n0s1_tasks is not None:
            value = n0s1_tasks
        if value is not None:
            merged[key] = copy.deepcopy(value)
        else:
            merged.pop(key, None)  # backend no longer publishes it: don't keep a stale copy
    return merged


def _revocation_approved(report: dict) -> bool:
    """True if any finding has a revocation approved or being sent (backend projection)."""
    findings = (report or {}).get("findings") or {}
    for finding in (findings.values() if isinstance(findings, dict) else findings):
        state = (((finding or {}).get("ai_report") or {}).get("revocation") or {}).get("state")
        if state in ("approved", "executing"):
            return True
    return False


def _revocation_sent_by_backend(report: dict) -> bool:
    """True if no approved revocation is waiting for this client: each one still "approved" is
    sent by the n0s1 backend itself (sent_by="backend": a dashboard approval on a scan whose
    secrets it holds), and "executing" ones are already being sent."""
    findings = (report or {}).get("findings") or {}
    for finding in (findings.values() if isinstance(findings, dict) else findings):
        rev = ((finding or {}).get("ai_report") or {}).get("revocation") or {}
        if rev.get("state") == "approved" and rev.get("sent_by") != "backend":
            return False
    return True


class ScanCancelled(Exception):
    """Raised by scan() when its stop_event is set (e.g. the MCP client cancelled the call)."""


class SecretScanner():
    def __init__(self, target=None, regex_file=regex_file_default_value, config_file=config_file_default_value,
                 report_file=report_file_default_value, report_format=report_format_default_value,
                 post_comment=post_comment_default_value, skip_comment=skip_comment_default_value,
                 show_matched_secret_on_logs=show_matched_secret_on_logs_default_value,
                 ai_analysis=ai_analysis_default_value, private=private_default_value, debug=debug_default_value,
                 secret_manager=secret_manager_default_value, contact_help=contact_help_default_value,
                 label=label_default_value, timeout=timeout_default_value, limit=limit_default_value,
                 insecure=insecure_default_value, map=map_default_value, map_file=map_file_default_value,
                 scope=scope_default_value, api_key=api_key_default_value, server=server_default_value,
                 email=email_default_value, owner=owner_default_value, repo=repo_default_value,
                 branch=branch_default_value, scan_path=scan_path_default_value,
                 report_uuid=report_uuid_default_value, n0s1_token=n0s1_token_default_value,
                 wait=wait_default_value, allow_secret_upload=allow_secret_upload_default_value,
                 revoke=revoke_default_value, confirm_revoke=confirm_revoke_default_value,
                 cancel=cancel_default_value, run_revocations=run_revocations_default_value,
                 max_items=None, exclude=None, default_excludes=True, git_branches=False,
                 clone=False, git_history=False, validate=None):
        global n0s1_version
        self.logging_function = log_message

        self.target = None
        self.regex_file = None
        self.config_file = None
        self.report_file = None
        self.report_format = None
        self.post_comment = None
        self.skip_comment = None
        self.show_matched_secret_on_logs = None
        self.ai_analysis = None
        self.private = None
        self.debug = None
        self.secret_manager = None
        self.contact_help = None
        self.label = None
        self.timeout = None
        self.limit = None
        self.insecure = None
        self.map = None
        self.map_file = None
        self.scope = None
        self.api_key = None
        self.server = None
        self.email = None
        self.owner = None
        self.repo = None
        self.branch = None
        self.scan_path = None
        self.report_uuid = None
        self.n0s1_token = None
        self.wait = None
        self.revoke_findings = []
        self.confirm_revoke = False
        self.validate_findings = None     # None: don't validate again; []: all findings
        self._validate_empty_id = False
        self._validation_started = False
        self._backend_runs_validation = False
        self.cancel = False
        self.run_revocations = True
        self.max_items = None
        self.exclude = []
        self.default_excludes = True
        self.git_branches = False
        self.clone = False
        self.git_history = False
        # A threading.Event a caller (the MCP server) sets to stop a running scan.
        self.stop_event = None
        self.allow_secret_upload = False
        # Outcome of the last scan(), for callers such as the MCP server:
        self.mode = "community"           # "professional" when an n0s1 API key was accepted
        self.uploaded = False             # the backend stored the report
        self.connection_warning = None    # an API key was set but rejected / unreachable
        self.last_ai_task_state = None
        self.last_next_poll_after = None

        self.regex_config = None
        self.cfg = None
        self.controller = None
        self.scan_arguments = None
        self.scope_config = None
        self.report_json = None
        self.report_sensitive_json = None
        self.raw_chars_scanned = 0

        datetime_now_obj = datetime.now(timezone.utc)
        date_utc = datetime_now_obj.strftime("%Y-%m-%dT%H:%M:%S")

        self.report_json = {"tool": {"name": "n0s1", "version": n0s1_version, "author": "Spark 1 Security"},
                       "scan_date": {"timestamp": datetime_now_obj.timestamp(), "date_utc": date_utc},
                       "regex_config": {}, "findings": {}}

        self.set(target=target, regex_file=regex_file, config_file=config_file, report_file=report_file, report_format=report_format, post_comment=post_comment, skip_comment=skip_comment, show_matched_secret_on_logs=show_matched_secret_on_logs, ai_analysis=ai_analysis, private=private, debug=debug, secret_manager=secret_manager, contact_help=contact_help, label=label, timeout=timeout, limit=limit, insecure=insecure, map=map, map_file=map_file, scope=scope, api_key=api_key, server=server, email=email, owner=owner, repo=repo, branch=branch, scan_path=scan_path, report_uuid=report_uuid, n0s1_token=n0s1_token, wait=wait, allow_secret_upload=allow_secret_upload, revoke=revoke, confirm_revoke=confirm_revoke, cancel=cancel,
                 run_revocations=run_revocations, max_items=max_items, exclude=exclude,
                 default_excludes=default_excludes, git_branches=git_branches, clone=clone,
                 git_history=git_history, validate=validate)


    def set(self, target=None, regex_file=None, config_file=None, report_file=None, report_format=None, post_comment=None,
            skip_comment=None, show_matched_secret_on_logs=None, ai_analysis=None, private=None, debug=None, secret_manager=None,
            contact_help=None, label=None, timeout=None, limit=None, insecure=None, map=None, map_file=None, scope=None,
            api_key=None, server=None, email=None, owner=None, repo=None, branch=None, scan_path=None, report_uuid=None,
            n0s1_token=None, wait=None, allow_secret_upload=None, revoke=None, confirm_revoke=None,
            cancel=None, run_revocations=None, max_items=None, exclude=None, default_excludes=None,
            git_branches=None, clone=None, git_history=None, validate=None):
        global DEBUG
        if target is not None:
            self.target = target
            self._setup_target()
        if regex_file is not None:
            self.regex_file = regex_file
            self._setup_regex_config()
        if config_file is not None:
            self.config_file = config_file
            self._setup_cfg()
        if report_file is not None:
            self.report_file = report_file
        if report_format is not None:
            self.report_format = report_format
        if post_comment is not None:
            self.post_comment = post_comment
        if skip_comment is not None:
            self.skip_comment = skip_comment
        if show_matched_secret_on_logs is not None:
            self.show_matched_secret_on_logs = show_matched_secret_on_logs
        if ai_analysis is not None:
            self.ai_analysis = ai_analysis
        if private is not None:
            self.private = private
        if debug is not None:
            self.debug = debug
        if secret_manager is not None:
            self.secret_manager = secret_manager
        if contact_help is not None:
            self.contact_help = contact_help
        if label is not None:
            self.label = label
        if timeout is not None:
            self.timeout = timeout
        if limit is not None:
            self.limit = limit
        if insecure is not None:
            self.insecure = insecure
        if map is not None:
            self.map = map
            self.scope_config = self.get_scope_config()
        if map_file is not None:
            self.map_file = map_file
            self.scope_config = self.get_scope_config()
        if scope is not None:
            self.scope = scope
            self.scope_config = self.get_scope_config()
        if api_key is not None:
            self.api_key = api_key
        if server is not None:
            self.server = server
        if email is not None:
            self.email = email
        if owner is not None:
            self.owner = owner
        if repo is not None:
            self.repo = repo
        if branch is not None:
            self.branch = branch
        if scan_path is not None:
            self.scan_path = scan_path
        if report_uuid is not None:
            self.report_uuid = report_uuid
        if n0s1_token is not None:
            self.n0s1_token = n0s1_token
        if wait is not None:
            self.wait = wait
        if allow_secret_upload is not None:
            self.allow_secret_upload = allow_secret_upload
        if revoke is not None:
            # Finding IDs whose live credential analyze() approves revoking (needs confirm_revoke).
            self.revoke_findings = [revoke] if isinstance(revoke, str) else list(revoke)
        if confirm_revoke is not None:
            self.confirm_revoke = bool(confirm_revoke)
        if validate is not None:
            # analyze() tests the report's credentials again: True for all, or finding IDs.
            # An empty list or ID is refused by analyze(): it must never mean "all".
            if validate is False:
                ids = None
            else:
                ids = [validate] if validate is True or isinstance(validate, str) else list(validate)
            self._validate_empty_id = ids is not None and (not ids or not all(ids))
            self.validate_findings = [] if ids and True in ids else ids
            self._validation_started = False
            self._backend_runs_validation = False
        if cancel is not None:
            # analyze() cancels the report's AI analysis instead of advancing it.
            self.cancel = bool(cancel)
        if max_items is not None:
            # Stop after this many items (tickets, pages, messages, files) on any platform.
            # Unlike limit (the page size of each platform request), this caps the scan itself.
            self.max_items = int(max_items) if int(max_items) > 0 else None
        if exclude is not None:
            self.exclude = list(exclude)          # local_scan: extra folder/file names to skip
        if default_excludes is not None:
            self.default_excludes = bool(default_excludes)
        if git_branches is not None:
            self.git_branches = bool(git_branches)  # local_scan: also scan every branch of git repos
        if clone is not None:
            self.clone = bool(clone)  # github/gitlab: scan a temporary clone instead of the API
        if git_history is not None:
            self.git_history = bool(git_history)  # also scan every older file version in git
        if run_revocations is not None:
            # False (MCP): analyze() never sends an approved revocation, so it doesn't run
            # the client step while one is approved; the user runs `n0s1 analyze` instead.
            self.run_revocations = bool(run_revocations)

        DEBUG = self.debug

        self.scan_arguments = {"scan_comment": not self.skip_comment, "post_comment": self.post_comment, "secret_manager": self.secret_manager,
                          "contact_help": self.contact_help, "label": self.label, "report_format": self.report_format, "ai_analysis": self.ai_analysis,
                          "private": self.private, "debug": self.debug, "show_matched_secret_on_logs": self.show_matched_secret_on_logs,
                          "scan_target": self.target, "timeout": self.timeout, "limit": self.limit, "scan_scope": self.get_scope_config()}
        self.report_json["tool"]["scan_arguments"] = self.scan_arguments

    def _setup_target(self):
        command = self.target

        if command.find("_scan") == -1:
            command += "_scan"

        controller_factory = platform_controller.factory
        self.controller = controller_factory.get_platform(command)
        self.set_logging_function(self.logging_function)

    def set_logging_function(self, logging_function):
        self.logging_function = logging_function
        if self.controller:
            self.controller.set_log_message_callback(self.logging_function)

    def log_message(self, message, level=logging.INFO):
        self.logging_function(message, level)

    def get_controller_mapping(self, levels=-1, limit=None):
        self._set_controller_config()
        return self.controller.get_mapping(levels=levels, limit=limit)

    def _set_controller_config(self):
        controller_config = self.controller.get_config()
        TOKEN = None
        SERVER = None
        EMAIL = None
        if self.target.lower() == "local_scan" or self.target.lower() == "local":
            controller_config["scan_path"] = self.scan_path
            controller_config["exclude"] = list(self.exclude or [])
            controller_config["default_excludes"] = self.default_excludes
            controller_config["git_branches"] = self.git_branches
            controller_config["git_history"] = self.git_history

        elif self.target.lower() == "linear_scan" or self.target.lower() == "linear":
            TOKEN = os.getenv("LINEAR_TOKEN")
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["token"] = TOKEN

        elif self.target.lower() == "slack_scan" or self.target.lower() == "slack":
            TOKEN = os.getenv("SLACK_TOKEN")
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["token"] = TOKEN

        elif self.target.lower() == "asana_scan" or self.target.lower() == "asana":
            TOKEN = os.getenv("ASANA_TOKEN")
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["token"] = TOKEN

        elif self.target.lower() == "zendesk_scan" or self.target.lower() == "zendesk":
            SERVER = os.getenv("ZENDESK_SERVER")
            EMAIL = os.getenv("ZENDESK_EMAIL")
            TOKEN = os.getenv("ZENDESK_TOKEN")
            if self.server and len(self.server) > 0:
                SERVER = self.server
            if self.email and len(self.email) > 0:
                EMAIL = self.email
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["server"] = SERVER
            controller_config["email"] = EMAIL
            controller_config["token"] = TOKEN

        elif self.target.lower() == "github_scan" or self.target.lower() == "github":
            OWNER = os.getenv("GITHUB_ORG")
            REPO = os.getenv("GITHUB_REPO")
            BRANCH = os.getenv("GIT_BRANCH")
            TOKEN = os.getenv("GITHUB_TOKEN")
            if self.owner and len(self.owner) > 0:
                OWNER = self.owner
            if self.repo and len(self.repo) > 0:
                REPO = self.repo
            if self.branch and len(self.branch) > 0:
                BRANCH = self.branch
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["owner"] = OWNER
            controller_config["repo"] = REPO
            controller_config["branch"] = BRANCH
            controller_config["token"] = TOKEN
            controller_config["clone"] = self.clone
            controller_config["git_history"] = self.git_history

        elif self.target.lower() == "gitlab_scan" or self.target.lower() == "gitlab":
            URL = os.getenv("GITLAB_URL", "https://gitlab.com")
            GROUP = os.getenv("GITLAB_GROUP")
            PROJECT = os.getenv("GITLAB_PROJECT")
            BRANCH = os.getenv("GIT_BRANCH")
            TOKEN = os.getenv("GITLAB_TOKEN")
            if self.server and len(self.server) > 0:
                URL = self.server
            if self.owner and len(self.owner) > 0:
                GROUP = self.owner
            if self.repo and len(self.repo) > 0:
                PROJECT = self.repo
            if self.branch and len(self.branch) > 0:
                BRANCH = self.branch
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["url"] = URL
            controller_config["group"] = GROUP
            controller_config["project"] = PROJECT
            controller_config["branch"] = BRANCH
            controller_config["token"] = TOKEN
            controller_config["clone"] = self.clone
            controller_config["git_history"] = self.git_history

        elif self.target.lower() == "wrike_scan" or self.target.lower() == "wrike":
            TOKEN = os.getenv("WRIKE_TOKEN")
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["token"] = TOKEN

        elif self.target.lower() == "jira_scan" or self.target.lower() == "jira":
            SERVER = os.getenv("JIRA_SERVER")
            EMAIL = os.getenv("JIRA_EMAIL")
            TOKEN = os.getenv("JIRA_TOKEN")
            if self.server and len(self.server) > 0:
                SERVER = self.server
            if self.email and len(self.email) > 0:
                EMAIL = self.email
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["server"] = SERVER
            controller_config["email"] = EMAIL
            controller_config["token"] = TOKEN

        elif self.target.lower() == "confluence_scan" or self.target.lower() == "confluence":
            SERVER = os.getenv("CONFLUENCE_SERVER")
            if not SERVER:
                SERVER = os.getenv("JIRA_SERVER")
            EMAIL = os.getenv("CONFLUENCE_EMAIL")
            if not EMAIL:
                EMAIL = os.getenv("JIRA_EMAIL")
            TOKEN = os.getenv("CONFLUENCE_TOKEN")
            if not TOKEN:
                TOKEN = os.getenv("JIRA_TOKEN")
            if self.server and len(self.server) > 0:
                SERVER = self.server
            if self.email and len(self.email) > 0:
                EMAIL = self.email
            if self.api_key and len(self.api_key) > 0:
                TOKEN = self.api_key
            controller_config["server"] = SERVER
            controller_config["email"] = EMAIL
            controller_config["token"] = TOKEN
        else:
            return

        controller_config["timeout"] = self.timeout
        controller_config["limit"] = self.limit
        controller_config["insecure"] = self.insecure
        controller_config["scan_scope"] = self.scope_config

        self.controller.set_config(controller_config)

    def _setup_regex_config(self):
        if os.path.exists(self.regex_file):
            with open(self.regex_file, "r") as f:
                extension = os.path.splitext(self.regex_file)[1]
                if extension.lower() == ".yaml".lower():
                    self.regex_config = yaml.safe_load(f)
                else:
                    self.regex_config = toml.load(f)
        else:
            self.log_message(f"Regex file [{self.regex_file}] not found!", level=logging.WARNING)
        self.report_json["regex_config"] = self.regex_config

    def _setup_cfg(self):
        if os.path.exists(self.config_file):
            with open(self.config_file, "r") as f:
                self.cfg = yaml.safe_load(f)
        else:
            self.log_message(f"Config file [{self.config_file}] not found!", level=logging.WARNING)

    def save_report(self, report_format=""):
        if len(report_format) <=0:
            report_format = self.report_format
        try:
            if report_format.lower().find("sarif".lower()) != -1:
                github_report = report_sarif.n0s1_report_to_sarif_report(self.report_json)
                github_report.write_report(self.report_file)
                return True
            elif report_format.lower().find("gitlab".lower()) != -1:
                gitlab_report = report_gitlab.n0s1_report_to_gitlab_report(self.report_json)
                gitlab_report.write_report(self.report_file)
                return True
            else:
                with open(self.report_file, "w") as f:
                    json.dump(self.report_json, f)
                    return True
        except Exception as e:
            self.log_message(str(e), level=logging.ERROR)

        return False

    def get_report(self):
        if self.report_json is not None:
            return self.report_json
        return {}

    def report_leaked_secret(self, scan_text_result):
        return self.report_leaked_secrets([scan_text_result])

    def report_leaked_secrets(self, scan_text_results):
        """Record every finding of one scanned text, then post a single comment listing them all."""
        if not scan_text_results:
            return True
        finding_infos = [self._record_finding(result) for result in scan_text_results]
        first = scan_text_results[0]
        post_comment = first.get("scan_arguments", {}).get("post_comment", False)
        if post_comment:
            issue_id = first.get("ticket_data", {}).get("issue_id", "")
            url = first.get("ticket_data", {}).get("url", "")
            comment_template = self.cfg.get("comment_params", {}).get("message_template", "")
            bot_name = self.cfg.get("comment_params", {}).get("bot_name", "bot")
            secret_manager = first.get("scan_arguments", {}).get("secret_manager", "")
            contact_help = first.get("scan_arguments", {}).get("contact_help", "")
            label = first.get("scan_arguments", {}).get("label", "")
            format_variables = ["finding_info", "bot_name", "secret_manager", "contact_help", "label"]
            for variable in format_variables:
                if comment_template.find(variable) == -1:
                    comment_template += f"\n{variable}: {{{variable}}}"
            comment = comment_template.format(finding_info="\n\n".join(finding_infos), bot_name=bot_name,
                                              secret_manager=secret_manager,
                                              contact_help=contact_help, label=label)
            if self.controller.get_name().lower() == "Slack".lower():
                comment = comment + f"\nLeak source: {url}"

            return self.controller.post_comment(issue_id, comment)
        return True

    def _record_finding(self, scan_text_result):
        """Log one finding and add it to the reports; return its finding_info text for the comment."""
        snippet_text = scan_text_result.get("snippet_text", "")
        sanitized_secret = scan_text_result.get("sanitized_secret", "")
        mocked_secret = scan_text_result.get("mocked_secret", "")
        matched = scan_text_result.get("matched_regex_config", {})
        regex_id = matched.get("id", "")
        regex_description = matched.get("description", "")
        regex = matched.get("regex", "")
        platform = scan_text_result.get("ticket_data", {}).get("platform", "")
        field = scan_text_result.get("ticket_data", {}).get("field", "")
        url = scan_text_result.get("ticket_data", {}).get("url", "")
        show_matched_secret_on_logs = scan_text_result.get("scan_arguments", {}).get("show_matched_secret_on_logs",
                                                                                     False)
        line_number = scan_text_result.get("line_number", -1)
        encoding = scan_text_result.get("encoding") or []

        finding_info = "Platform:[{platform}] Field:[{field}] ID:[{regex_config_id}] Description:[{regex_config_description}] Regex: {regex}\n############## Sanitized Secret Leak ##############\n {leak}\n############## Sanitized Secret Leak ##############"
        finding_info = finding_info.format(regex_config_id=regex_id, regex_config_description=regex_description,
                                           regex=regex, platform=platform, field=field, leak=sanitized_secret)
        if encoding:
            finding_info = f"Encoding:[{' > '.join(encoding)}] " + finding_info

        self.log_message("\nPotential secret leak regex match!")
        self.log_message(finding_info)

        reported_secret = sanitized_secret
        if show_matched_secret_on_logs:
            reported_secret = snippet_text
            self.log_message(
                f"\n##################### Secret  #####################\n{snippet_text}\n##################### Secret  #####################")

        leak_url = url
        url_with_line_number = False
        if line_number > 0 and (
                self.controller.get_name().lower() == "GitHub".lower() or
                self.controller.get_name().lower() == "GitLab".lower() or
                self.controller.get_name().lower() == "LocalFilesystem".lower()
        ):
            url_with_line_number = True
            leak_url = f"{url}#L{line_number}"
        self.log_message(f"\nLeak source: {leak_url}")

        self.log_message("\n\n")
        # A ticket may name a steadier URL for the ID: a clone's permalink changes with every
        # commit, its branch URL does not.
        id_url = scan_text_result.get("ticket_data", {}).get("finding_id_url") or url
        finding_id = f"{id_url}_{sanitized_secret}"
        if encoding:  # several secrets of one encoded blob share its sanitized text
            finding_id += f"_{scan_text_result.get('secret', '')}"
        finding_id = _sha1_hash(finding_id)
        new_finding = {"id": finding_id, "url": url, "secret": reported_secret, "mocked_secret": mocked_secret,
                       "details": {"matched_regex_config": scan_text_result["matched_regex_config"],
                                   "platform": platform, "ticket_field": field}
                       }
        if encoding:
            new_finding["details"]["encoding"] = encoding
        ticket_data = scan_text_result.get("ticket_data", {})
        git = ticket_data.get("git")
        if git:  # where git holds this file version
            branches = git.get("branches")
            lookup = ticket_data.get("git_branches_lookup")
            if branches is None and callable(lookup):
                # A history version: the branches whose history holds its commit, looked up only
                # for findings (once per file version: the ticket keeps the answer).
                try:
                    branches = lookup()
                except Exception as e:
                    self.log_message(f"Unable to list the branches holding {git.get('commit', '')}: {e}",
                                     logging.WARNING)
                    branches = []
                git["branches"] = branches
            new_finding["details"]["git"] = {"branches": branches or [],
                                             "path": git.get("path", ""), "commit": git.get("commit", ""),
                                             "blob": git.get("blob", "")}
            if git.get("history"):
                new_finding["details"]["git"]["history"] = True

        if url_with_line_number:
            new_finding["url"] = leak_url

        if finding_id not in self.report_json["findings"]:
            self.report_json["findings"][finding_id] = new_finding
            if not self.report_sensitive_json:
                self.report_sensitive_json = json.loads(json.dumps(self.report_json))
            if not self.report_sensitive_json.get("findings", None):
                self.report_sensitive_json["findings"] = {}
            self.report_sensitive_json["findings"][finding_id] = json.loads(json.dumps(new_finding))
            self.report_sensitive_json["findings"][finding_id]["sensitive_secret"] = scan_text_result.get("secret", "")
        return finding_info

    def get_scope_config(self):
        scope_config = None
        if self.scope:
            scope_terms = ["jql", "cql", "search", "query"]
            for t in scope_terms:
                query_index = self.scope.lower().replace(" ", "").find(f"{t}:".lower())
                if query_index == 0:
                    query = self.scope[len(t) + 1:]
                    scope_config = {t: query}
                    return scope_config

        if self.map and self.map.lower() != "Disabled".lower():
            # New mapping. Skipp loading old mapped scope
            return scope_config
        if self.map_file:
            map_file = self.map_file
            if os.path.exists(map_file):
                with open(map_file, "r") as f:
                    scope_config = json.load(f)
                if self.scope and scope_config:
                    fields = str(self.scope).split("/")
                    if len(fields) > 1:
                        from langchain_text_splitters import RecursiveJsonSplitter
                        json_str = json.dumps(scope_config)
                        max_size = len(json_str)
                        chunk_index = int(fields[0]) - 1
                        chunks = int(fields[1])

                        chunk_max = max_size - 1
                        chunk_min = 1
                        chunk_size = int((chunk_min + chunk_max) / 2)

                        max_attempts = int(math.sqrt(max_size) + 5)

                        counter = 0
                        done = False
                        while not done:
                            counter += 1
                            if counter >= max_attempts:
                                break
                            splitter = RecursiveJsonSplitter(max_chunk_size=chunk_size)
                            json_chunks = splitter.split_json(json_data=scope_config)

                            if len(json_chunks) == chunks:
                                done = True
                            else:
                                if self.debug:
                                    message = f"Search counter: [{counter}]/[{max_attempts}] | Split nodes: {len(json_chunks)} | Binary search: {chunk_min}  < [chunk_size:{chunk_size}] < {chunk_max}"
                                    self.log_message(message, level=logging.WARNING)

                                if len(json_chunks) < chunks:
                                    # chunk_size too big
                                    chunk_max = chunk_size
                                else:
                                    # chunk_size too small
                                    chunk_min = chunk_size

                                chunk_size = int((chunk_min + chunk_max) / 2)

                        if len(json_chunks) > chunk_index:
                            scope_config = json_chunks[chunk_index]
            else:
                self.log_message(f"Map file [{map_file}] not found!", level=logging.WARNING)

        return scope_config

    def get_config(self):
        if self.cfg:
            return self.cfg
        return {}

    def scan(self):
        if self.git_history and not self.clone and self.target in ("github_scan", "gitlab_scan"):
            # Before any connection or report: the history is read from a clone, and silently
            # scanning without it would miss what the caller asked for.
            raise ValueError(f"{self.target}: git_history needs clone=True (the history is read from a clone)")

        mode = "community"
        n0s1_pro = None
        self.uploaded = False
        self.connection_warning = None
        if self.private:
            message = f"Private flag enabled. Authentication to n0s1 service skipped!"
            self.log_message(message)
        else:
            N0S1_TOKEN = self.n0s1_token or os.getenv("N0S1_TOKEN")
            if not N0S1_TOKEN:
                # No key: only count the scan. The answer doesn't matter, and the short timeout
                # keeps an unreachable backend from holding up the scan.
                self.log_message("No n0s1 API key (N0S1_TOKEN) set: only usage data (scan target and "
                                 "report format) is sent to n0s1, never findings. Use --private to "
                                 "send nothing.")
                spark1.Spark1().is_connected(self.scan_arguments, timeout=USAGE_TIMEOUT)
            else:
                n0s1_pro = spark1.Spark1(token_auth=N0S1_TOKEN)
                if n0s1_pro.is_connected(self.scan_arguments):
                    mode = "professional"
                else:
                    self.connection_warning = (
                        f"An n0s1 API key is set, but {n0s1_pro.base_url} rejected it or could not be "
                        f"reached. The scan runs in community mode and its report is not uploaded. Check "
                        f"the key with: curl -H \"Authorization: Bearer $N0S1_TOKEN\" "
                        f"{n0s1_pro.base_url}/api/v1/whoami")
                    self.log_message(self.connection_warning, logging.WARNING)
                    n0s1_pro = None
        self.mode = mode
        message = f"Starting scan in {mode} mode..."
        self.log_message(message)

        if self.report_uuid:
            self.report_json["uuid"] = self.report_uuid

        self._set_controller_config()
        if not self.regex_config or not self.controller:
            raise ValueError("No regex configuration provided to the scanner")
            return
        scan_comment = self.scan_arguments.get("scan_comment", False)
        post_comment = self.scan_arguments.get("post_comment", False)
        limit = self.scan_arguments.get("limit", None)

        scanned_items = 0
        for ticket in self.controller.get_data(scan_comment, limit):
            if self.stop_event is not None and self.stop_event.is_set():
                raise ScanCancelled(f"Scan stopped after {scanned_items} item(s).")
            if self.max_items and scanned_items >= self.max_items:
                self.log_message(f"Reached --max-items [{self.max_items}]: stopping the scan here.")
                break
            scanned_items += 1
            issue_id = ticket.get("issue_id")
            url = ticket.get("url")
            if self.debug:
                self.log_message(f"Scanning [{issue_id}]: {url}")

            comments = ticket.get("ticket", {}).get("comments", {}).get("data", [])
            label = self.cfg.get("comment_params", {}).get("label", "")
            post_comment_for_this_issue = post_comment
            if post_comment_for_this_issue:
                for comment in comments:
                    if comment.lower().find(label.lower()) != -1:
                        # Comment with leak warning has been already posted. Skip
                        # posting a new comment again
                        post_comment_for_this_issue = False
                        break
            self.scan_arguments["post_comment"] = post_comment_for_this_issue

            for key in ticket.get("ticket", {}):
                item = ticket.get("ticket", {}).get(key, {})
                name = item.get("name", "")
                data = item.get("data", None)
                data_type = item.get("data_type", None)
                if data_type and data_type.lower() == "str".lower():
                    if data and data.lower().find(label.lower()) == -1:
                        self.scan_text_and_report_leaks(data, name, self.regex_config, self.scan_arguments, ticket)
                elif data_type:
                    for item_data in data:
                        if item_data and item_data.lower().find(label.lower()) == -1:
                            self.scan_text_and_report_leaks(item_data, name, self.regex_config, self.scan_arguments, ticket)
        self.report_json["raw_chars_scanned"] = self.raw_chars_scanned
        if n0s1_pro:
            uploaded_report = n0s1_pro.upload_report(
                self.report_json,
                ai_analysis=self.ai_analysis,
                sensitive_json=self.report_sensitive_json,
                allow_secret_upload=self.allow_secret_upload,
            )
            if uploaded_report is not None:   # None: the upload failed; keep the local report
                self.report_json = uploaded_report
            self.uploaded = bool(n0s1_pro.last_upload_ok)
            if not self.uploaded:
                self.log_message(f"The report was not uploaded to {n0s1_pro.base_url}; the local report "
                                 f"has the findings.", logging.WARNING)
            elif self.ai_analysis:
                self.report_uuid = self.report_json.get("uuid", "")
                if self.wait:
                    self.analyze_blocking(self.wait)
                else:
                    self.log_message(
                        f"AI analysis queued. Run: n0s1 analyze --report-uuid {self.report_uuid }"
                    )

        return self.report_json


    def analyze(self) -> str:
        """Submit/advance async AI analysis.

        Returns the current ai_analysis_status string, or one of the sentinel
        values "error" (misconfiguration / HTTP failure) and "submitted"
        (first-time submission with no prior UUID).

        After a status other than waiting_client, self.backend_report holds the
        report as the backend stores it (ai_report verdicts included).
        """
        self.backend_report = None
        N0S1_TOKEN = self.n0s1_token or os.getenv("N0S1_TOKEN")
        if not N0S1_TOKEN:
            self.log_message("n0s1 API key is required for the analyze command. Use --n0s1-api-key or set the N0S1_TOKEN environment variable.")
            return "error"

        report_uuid = self.report_uuid
        report_file_path = self.report_file
        local_report = None

        if report_file_path and (not report_uuid or os.path.exists(report_file_path)):
            # Load the local report whenever it exists: without --allow-secret-upload it is
            # the only place the encrypted secrets live (split custody), also when
            # --report-uuid is given.
            try:
                with open(report_file_path) as f:
                    local_report = json.load(f)
            except Exception as e:
                if not report_uuid:
                    self.log_message(f"Failed to read report file: {e}")
                    return "error"
                local_report = None
            if isinstance(local_report, dict) and report_uuid and \
                    local_report.get("uuid") not in (None, "", report_uuid):
                self.log_message(f"Report file [{report_file_path}] belongs to report "
                                 f"[{local_report.get('uuid')}], not [{report_uuid}]; ignoring it.")
                local_report = None
            if not report_uuid and isinstance(local_report, dict):
                report_uuid = local_report.get("uuid")

        if not report_uuid and not local_report:
            self.log_message("Provide a report UUID or a report file.")
            return "error"

        n0s1_pro = spark1.Spark1(token_auth=N0S1_TOKEN)

        if self._validate_empty_id:
            self.log_message("Nothing was validated: no finding ID was given. Use --validate without an ID "
                             "(SDK: validate=True) to test all the report's credentials.")
            return "error"

        if self.validate_findings is not None and (self.cancel or self.revoke_findings):
            self.log_message("--validate can't be used together with --cancel or --revoke.")
            return "error"

        if self.cancel:
            if self.revoke_findings:
                self.log_message("--cancel and --revoke can't be used together.")
                return "error"
            if not report_uuid:
                self.log_message("--cancel needs the report UUID: pass --report-uuid, or a report file that has one.")
                return "error"
            return self._cancel_analysis(n0s1_pro, report_uuid)

        if report_uuid and self.revoke_findings:
            if not self._approve_revocations(n0s1_pro, report_uuid):
                return "error"

        if self.validate_findings is not None and not self._validation_started:
            if not report_uuid:
                self.log_message("--validate needs the report UUID: pass --report-uuid, or a report file that has one.")
                return "error"
            if not self._start_validation(n0s1_pro, report_uuid, local_report):
                return "error"
            self._validation_started = True   # --wait calls analyze() again: start only once

        if report_uuid:
            status_data = n0s1_pro.get_scan_status(report_uuid)
            if status_data is None:
                reason = n0s1_pro.last_status_error
                self.log_message(f"Report [{report_uuid}] "
                                 f"{reason if isinstance(reason, str) else 'not found on backend'}.")
                return "error"

            ai_status = status_data.get("ai_analysis_status")
            n0s1_tasks = status_data.get("n0s1_tasks")
            self._record_tasks(n0s1_tasks)

            if ai_status == "waiting_client" and self._backend_runs_validation:
                self.log_message(f"The n0s1 backend is testing the credentials of report [{report_uuid}].")
                return "pending"

            if ai_status == "waiting_client":
                remote_report = status_data.get("report")
                if not remote_report:
                    self.log_message("Backend returned no report data.")
                    return "error"

                # Custody: with --allow-secret-upload the backend holds the ciphertext
                # (and the key); otherwise the ciphertext lives only in the local
                # report and the backend only holds the key (split custody).
                backend_custody = bool(spark1._has_sensitive_secrets(remote_report))
                target_report = local_report
                if not target_report or backend_custody:
                    target_report = remote_report
                else:
                    # ai_report is server-owned: always take the backend's copy, so later
                    # rounds (e.g. analysis requests) reach the local report too.
                    findings = target_report.get("findings", {})
                    for f in findings:
                        if "ai_report" in remote_report.get("findings", {}).get(f, {}):
                            target_report["findings"][f]["ai_report"] = copy.deepcopy(
                                remote_report["findings"][f]["ai_report"])

                if "uuid" not in target_report or not target_report["uuid"] or len(str(target_report["uuid"])) <= 0:
                    target_report["uuid"] = report_uuid

                if not self.run_revocations and _revocation_approved(remote_report):
                    # The client step would also send the approved revocation.
                    if _revocation_sent_by_backend(remote_report):
                        self.log_message(
                            f"A credential revocation is approved for report [{report_uuid}]. n0s1 sends it "
                            f"from its backend (or is already sending it); check the dashboard for the result. "
                            f"Nothing was sent from here.")
                        return "revocation_pending"
                    self.log_message(
                        f"A credential revocation is approved for report [{report_uuid}]. It runs when you run "
                        f"`n0s1 analyze --report-uuid {report_uuid}` yourself, not through MCP. "
                        f"Nothing was sent.")
                    return "revocation_pending"

                updated_report = n0s1_pro.execute_request_validators(target_report)
                summary = getattr(n0s1_pro, "last_validation", None) or {}
                if summary.get("skipped_no_key"):
                    self.log_message(
                        f"{summary['skipped_no_key']} finding(s) not validated: their encrypted credentials "
                        f"are not available for report [{report_uuid}] (the one-time report key was already "
                        f"used or expired, or they are in another report file). Run a new scan to validate them."
                    )
                    if not summary.get("executed"):
                        return "error"
                r = n0s1_pro.upload_responses(report_uuid, updated_report, include_secrets=backend_custody)
                if r and 200 <= r.status_code < 300:
                    if backend_custody:
                        # The backend holds the ciphertext and its new key. Any local
                        # copy is under the consumed key and can never be decrypted.
                        self._save_report(report_file_path, local_report, updated_report, n0s1_tasks,
                                          drop_local_secrets=True)
                    else:
                        local_base = self._keep_secrets_local(n0s1_pro, report_uuid, local_report, updated_report)
                        self._save_report(report_file_path, local_base, updated_report, n0s1_tasks)
                    self.log_message("HTTP responses uploaded. Backend will compute verdicts.")
                    self.log_message(f"Run again to check status: n0s1 analyze --report-uuid {report_uuid}")
                    return "pending_verdict"
                else:
                    status_code = r.status_code if r else "N/A"
                    self.log_message(f"Failed to upload responses. HTTP status: [{status_code}]")
                    return "error"

            # Every other state: refresh the local report so it reflects the
            # backend's view (n0s1_tasks, ai_report, ...). Callers decide whether
            # to call again from the report, not from the exit code.
            self._save_report(report_file_path, local_report, status_data.get("report"), n0s1_tasks)
            if isinstance(status_data.get("report"), dict):
                self.backend_report = status_data["report"]

            if ai_status == "complete":
                self.log_message(f"AI analysis complete for report [{report_uuid}].")
                info = status_data.get("validation")
                if isinstance(info, dict) and info.get("can_validate"):
                    self.log_message(f"You can test its credentials again until {info.get('validate_until')}: "
                                     f"n0s1 analyze --report-uuid {report_uuid} --validate")
                return "complete"

            if ai_status in ("pending", "pending_step1_batch", "pending_verdict", "pending_step4_batch"):
                self.log_message(f"AI analysis for report [{report_uuid}] in progress (status: {ai_status}). Try again later.")
                return ai_status

            if ai_status == "cancelled":
                finished = ((n0s1_tasks or {}).get("tasks") or {}).get("ai_validation", {}).get("finished_at")
                when = f" on {finished}" if finished else ""
                self.log_message(f"AI analysis for report [{report_uuid}] was cancelled{when}. No credentials "
                                 f"were tested after that. To validate them, run a new scan with --ai-analysis.")
                return "cancelled"

            if ai_status == "failed" and status_data.get("ai_failure_reason") == "stale":
                self.log_message(f"AI analysis for report [{report_uuid}] expired: `n0s1 analyze` was not run "
                                 f"in time. To validate the credentials, run a new scan with --ai-analysis.")
                return "expired"

            if ai_status == "failed":
                self.log_message(f"AI analysis failed for report [{report_uuid}].")
                return "failed"

            if not ai_status:
                self.log_message(f"Report [{report_uuid}] was uploaded without AI analysis, so there is "
                                 f"nothing to advance. To validate its credentials, run a new scan with "
                                 f"--ai-analysis.")
                return "skipped"

        self.log_message(f"AI analysis for report [{report_uuid}]: Nothing to do.")
        return "skipped"

    def _start_validation(self, n0s1_pro, report_uuid, local_report) -> bool:
        """--validate [FINDING_ID]: ask the backend to test the credentials again. The client
        step then runs as in any other analyze call. False if it can't start."""
        scan = n0s1_pro.get_scan_status(report_uuid)
        if scan is None:
            reason = n0s1_pro.last_status_error
            self.log_message(f"Report [{report_uuid}] "
                             f"{reason if isinstance(reason, str) else 'not found on backend'}.")
            return False
        info = scan.get("validation")
        if not isinstance(info, dict):
            self.log_message(f"Report [{report_uuid}] can't be validated again: this n0s1 backend doesn't "
                             f"support it.")
            return False
        if info.get("can_validate") and info.get("runs_on") == "cli" \
                and not spark1._has_sensitive_secrets(local_report):
            # Without them the run could only wait until it expires.
            self.log_message(f"The encrypted credentials of report [{report_uuid}] are only in the report file "
                             f"written by the scan. Pass that file with --report-file.")
            return False
        status, body = n0s1_pro.validate_again(report_uuid, self.validate_findings)
        error = body.get("error")
        if status == 202:
            self._backend_runs_validation = bool(scan.get("integration_id"))
            skipped = f" {body['skipped']} can't be tested." if body.get("skipped") else ""
            self.log_message(f"Testing the credentials of {body.get('findings')} finding(s) in report "
                             f"[{report_uuid}] again.{skipped} You can validate again until "
                             f"{body.get('validate_until')}.")
            return True
        if error == "in_progress":
            self.log_message(f"A validation of report [{report_uuid}] is already running; continuing it. "
                             f"Findings that are not part of it need another --validate afterwards.")
            return True
        if status is None:
            detail = "could not reach the n0s1 backend."
        elif status in (401, 403):
            detail = "not authorized. Check your n0s1 API key."
        else:
            detail = body.get("message") or error or f"HTTP status [{status}]."
        if body.get("finding_ids"):
            detail += " Unknown: " + ", ".join(body["finding_ids"])
        self.log_message(f"Report [{report_uuid}] not validated: {detail}")
        if error in ("no_secrets", "window_closed"):
            self.log_message("To validate, scan the same location again with --ai-analysis.")
        return False

    def _cancel_analysis(self, n0s1_pro, report_uuid) -> str:
        """--cancel: stop the report's AI analysis on the backend. Returns "cancel_ok" when
        it is cancelled (now or already), else "error"."""
        status, body = n0s1_pro.cancel_ai_analysis(report_uuid)
        if status == 200:
            self.log_message(f"AI analysis for report [{report_uuid}] cancelled. Findings that already had a "
                             f"verdict keep it; the others stay unvalidated. The credentials stored on the "
                             f"backend for this report were deleted.")
            return "cancel_ok"
        if status == 409 and body.get("ai_analysis_status") == "cancelled":
            self.log_message(f"AI analysis for report [{report_uuid}] was already cancelled.")
            return "cancel_ok"
        if status == 409:
            current = body.get("ai_analysis_status")
            detail = body.get("message") or body.get("error") or "refused by the backend"
            suffix = f" (status: {current})" if current else ""
            self.log_message(f"AI analysis for report [{report_uuid}] not cancelled: {detail}{suffix}")
        elif status == 404:
            self.log_message(f"Report [{report_uuid}] not found on backend (or this backend can't cancel "
                             f"AI analysis).")
        elif status in (401, 403):
            self.log_message("Not authorized to cancel this report's AI analysis. Check your n0s1 API key.")
        elif status is None:
            self.log_message("Could not reach the n0s1 backend to cancel the AI analysis.")
        else:
            self.log_message(f"Failed to cancel the AI analysis. HTTP status: [{status}]")
        return "error"

    def _approve_revocations(self, n0s1_pro, report_uuid) -> bool:
        """--revoke FINDING_ID [--confirm-revoke]: approve each revocation on the backend.
        Without --confirm-revoke only the warning is shown and nothing is approved."""
        if not self.confirm_revoke:
            self.log_message("WARNING: " + spark1.REVOKE_WARNING)
            self.log_message("Nothing was revoked. Re-run with --confirm-revoke to approve: "
                             + ", ".join(self.revoke_findings))
            return False
        ok = True
        for finding_id in self.revoke_findings:
            status, body = n0s1_pro.approve_revocation(report_uuid, finding_id, confirm=True)
            if status == 201:
                self.log_message(f"Revocation approved for finding [{finding_id}]; it runs on this "
                                 f"or the next analyze call. {body.get('warning', '')}")
            elif status == 409:
                self.log_message(f"Finding [{finding_id}] already has a revocation "
                                 f"({(body.get('revocation') or {}).get('state')}).")
            else:
                ok = False
                detail = body.get("message") or body.get("reason") or body.get("error") or status
                self.log_message(f"Revocation not approved for finding [{finding_id}]: {detail}")
        return ok

    def _keep_secrets_local(self, n0s1_pro, report_uuid, local_report, updated_report):
        """Split custody: store the new key on the backend (/rekey) and the new
        ciphertext only in the local report. Returns the local report to save.

        If the rekey fails, the remaining secrets are dropped locally: their old
        key is consumed and the new one was never stored, so they're unusable.
        """
        new_key = n0s1_pro.take_pending_rekey(report_uuid)
        if not isinstance(local_report, dict):
            return local_report  # no local copy loaded: nothing was encrypted locally
        base = copy.deepcopy(local_report)
        new_version = n0s1_pro.rekey(report_uuid, new_key) if new_key else None
        del new_key
        if base.get("report_key_version") is not None and new_version is None:
            base.pop("report_key_version", None)
        updated_findings = (updated_report or {}).get("findings", {})
        for finding_id, finding in (base.get("findings") or {}).items():
            if not isinstance(finding, dict):
                continue
            new_ct = (updated_findings.get(finding_id) or {}).get("sensitive_secret")
            if new_ct and new_version is not None:
                finding["sensitive_secret"] = new_ct
            else:
                finding.pop("sensitive_secret", None)
        if new_version is not None:
            base["report_key_version"] = new_version
        elif any(f.get("sensitive_secret") for f in updated_findings.values() if isinstance(f, dict)):
            self.log_message(
                f"Could not store a new report key for [{report_uuid}]; findings not validated yet "
                f"will need a new scan."
            )
        return base

    def _record_tasks(self, n0s1_tasks):
        """Remember the backend's ai_validation state and poll hint from n0s1_tasks."""
        self.last_ai_task_state = None
        self.last_next_poll_after = None
        if not isinstance(n0s1_tasks, dict):
            return
        task = (n0s1_tasks.get("tasks") or {}).get("ai_validation")
        if isinstance(task, dict):
            self.last_ai_task_state = task.get("state")
        hint = n0s1_tasks.get("next_poll_after")
        if isinstance(hint, (int, float)) and hint >= 0:
            self.last_next_poll_after = hint

    def _save_report(self, report_file_path, local_report, remote_report, n0s1_tasks=None,
                     drop_local_secrets=False):
        """Write the merged report to report_file_path (atomically). No-op without a path."""
        if not report_file_path or (not remote_report and n0s1_tasks is None):
            return
        if local_report is None and os.path.exists(report_file_path):
            try:
                with open(report_file_path) as f:
                    local_report = json.load(f)
            except Exception as e:
                self.log_message(f"Could not read local report [{report_file_path}], not overwriting it: {e}")
                return
        if drop_local_secrets and isinstance(local_report, dict):
            local_report = spark1._without_secrets(local_report)
            local_report.pop("report_key_version", None)
        merged = _merge_server_fields(local_report, remote_report or {}, n0s1_tasks)
        # Split custody: drop local ciphertext that no later step needs any more (verdict not
        # live, analysis done, revocation done / not available). The backend clears the key too.
        for finding in (merged.get("findings") or {}).values() if isinstance(merged.get("findings"), dict) else []:
            if isinstance(finding, dict) and finding.get("sensitive_secret") \
                    and (finding.get("ai_report") or {}).get("verdict") and not spark1._secret_still_needed(finding):
                finding.pop("sensitive_secret", None)
        tmp_path = f"{report_file_path}.tmp"
        try:
            with open(tmp_path, "w") as f:
                json.dump(merged, f, indent=2)
            os.replace(tmp_path, report_file_path)
            if self.debug:
                self.log_message(f"Updated report saved to [{report_file_path}].")
        except Exception as e:
            self.log_message(f"Could not save report: {e}")
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    def analyze_blocking(self, wait_minutes: int, poll_interval: int = 30) -> str:
        """Poll analyze() until a terminal state or timeout.

        Returns the same status strings as analyze(), plus "timeout" when
        wait_minutes elapses without reaching a terminal state.
        """
        _PENDING = {"pending", "pending_step1_batch", "pending_verdict", "pending_step4_batch", "submitted"}
        wait_seconds = wait_minutes * 60
        deadline = time.monotonic() + wait_seconds
        while True:
            status = self.analyze()
            if status in ("error", "revocation_pending"):
                return status   # revocation_pending: waiting for the user, not the backend
            state = self.last_ai_task_state
            if state is not None:
                # Backend publishes n0s1_tasks: it decides whether there's more to do
                # (also covers states this CLI doesn't know).
                keep_polling = state in _ACTIVE_TASK_STATES
            else:
                keep_polling = status in _PENDING  # older backend
            if not keep_polling:
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.log_message(
                    f"Timed out waiting for AI analysis after {wait_minutes}m (last status: {status})."
                )
                return "timeout"
            hint = self.last_next_poll_after
            wait = poll_interval if hint is None else max(int(hint), _MIN_POLL_SECONDS)
            sleep_for = min(wait, remaining)
            self.log_message(
                f"Status [{status}] — retrying in {int(sleep_for)}s "
                f"({int(remaining / 60)}m remaining)."
            )
            time.sleep(sleep_for)

    def scan_text_and_report_leaks(self, data, name, regex_config, scan_arguments, ticket):
        if data:
            self.raw_chars_scanned += len(data)
        scan_text_results = scan_text_all(regex_config, data)
        if not scan_text_results:
            return

        is_file_scan = (ticket.get("ticket", {}).get("file", {}).get("name", "").lower() == "file".lower())
        if is_file_scan:
            file_with_leak = ticket.get("url", "")
            global_allowlist_paths = regex_config.get("allowlist", {}).get("paths", [])
            if _text_matches_any_regex(file_with_leak, global_allowlist_paths):
                return

        ticket["field"] = name
        ticket["platform"] = self.controller.get_name()
        for scan_text_result in scan_text_results:
            scan_text_result["ticket_data"] = ticket
            scan_text_result["scan_arguments"] = scan_arguments
        self.report_leaked_secrets(scan_text_results)


def log_message(message, level=logging.INFO):
    global DEBUG
    debug_file = "n0s1_debug.log"

    if level == logging.NOTSET or level == logging.DEBUG:
        logging.debug(message)
    if level == logging.INFO:
        logging.info(message)
    if level == logging.WARNING:
        logging.warning(message)
    if level == logging.ERROR:
        logging.error(message)
    if level == logging.CRITICAL:
        logging.critical(message)

    if DEBUG:
        with open(debug_file, "a") as f:
            if f.tell() == 0:
                f.write("Debug logging message for n0s1\n")
            f.write(f"{message}\n")


def _sha1_hash(to_hash):
    try:
        message_digest = hashlib.sha256()
        string_m = str(to_hash)
        byte_m = bytes(string_m, encoding='utf')
        message_digest.update(byte_m)
        return message_digest.hexdigest()
    except TypeError as e:
        raise "Unable to generate SHA-256 hash for input string" from e


_REGEX_MODIFIERS = ["(?i)", "(?m)", "(?s)", "(?x)", "(?g)", "(?u)", "(?A)", "(?L)", "(?U)"]


def _normalize_regex(regex_str):
    for modifier in _REGEX_MODIFIERS:
        if regex_str.find(modifier) > 0:
            regex_str = regex_str.replace(modifier, "")
            regex_str = modifier + regex_str
    return regex_str


def _text_matches_any_regex(text, regexes):
    return any(_safe_re_search(_normalize_regex(r), text) for r in regexes)


def _safe_re_search(regex_str, text):
    global DEBUG
    m = None
    try:
        m = re.search(regex_str, text)
    except Exception:
        try:
            regex_str = regex_str.replace("(?i)", "")
            m = re.search(regex_str, text, re.IGNORECASE)
        except Exception as e:
            if DEBUG:
                log_message(str(e))
    return m


def _safe_re_finditer(regex_str, text):
    try:
        return re.finditer(regex_str, text)
    except Exception:
        try:
            return re.finditer(regex_str.replace("(?i)", ""), text, re.IGNORECASE)
        except Exception as e:
            if DEBUG:
                log_message(str(e))
    return iter(())


def _token_span(match, rule):
    """Span of the secret itself: the rule's secretGroup, else its first non-empty group, else the
    whole match. Rules like generic-api-key also match the surrounding `key = "..."` text, so the
    whole match would overstate how much of the token they capture."""
    group = rule.get("secretGroup")
    if isinstance(group, int) and 0 < group <= len(match.groups()) and match.group(group):
        return match.span(group)
    for i, g in enumerate(match.groups(), start=1):
        if g:
            return match.span(i)
    return match.span()


def _spans_overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def _overlaps(candidate, selected):
    """A match overlaps a selected secret when either one's whole match touches the other's token."""
    return (_spans_overlap(candidate["span"], selected["token"]) or
            _spans_overlap(selected["span"], candidate["token"]))


def _beats(candidate, selected):
    """candidate captures the selected token plus more, and its whole match is longer."""
    (tb, te), (sb, se) = candidate["token"], selected["token"]
    (cb, ce), (wb, we) = candidate["span"], selected["span"]
    return tb <= sb and te >= se and (te - tb) > (se - sb) and (ce - cb) > (we - wb)


def _find_secret_matches(regex_config, text):
    """Every secret in text, as {"rule", "span", "token"} dicts ordered by position.

    Rules run in file order and each one is matched across the whole text. Matches that overlap
    collapse into a single secret: the earlier rule keeps it unless a later rule's match captures
    the same token plus more and its whole match is longer (so gitlab-pat, glpat- plus 20 chars,
    does not truncate a token gitlab-pat-routable-versioned captures in full, while generic-api-key
    does not take over a token only because it also matches the `key: ` text around it).
    """
    global_allowlist = regex_config.get("allowlist", {})
    if _text_matches_any_regex(text, global_allowlist.get("regexes", [])):
        return []
    global_stopwords = [s.lower() for s in global_allowlist.get("stopwords", [])]

    selected = []
    for c in regex_config["rules"]:
        per_rule_regexes = [r for al in c.get("allowlists", []) for r in al.get("regexes", [])]
        rule_allowed = None  # evaluated lazily: only rules that match pay for their allowlist
        for m in _safe_re_finditer(_normalize_regex(c["regex"]), text):
            if m.end() == m.start():
                continue
            if rule_allowed is None:
                rule_allowed = _text_matches_any_regex(text, per_rule_regexes)
            if rule_allowed:
                break
            matched_text = m.group(0).lower()
            if any(stopword in matched_text for stopword in global_stopwords):
                continue
            candidate = {"rule": c, "span": m.span(), "token": _token_span(m, c)}
            overlapping = [s for s in selected if _overlaps(candidate, s)]
            if overlapping and not all(_beats(candidate, s) for s in overlapping):
                continue
            selected = [s for s in selected if s not in overlapping] + [candidate]
    return sorted(selected, key=lambda s: s["span"])


def _replace_spans(text, matches, replacement_for):
    """Replace each match's span in text; return the new text and each match's new span."""
    parts, new_spans, pos, out_len = [], [], 0, 0
    for match in matches:
        begin, end = match["span"]
        if new_spans and end <= pos:  # inside the previous match (several secrets in one blob)
            new_spans.append(new_spans[-1])
            continue
        begin, end = max(begin, pos), max(end, pos)  # whole matches of separate secrets may touch
        parts.append(text[pos:begin])
        out_len += begin - pos
        replacement = replacement_for(match)
        parts.append(replacement)
        new_spans.append((out_len, out_len + len(replacement)))
        out_len += len(replacement)
        pos = end
    parts.append(text[pos:])
    return "".join(parts), new_spans


_CONTEXT_CHUNK = 20


def _find_all_secret_matches(regex_config, text, depth=decoders.MAX_DECODE_DEPTH, cache=None):
    """The secrets in text (see _find_secret_matches) plus those hidden in encoded blobs of text.

    Each match carries "secret" (the matched text, decoded) and "encoding" (the decoders that
    revealed it, outermost first; empty for a plain-text secret). For an encoded secret, "span"
    and "token" are the span of the outermost encoded blob in text, and "decoded_context" is the
    redacted text around the secret in the layer where it was found.

    cache maps (decoded text, depth) to its matches, so a blob repeated throughout a text is
    scanned once.
    """
    if _text_matches_any_regex(text, regex_config.get("allowlist", {}).get("regexes", [])):
        return []
    matches = [dict(m, secret=text[m["span"][0]:m["span"][1]], encoding=[])
               for m in _find_secret_matches(regex_config, text)]
    if depth > 0:
        matches += _find_encoded_matches(regex_config, text, depth, {} if cache is None else cache)
    return sorted(matches, key=lambda m: m["span"])


def _find_encoded_matches(regex_config, text, depth, cache):
    results = []
    for chain, span, decoded in decoders.find_encoded(text):
        key = (decoded, depth)
        if key not in cache:
            inner = _find_all_secret_matches(regex_config, decoded, depth - 1, cache)
            plain = [m for m in inner if not m["encoding"]]
            redacted, redacted_spans = _replace_spans(decoded, plain, lambda m: "<REDACTED>")
            for m, (b, e) in zip(plain, redacted_spans):
                m["decoded_context"] = redacted[max(b - _CONTEXT_CHUNK, 0):e + _CONTEXT_CHUNK]
            cache[key] = inner
        for m in cache[key]:
            results.append(dict(m, span=span, token=span, encoding=chain + m["encoding"]))
    return results


def _mocked_replacement(match):
    example = match["rule"].get("example", "<REDACTED>")
    return decoders.encode_chain(example, match["encoding"]) if match["encoding"] else example


def match_all_regex(regex_config, text):
    """Every leaked secret in text, ordered by position, one dict per distinct secret value.

    Secrets hidden in encoded blobs (base64, possibly several times over) are found too: their
    "secret" is the decoded value, "encoding" lists the decoders that revealed it (outermost
    first), and their position in text is that of the encoded blob.

    The masked (mocked_secret) and redacted (sanitized_secret) texts of each finding hide every
    secret found in the text, not only the finding's own, so no other secret leaks through them.
    """
    matches = _find_all_secret_matches(regex_config, text)
    if not matches:
        return []

    mocked_all, mocked_spans = _replace_spans(text, matches, _mocked_replacement)
    redacted_all, redacted_spans = _replace_spans(text, matches, lambda m: "<REDACTED>")

    results, seen = [], set()
    for match, mocked_span, redacted_span in zip(matches, mocked_spans, redacted_spans):
        begin, end = match["span"]
        secret = match["secret"]
        if secret in seen:
            continue
        seen.add(secret)
        mocked_text = mocked_all
        if len(mocked_text) > 10000 or secret.lower() in mocked_text.lower():
            chunk = 2000
            mocked_text = mocked_all[max(mocked_span[0] - chunk, 0):mocked_span[1] + chunk]
        chunk = _CONTEXT_CHUNK
        sanitized_text = redacted_all[max(redacted_span[0] - chunk, 0):redacted_span[1] + chunk]
        snippet_text = text[max(begin - chunk, 0):end + chunk]
        encoding = match["encoding"]
        if encoding:
            chain = " > ".join(encoding)
            sanitized_text += f"\n[decoded {chain}: {match['decoded_context']}]"
            snippet_text += f"\n[decoded {chain}: {secret}]"
        line_number = len(text[:begin].split("\n"))
        results.append({"matched_regex_config": match["rule"], "secret": secret,
                        "sanitized_secret": sanitized_text, "mocked_secret": mocked_text,
                        "snippet_text": snippet_text, "line_number": line_number,
                        "encoding": encoding})
    return results


def match_regex(regex_config, text):
    """The first leaked secret in text (see match_all_regex), as a tuple:
    (rule, secret, sanitized_text, mocked_text, snippet_text, line_number)."""
    results = match_all_regex(regex_config, text)
    if not results:
        return None, None, None, None, None, None
    r = results[0]
    return (r["matched_regex_config"], r["secret"], r["sanitized_secret"], r["mocked_secret"],
            r["snippet_text"], r["line_number"])


def scan_text_all(regex_config, text):
    """All leaked secrets in text as a list of scan_text_result dicts (empty when none)."""
    try:
        return match_all_regex(regex_config, str(text))
    except Exception as e:
        if DEBUG:
            log_message(str(e), level=logging.WARNING)
    return []


def scan_text(regex_config, text):
    results = scan_text_all(regex_config, text)
    if results:
        return True, results[0]
    return False, {"matched_regex_config": None, "secret": None, "sanitized_secret": None,
                   "mocked_secret": None, "snippet_text": None, "line_number": None}


