import base64
import re
import copy
import logging
import os
import socket
import time
from types import SimpleNamespace
import requests
from requests.auth import HTTPBasicAuth
import json

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import clients.http_client as http_client
except Exception:
    import n0s1.clients.http_client as http_client


def encrypt_sensitive_report(report_sensitive_json: dict) -> tuple[dict, bytes]:
    """AES-256-GCM encrypt every sensitive_secret in report_sensitive_json in place.

    Each secret is encrypted with a fresh 12-byte nonce; the nonce is prepended
    to the ciphertext and the whole thing is base64-encoded before being written
    back into the dict.  The same raw_key decrypts all findings in this report.

    NOTE: this mutates report_sensitive_json.  After this call, sensitive_secret
    fields contain ciphertext, not plaintext.  Callers that need the plaintext
    for local use (e.g. redaction) should finish that work before calling this.

    Returns:
        (mutated_dict, raw_key) — raw_key is 32 random bytes.  Upload it via
        Spark1.upload_key() and then discard it from memory.
    """
    raw_key = os.urandom(32)
    aesgcm = AESGCM(raw_key)
    for finding in (report_sensitive_json or {}).get("findings", {}).values():
        secret = finding.get("sensitive_secret", "")
        if not secret:
            continue
        nonce = os.urandom(12)
        ct = aesgcm.encrypt(nonce, secret.encode(), None)
        finding["sensitive_secret"] = base64.b64encode(nonce + ct).decode()
    return report_sensitive_json, raw_key


def decrypt_sensitive_report(report_sensitive_json: dict, raw_key_b64: str) -> dict:
    """AES-256-GCM decrypt every sensitive_secret in report_sensitive_json in place.

    Inverse of encrypt_sensitive_report.  Each sensitive_secret is expected to be
    a base64-encoded blob of (12-byte nonce || ciphertext) as written by
    encrypt_sensitive_report.  Fields that are empty or cannot be decoded/decrypted
    are left unchanged and a warning is logged.

    Args:
        report_sensitive_json: dict with encrypted sensitive_secret values.
        raw_key_b64:           base64-encoded 32-byte AES key returned by retrieve_key().

    Returns:
        The same dict with sensitive_secret fields restored to plaintext.
    """
    try:
        raw_key = base64.b64decode(raw_key_b64)
    except Exception as exc:
        logging.warning("decrypt_sensitive_report: invalid raw_key_b64: %s", exc)
        return report_sensitive_json

    aesgcm = AESGCM(raw_key)
    for finding_id, finding in (report_sensitive_json or {}).get("findings", {}).items():
        ct_b64 = finding.get("sensitive_secret", "")
        if not ct_b64:
            continue
        try:
            ct_bytes = base64.b64decode(ct_b64)
            nonce, ciphertext = ct_bytes[:12], ct_bytes[12:]
            finding["sensitive_secret"] = aesgcm.decrypt(nonce, ciphertext, None).decode()
        except Exception as exc:
            logging.warning(
                "decrypt_sensitive_report: failed to decrypt finding %s: %s", finding_id, exc
            )
    return report_sensitive_json


# Report keys owned by the backend (e.g. n0s1_tasks). Never sent back: the
# backend discards them and older backends reject unknown top-level keys.
_SERVER_OWNED_REPORT_KEYS = ("n0s1_tasks",)


def _without_server_owned(report: dict) -> dict:
    if not isinstance(report, dict):
        return report
    return {k: v for k, v in report.items() if k not in _SERVER_OWNED_REPORT_KEYS}


def _without_secrets(report: dict) -> dict:
    """Copy of report with every finding's sensitive_secret removed."""
    if not isinstance(report, dict):
        return report
    out = dict(report)
    findings = report.get("findings")
    if isinstance(findings, dict):
        out["findings"] = {fid: ({k: v for k, v in f.items() if k != "sensitive_secret"}
                                 if isinstance(f, dict) else f)
                           for fid, f in findings.items()}
    return out


def _has_sensitive_secrets(sensitive_json: dict) -> bool:
    """Return True if sensitive_json contains at least one non-empty sensitive_secret."""
    for finding in (sensitive_json or {}).get("findings", {}).values():
        if finding.get("sensitive_secret"):
            return True
    return False


def _overwrite_findings(src_report, dst_report):
    if dst_report is None:
        dst_report = {}
    dst_report["findings"] = (src_report or {}).get("findings", {})
    return dst_report


def _get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        local_ip = s.getsockname()[0]
    except:
        local_ip = "127.0.0.1"
    finally:
        s.close()
    return local_ip


def _as_dict(value) -> dict:
    """Headers/params arrive as a dict (old format) or [[name, value], ...] pairs
    (HttpRequest schema v2). Normalise to a dict without losing entries."""
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    out = {}
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] is not None:
                out[str(item[0])] = item[1]
    return out


def _find_key(mapping: dict, name: str):
    """Case-insensitive lookup of an existing key (HTTP header names are case-insensitive)."""
    lname = name.lower()
    return next((k for k in mapping if k.lower() == lname), None)


_API_KEY_HEADERS = ("X-API-Key", "X-Auth-Token", "X-Access-Token", "Api-Key")
_TOKEN_PARAMS = ("api_key", "token", "access_token", "apikey", "key")


def _inject_cred(req_validator, cred):
    import copy
    req_validator_sensitive = copy.deepcopy(req_validator)
    cred = cred.strip() if isinstance(cred, str) else cred  # scanned secrets may end with a newline

    # Basic auth tuple: replace second element (password/token)
    auth = req_validator_sensitive.get("auth")
    if auth and isinstance(auth, (tuple, list)) and len(auth) == 2:
        req_validator_sensitive["auth"] = (auth[0], cred)
        return req_validator_sensitive

    headers = _as_dict(req_validator_sensitive.get("headers"))
    params = _as_dict(req_validator_sensitive.get("params"))
    req_validator_sensitive["headers"] = headers
    req_validator_sensitive["params"] = params
    auth_key = _find_key(headers, "Authorization")
    auth_header = str(headers.get(auth_key, "")) if auth_key else ""

    # Bearer / Token header
    for scheme in ("Bearer", "Token", "Basic"):
        if auth_header.lower().startswith(scheme.lower() + " "):
            headers[auth_key] = f"{scheme} {cred}"
            return req_validator_sensitive

    # Replace any bare Authorization header value
    if auth_header:
        headers[auth_key] = cred
        return req_validator_sensitive

    # Common API-key headers (keep the validator's own spelling, e.g. X-Api-Key)
    for name in _API_KEY_HEADERS:
        key = _find_key(headers, name)
        if key:
            headers[key] = cred
            return req_validator_sensitive

    # Query-param tokens
    for name in _TOKEN_PARAMS:
        key = _find_key(params, name)
        if key:
            params[key] = cred
            return req_validator_sensitive

    # Fallback: set Authorization header as a bearer token
    headers["Authorization"] = f"Bearer {cred}"
    return req_validator_sensitive


_REDACTED = "[REDACTED]"

# Rule path (backend design §4): request templates carry this placeholder exactly
# where the credential goes, instead of relying on _inject_cred's heuristics.
_PLACEHOLDER = "{{N0S1_SECRET}}"


def _fill_placeholder(value, cred: str, tokens=(_PLACEHOLDER,)):
    """Copy of a request template with every token replaced by the credential."""
    if isinstance(value, str):
        for token in tokens:
            value = value.replace(token, cred)
        return value
    if isinstance(value, dict):
        return {k: _fill_placeholder(v, cred, tokens) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_fill_placeholder(v, cred, tokens) for v in value]
    return value


def _contains_any(value, tokens) -> bool:
    if isinstance(value, str):
        return any(t in value for t in tokens)
    if isinstance(value, dict):
        return any(_contains_any(v, tokens) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_any(v, tokens) for v in value)
    return False


_MIN_EXAMPLE_TOKEN_LEN = 8
_INLINE_FLAGS = re.compile(r"\(\?[aiLmsux]+\)")


def _compile_rule_regex(regex):
    """Compile a ruleset regex, moving inline flags like (?i) to the front (as the scanner does)."""
    if not isinstance(regex, str) or not regex:
        return None
    flags = "".join(dict.fromkeys(m.group(0) for m in _INLINE_FLAGS.finditer(regex) if m.start() > 0))
    if flags:
        regex = flags + _INLINE_FLAGS.sub(lambda m: m.group(0) if m.start() == 0 else "", regex)
    try:
        return re.compile(regex)
    except re.error:
        return None


def _example_token(rule_config: dict):
    """The masked token the scanner put in mocked_secret for this rule: the rule's
    `example`, or only its secret part when the example has surrounding text
    (e.g. `key = "..."`), so that text is kept when the token is replaced."""
    example = (rule_config or {}).get("example")
    if not isinstance(example, str) or len(example) < _MIN_EXAMPLE_TOKEN_LEN or example == "<REDACTED>":
        return None
    pattern = _compile_rule_regex((rule_config or {}).get("regex"))
    match = pattern.search(example) if pattern else None
    if match and match.groups():
        group = (rule_config or {}).get("secretGroup")
        if isinstance(group, int) and 0 < group <= len(match.groups()):
            secret = match.group(group)
        else:
            secret = next((g for g in match.groups() if g), None)
        if isinstance(secret, str) and len(secret) >= _MIN_EXAMPLE_TOKEN_LEN:
            return secret
    return example


def _credential_tokens(finding: dict):
    """Where the credential goes in a request: {{N0S1_SECRET}} (rule path, cache) and
    the masked example token the AI copied from mocked_secret (today's path)."""
    tokens = [_PLACEHOLDER]
    example = _example_token((finding.get("details") or {}).get("matched_regex_config") or {})
    if example:
        tokens.append(example)
    return tokens


_HTTP_CALL = re.compile(r"\bhttp\.(get|post|put|patch|delete|head)\s*\(")


def _analysis_needs_secret(finding: dict) -> bool:
    """Backend phase 3: the rule's `analyze` makes HTTP calls with the credential."""
    analyze = ((finding.get("details") or {}).get("matched_regex_config") or {}).get("analyze")
    return isinstance(analyze, str) and bool(_HTTP_CALL.search(analyze))


REVOKE_WARNING = ("Revoking a credential is permanent. Anything that still uses it (applications, CI jobs, "
                  "integrations) will stop working. Rotate the credential where it is used before revoking.")


def _revocation_needs_secret(finding: dict) -> bool:
    """Backend phase 4: the credential may still be revoked (needs the secret)."""
    cfg = (finding.get("details") or {}).get("matched_regex_config") or {}
    if not cfg.get("revoke"):
        return False
    ai_report = finding.get("ai_report") or {}
    verdict = ai_report.get("verdict")
    if verdict is None:
        return True                         # verdict pending: the credential may be live
    if verdict.get("rule_result") != "valid":
        return False
    revocation = ai_report.get("revocation") or {}
    if revocation.get("response") is not None:
        return False                        # already sent: only the evaluation is left
    return revocation.get("state") in ("available", "approved", "executing")


def _json_body(response) -> dict:
    """A response's JSON object, or {} (no response, an HTML error page, ...)."""
    try:
        body = response.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def _validation(finding: dict) -> dict:
    """The backend's ai_report.validation (can it be validated again, until when); {} from a
    backend that can't validate a report again."""
    value = (finding.get("ai_report") or {}).get("validation")
    return value if isinstance(value, dict) else {}


def _secret_still_needed(finding: dict) -> bool:
    """Keep (re-encrypt) the secret while the backend lets the user validate again. With an
    older backend, only while a later step needs it: validation not run yet, a call-based
    analysis that may still run, or a possible revocation (§8, Q7)."""
    ai_report = finding.get("ai_report") or {}
    validation = _validation(finding)
    if validation:
        return bool(validation.get("validate_until")) \
            and validation.get("reason") not in ("no_secrets", "window_closed")
    if not ai_report.get("response_validator"):
        return True
    if _revocation_needs_secret(finding):
        return True
    if not _analysis_needs_secret(finding):
        return False
    if ai_report.get("analysis_responses") or ai_report.get("analysis") \
            or ai_report.get("analysis_state") in ("done", "skipped"):
        return False
    verdict = ai_report.get("verdict")
    if verdict is None:
        return True                         # verdict pending: the credential may be live
    return verdict.get("rule_result") == "valid" and bool(ai_report.get("analysis_requests"))


def _place_credential(request_: dict, cred: str, tokens):
    """Replace the tokens exactly when present; otherwise guess with _inject_cred."""
    if _contains_any(request_, tokens):
        return _fill_placeholder(request_, cred or "", tokens)
    return _inject_cred(request_, cred) if cred else request_


def _redact(value, secrets):
    """Replace every occurrence of the given secrets in strings inside value."""
    secrets = sorted({s for s in secrets if isinstance(s, str) and len(s) >= 6}, key=len, reverse=True)
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, _REDACTED)
        return value
    if isinstance(value, dict):
        return {_redact(k, secrets): _redact(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v, secrets) for v in value]
    return value


def _request_secret_values(req: dict) -> list:
    """Values that may carry a credential in a request (for redacting error text)."""
    values = list(_as_dict(req.get("headers")).values()) + list(_as_dict(req.get("params")).values())
    auth = req.get("auth")
    if isinstance(auth, (tuple, list)) and len(auth) == 2:
        values.append(auth[1])
    out = []
    for v in values:
        if not isinstance(v, str):
            continue
        parts = v.split()
        if len(parts) > 1:  # "Bearer <token>" → redact "<token>", keep the scheme word readable
            out.extend(p for p in parts if p.lower() not in ("bearer", "token", "basic"))
        else:
            out.append(v.strip())
    return out


def _build_basic_auth_retry(req: dict, original_kwargs: dict) -> dict | None:
    """Retry with HTTPBasicAuth after stripping stray double-quotes from the password."""
    auth = req.get("auth")
    if not (isinstance(auth, (tuple, list)) and len(auth) == 2):
        return None
    username, password = str(auth[0]), str(auth[1]).replace('"', '')
    return {
        "method": original_kwargs.get("method"),
        "url": original_kwargs.get("url"),
        "auth": HTTPBasicAuth(username, password),
    }


_DEFAULT_BODY_LIMIT = 2000
_ANALYZE_BODY_LIMIT = 16384  # backend design Q9: `analyze` reads scopes/identity from the body


def _execute_request(req: dict, timeout: int = 15, max_body: int = _DEFAULT_BODY_LIMIT) -> dict:
    try:
        headers = _as_dict(req.get("headers"))
        params = _as_dict(req.get("params"))
        kwargs = {
            "method": req.get("method", None),
            "url": req.get("url", None),
            "headers": headers,
            "params": params,
            "timeout": timeout,
            "allow_redirects": True,
        }
        if req.get("auth"):
            kwargs["auth"] = req.get("auth", None)
        req_body = req.get("body", None)
        if req_body:
            if isinstance(req_body, dict):
                kwargs["json"] = req_body
            else:
                kwargs["data"] = req_body
        resp = requests.request(**kwargs)

        if resp.status_code in (401, 403):
            retry_kwargs = _build_basic_auth_retry(req, kwargs)
            if retry_kwargs:
                resp = requests.request(**retry_kwargs)

        data = dict(resp.headers)
        resp_headers = json.loads(json.dumps(data))

        return {
            "status_code": resp.status_code,
            "headers": resp_headers,
            "body": resp.text[:max_body],
            "error": None,
        }
    except requests.exceptions.Timeout:
        return {"status_code": None, "headers": {}, "body": "", "error": "request timed out"}
    except Exception as exc:
        # Exception text can quote the request (e.g. "Invalid header value b'Bearer <secret>'"):
        # never let a credential reach the report, the backend or the AI prompt.
        error = _redact(f"{type(exc).__name__}: {exc}", _request_secret_values(req))
        return {"status_code": None, "headers": {}, "body": "", "error": error}


DEFAULT_SERVER = "https://n0s1.spark1.us"
# Waits before sending a new report key again. The old key is used by then: if the new one
# never reaches the backend, the report's secrets are lost.
_KEY_RETRY_WAITS_S = (2, 8)


class Spark1(http_client.HttpClient):
    last_key_version = None    # set by retrieve_key
    _rekeyed_findings = None   # IDs of the findings whose secrets the pending new key encrypts

    def __init__(self, headers: dict = None, server: str = None, options: dict[str, str] = None,
                 basic_auth: tuple[str, str] = None, token_auth: str = None, validate=False,
                 get_server_info: bool = True, async_: bool = False, async_workers: int = 5,
                 max_retries: int = 3, timeout: int = None,
                 auth: tuple[str, str] = None):
        # N0S1_SERVER: another n0s1 backend, e.g. http://127.0.0.1:5000 in development.
        self.base_url = (server or os.getenv("N0S1_SERVER", "").strip() or DEFAULT_SERVER).rstrip("/")
        self.local_ip = _get_local_ip()
        authorization = basic_auth
        if token_auth:
            authorization = token_auth
        if not headers:
            headers = {
                "Content-Type": "application/json",
                "Authorization": authorization,
            }
        else:
            headers["Authorization"] = authorization
        super().__init__(uri=self.base_url, logging=logging, headers=headers)
        self.last_upload_ok = False   # set by upload_report: the backend stored the report
        self.last_status_error = None   # set by get_scan_status: why it returned None

    def is_connected(self, config=None, timeout=None):
        """POST the scan target and report format to /api/v1/auth. True if the API key is valid.

        The backend counts the call as usage whether or not there is a valid key.
        """
        if config is None:
            config = {}
        data = {
            "scan_target": config.get("scan_target", ""),
            "report_format": config.get("report_format", "")
        }
        auth_url = self.base_url + "/api/v1/auth"
        try:
            r = self._post_request(auth_url, json=data, timeout=timeout)
            if r.status_code == 200:
                session_token = r.json().get("token", "")
                if session_token and len(session_token) > 0:
                    return True
        except Exception as ex:
            logging.info(str(ex))
            return False
        return False

    def upload_key(self, report_uuid: str, raw_key: bytes) -> bool:
        """POST the AES-256 key to the backend for secure at-rest storage.

        The backend Fernet-wraps it before persisting; only the scan owner can
        retrieve it (GET /api/v1/scans/<uuid>/key).  The key is one-time-use —
        it is zeroed on first retrieval.

        Returns True on success (201), False on any error.  A False return means
        the encrypted secrets in sensitive_json cannot be decrypted later; use
        POST /api/v1/scans/<uuid>/rekey to re-upload a new key after the next
        scan run.
        """
        if not report_uuid or not raw_key:
            return False
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/key"
        raw_key_b64 = base64.b64encode(raw_key).decode()
        try:
            r = self._post_request(url, json={"encrypted_key": raw_key_b64})
            if r and 200 <= r.status_code < 300:
                return True
            logging.warning(
                "upload_key: failed status=%s report_uuid=%s",
                r.status_code if r else "N/A", report_uuid,
            )
        except Exception as ex:
            logging.warning("upload_key: exception report_uuid=%s: %s", report_uuid, ex)
        return False

    def retrieve_key(self, report_uuid: str) -> str | None:
        """GET the AES-256 key for a scan from the backend (one-time use).

        The backend atomically zeroes the key on first retrieval, so a second
        call for the same report_uuid will return None with a "consumed" reason.
        Use decrypt_sensitive_report() with the returned value to restore
        plaintext sensitive_secret fields locally.

        Returns:
            raw_key_b64 (str) on success, None on any failure.

        Failure reasons logged:
            "consumed" (410) — key already retrieved; possible unauthorized access.
            "expired"  (410) — the window to validate is over; run a new scan.
            404              — no key was uploaded for this report_uuid.
        """
        if not report_uuid:
            return None
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/key"
        try:
            r = self._get_request(url)
            if r.status_code == 200:
                body = r.json()
                self.last_key_version = body.get("key_version")
                return body.get("key")
            if r.status_code == 410:
                body = r.json()
                reason = body.get("error", "unknown")
                if reason == "consumed":
                    logging.warning(
                        "retrieve_key: key already consumed report_uuid=%s consumed_at=%s "
                        "— possible unauthorized retrieval; treat as security incident",
                        report_uuid, body.get("consumed_at"),
                    )
                else:
                    logging.info(
                        "retrieve_key: key %s report_uuid=%s — re-scan or use POST /rekey",
                        reason, report_uuid,
                    )
                return None
            if r.status_code == 404:
                logging.info("retrieve_key: no key found report_uuid=%s", report_uuid)
                return None
            logging.warning(
                "retrieve_key: unexpected status=%s report_uuid=%s", r.status_code, report_uuid
            )
        except Exception as ex:
            logging.warning("retrieve_key: exception report_uuid=%s: %s", report_uuid, ex)
        return None

    def upload_report(self, report: dict, ai_analysis: bool = False, sensitive_json: dict = None, allow_secret_upload: bool = False):
        """Upload a completed scan report.

        If sensitive_json is provided and contains findings with sensitive_secret
        values, those secrets are AES-256-GCM encrypted in-place and the key is
        uploaded to POST /api/v1/scans/<uuid>/key.  After this call,
        sensitive_json["findings"][id]["sensitive_secret"] contains ciphertext,
        not plaintext.  The raw key is discarded from memory immediately after
        the upload attempt.
        """
        self.last_upload_ok = False
        if report is None:
            return None
        upload_report_url = self.base_url + "/api/v1/scans"
        try:
            payload = _without_server_owned(report)
            if ai_analysis:
                payload["ai_analysis"] = True
            r = self._post_request(upload_report_url, json=payload)
            if r and 200 <= r.status_code < 300:
                report_uuid = r.json().get("report_uuid", None)
                if report_uuid:
                    report["uuid"] = report_uuid
                    self.last_upload_ok = True
                    if ai_analysis and _has_sensitive_secrets(sensitive_json):
                        encrypted_report, raw_key = encrypt_sensitive_report(sensitive_json)
                        updated_report = _overwrite_findings(encrypted_report, report)
                        try:
                            if self.upload_key(report_uuid, raw_key):
                                if not allow_secret_upload:
                                    return updated_report
                                r = self.upload_responses(report_uuid, updated_report)
                                if r and 200 <= r.status_code < 300:
                                    return updated_report
                                else:
                                    logging.warning(
                                        f"Unable to upload encrypted report to {self.base_url}! HTTP response status: [{r.status_code}].")
                            else:
                                logging.warning(
                                    "upload_report: key upload failed for %s — secrets are "
                                    "encrypted in sensitive_json but key is not stored on the "
                                    "backend; use POST /rekey after the next scan to recover",
                                    report_uuid,
                                )
                        finally:
                            del raw_key
            else:
                status = r.status_code if r is not None else "no response"
                logging.warning(f"Unable to upload report to {self.base_url}! HTTP response status: [{status}].")
            return report
        except Exception as ex:
            logging.info(str(ex))
        return None

    def get_scan_status(self, report_uuid: str):
        self.last_status_error = None
        if not report_uuid:
            return None
        url = f"{self.base_url}/api/v1/scans/{report_uuid}"
        try:
            r = self._get_request(url)
            if r.status_code == 200:
                return r.json()
            if r.status_code == 404:
                self.last_status_error = f"not found on {self.base_url}"
            elif r.status_code in (401, 403):
                self.last_status_error = (f"can't be read: {self.base_url} refused the n0s1 API key "
                                          f"(HTTP {r.status_code})")
            else:
                self.last_status_error = f"can't be read: {self.base_url} answered HTTP {r.status_code}"
        except Exception as ex:
            logging.info(str(ex))
            self.last_status_error = f"can't be read: {self.base_url} could not be reached"
        return None

    def upload_responses(self, report_uuid: str, report: dict, include_secrets: bool = True):
        """PATCH the report (validator responses) to the backend.

        include_secrets=True  (backend custody, --allow-secret-upload): the
            report's ciphertext is uploaded together with the pending new key.
        include_secrets=False (split custody): no sensitive_secret is sent and
            no key is attached; the caller keeps the ciphertext locally and sends
            the new key with rekey().
        """
        if not report_uuid or report is None:
            return None
        url = f"{self.base_url}/api/v1/scans/{report_uuid}"
        payload = _without_server_owned(report)
        if not include_secrets:
            payload = _without_secrets(payload)
        else:
            pending = getattr(self, "_pending_rekey", None)
            self._pending_rekey = None  # one attempt: if the upload fails, the new ciphertext isn't stored either
            if pending and pending[0] == report_uuid:
                payload = dict(payload)
                payload["rekey"] = self._key_payload(pending[1])
        try:
            if "rekey" not in payload:
                return self._patch_request(url, json=payload)
            base = payload.get("report_key_version")
            r = self._send_key(lambda: self._patch_request(url, json=payload))
            if getattr(r, "sent_before", False) and isinstance(base, int) \
                    and _json_body(r).get("current_key_version") == base + 1:
                return SimpleNamespace(status_code=200)   # the first try was stored
            return r
        except Exception as ex:
            logging.info(str(ex))
        return None

    def _run_revocation(self, report_uuid, finding_id, finding, secret):
        """Backend phase 4: claim the approved revocation (so it runs once), send it, then
        run the validation again to confirm the credential no longer works."""
        ai_report = finding["ai_report"]
        revocation = ai_report.get("revocation") or {}
        if not secret:
            self.last_validation["skipped_no_key"] += 1
            return
        if not self.claim_revocation(report_uuid, finding_id, revocation.get("action_id")):
            logging.warning("revocation for finding %s not claimable (already running or done)", finding_id)
            return
        cred = secret.strip()
        tokens = _credential_tokens(finding)
        response = _redact(_execute_request(_place_credential(revocation.get("request") or {}, cred, tokens)),
                           [cred])
        templates = ai_report.get("request_validators") or [ai_report.get("request_validator") or {}]
        revalidation = [_redact(_execute_request(_place_credential(t, cred, tokens)), [cred])
                        for t in templates if isinstance(t, dict)]
        ai_report["revocation"] = dict(revocation, state="executing", response=response,
                                       revalidation_requests=templates,
                                       revalidation_responses=revalidation)
        self.last_validation["executed"] += 1
        self.last_validation["revoked"] = self.last_validation.get("revoked", 0) + 1

    def approve_revocation(self, report_uuid: str, finding_id: str, confirm: bool = False):
        """POST .../findings/<id>/revoke. Returns (status_code, body)."""
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/findings/{finding_id}/revoke"
        try:
            r = self._post_request(url, json={"confirm": bool(confirm)})
            body = r.json() if r is not None else {}
            return (r.status_code if r is not None else None), (body or {})
        except Exception as ex:
            logging.warning("approve_revocation: %s", ex)
            return None, {}

    def cancel_ai_analysis(self, report_uuid: str):
        """POST .../ai/cancel: stop the report's AI analysis. Returns (status_code, body)."""
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/ai/cancel"
        try:
            r = self._post_request(url, json={})
            if r is None:
                return None, {}
            try:
                body = r.json()
            except ValueError:
                body = {}
            return r.status_code, (body if isinstance(body, dict) else {})
        except Exception as ex:
            logging.warning("cancel_ai_analysis: %s", ex)
            return None, {}

    def claim_revocation(self, report_uuid: str, finding_id: str, action_id: str) -> bool:
        """Claim an approved revocation right before sending it (approved → executing)."""
        if not action_id:
            return False
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/findings/{finding_id}/revoke/claim"
        try:
            r = self._post_request(url, json={"action_id": action_id})
            return r is not None and r.status_code == 200
        except Exception as ex:
            logging.warning("claim_revocation: %s", ex)
            return False

    def _key_payload(self, raw_key_b64) -> dict:
        """The new key, and which findings' secrets it decrypts: without --allow-secret-upload
        the backend can't see them, and needs to know what can be validated again."""
        payload = {"encrypted_key": raw_key_b64}
        if self._rekeyed_findings is not None:
            payload["finding_ids"] = self._rekeyed_findings
        return payload

    def _send_key(self, send):
        """Send a request that carries a new report key, again after a network or server
        error. On a retry the response has sent_before=True: a 409 may then mean that an
        earlier try was stored although its answer was lost."""
        for attempt, wait in enumerate((*_KEY_RETRY_WAITS_S, None)):
            try:
                r = send()
                if r is not None and attempt:
                    r.sent_before = True
                if wait is None or (r is not None and r.status_code < 500):
                    return r
                problem = f"HTTP {r.status_code}" if r is not None else "no response"
            except Exception as ex:
                if wait is None:
                    raise
                problem = type(ex).__name__
            logging.warning("Could not store the new report key (%s); trying again in %ss", problem, wait)
            time.sleep(wait)

    def validate_again(self, report_uuid: str, finding_ids=None):
        """POST /validate: test the report's credentials again (all of them, or these
        findings). Returns (status_code, body)."""
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/validate"
        try:
            r = self._post_request(url, json={"finding_ids": list(finding_ids)} if finding_ids else {})
            return (r.status_code if r is not None else None), _json_body(r)
        except Exception as ex:
            logging.warning("validate_again: %s", ex)
            return None, {}

    def take_pending_rekey(self, report_uuid: str):
        """Return (and forget) the new key from the last execute_request_validators call."""
        pending = getattr(self, "_pending_rekey", None)
        self._pending_rekey = None
        if pending and pending[0] == report_uuid:
            return pending[1]
        return None

    def rekey(self, report_uuid: str, raw_key_b64: str):
        """POST a new one-time key (after the previous one was consumed). Returns key_version or None."""
        if not report_uuid or not raw_key_b64:
            return None
        url = f"{self.base_url}/api/v1/scans/{report_uuid}/rekey"
        try:
            body = self._key_payload(raw_key_b64)
            r = self._send_key(lambda: self._post_request(url, json=body))
            if r and 200 <= r.status_code < 300:
                return r.json().get("key_version")
            if r is not None and getattr(r, "sent_before", False) and r.status_code == 409 \
                    and isinstance(self.last_key_version, int):
                return self.last_key_version + 1   # a live key: the first try was stored
            logging.warning("rekey: failed status=%s report_uuid=%s",
                            r.status_code if r else "N/A", report_uuid)
        except Exception as ex:
            logging.warning("rekey: exception report_uuid=%s: %s", report_uuid, ex)
        return None

    def submit_for_ai_analysis(self, report_uuid: str = None, report: dict = None):
        try:
            if report_uuid and not report:
                url = f"{self.base_url}/api/v1/scans/{report_uuid}/analyze"
                r = self._post_request(url, json={})
            else:
                payload = _without_server_owned(report or {})
                payload["ai_analysis"] = True
                url = f"{self.base_url}/api/v1/scans/analyze"
                r = self._post_request(url, json=payload)
            return r
        except Exception as ex:
            logging.info(str(ex))
        return None


    def execute_request_validators(self, remote_report: dict) -> dict:
        """Client-side step 2: inject credentials and execute each request_validator.

        The one-time key decrypts a private copy of the report that is used only
        to read credentials. The returned report (which is uploaded to the
        backend) never contains plaintext: findings that weren't tested keep
        their original ciphertext, and the secrets to keep are encrypted again under a
        new one-time key.

        When the backend is validating again only some findings, only those are tested.
        """
        report_uuid = remote_report.get("uuid", "")
        findings = remote_report.get("findings", {})
        self._pending_rekey = None
        self.last_validation = {"executed": 0, "skipped_no_key": 0, "reencrypted": 0}
        original_ciphertext = {fid: f.get("sensitive_secret") for fid, f in findings.items()
                               if isinstance(f, dict) and f.get("sensitive_secret")}

        key = None
        if original_ciphertext:
            self.last_key_version = None
            key = self.retrieve_key(report_uuid)
            report_version = remote_report.get("report_key_version")
            if key and report_version is not None and self.last_key_version is not None \
                    and report_version != self.last_key_version:
                logging.warning(
                    "execute_request_validators: report %s is encrypted under key_version %s but "
                    "the backend returned key_version %s; not decrypting",
                    report_uuid, report_version, self.last_key_version,
                )
                key = None
        sensitive_report = copy.deepcopy(remote_report)
        if key:
            sensitive_report = decrypt_sensitive_report(sensitive_report, key)
        sensitive_findings = sensitive_report.get("findings", {})

        def plaintext(finding_id):
            value = sensitive_findings.get(finding_id, {}).get("sensitive_secret")
            return value if value and value != original_ciphertext.get(finding_id) else None

        cred = None
        again = {fid for fid, f in findings.items() if isinstance(f, dict) and _validation(f).get("validating")}
        for finding_id, finding in findings.items():
            req_validator = finding.get("ai_report", {}).get("request_validator")
            if not req_validator:
                continue
            if again and finding_id not in again and not finding["ai_report"].get("response_validator"):
                continue   # not part of this validation


            is_testable = req_validator.get("testable", False)
            if is_testable:
                if finding.get("ai_report", {}).get("response_validator"):
                    ai_report = finding["ai_report"]
                    revocation = ai_report.get("revocation") or {}
                    if revocation.get("state") == "approved":
                        self._run_revocation(report_uuid, finding_id, finding, plaintext(finding_id))
                    if ai_report.get("analysis_requests") and not ai_report.get("analysis_responses"):
                        # Backend phase 3, round 2: run the analysis requests with the secret.
                        cred = plaintext(finding_id)
                        if not cred:
                            self.last_validation["skipped_no_key"] += 1
                            continue
                        cred = cred.strip()
                        tokens = _credential_tokens(finding)
                        ai_report["analysis_responses"] = [
                            _redact(_execute_request(_place_credential(t, cred, tokens),
                                                     max_body=_ANALYZE_BODY_LIMIT), [cred])
                            for t in ai_report["analysis_requests"] if isinstance(t, dict)]
                        self.last_validation["executed"] += 1
                    if not _secret_still_needed(finding):
                        finding.pop("sensitive_secret", None)
                    continue
                if (finding_id in original_ciphertext or finding_id in again) and not plaintext(finding_id):
                    # Key consumed/expired/mismatched: never send ciphertext (or the
                    # masked secret) as if it were the credential.
                    self.last_validation["skipped_no_key"] += 1
                    continue
                cred = plaintext(finding_id) or finding.get("mocked_secret", "")
                if isinstance(cred, str):
                    cred = cred.strip()
                tokens = _credential_tokens(finding)
                rule_config = (finding.get("details") or {}).get("matched_regex_config") or {}
                body_kwargs = {"max_body": _ANALYZE_BODY_LIMIT} if rule_config.get("analyze") else {}
                templates = finding.get("ai_report", {}).get("request_validators")
                if isinstance(templates, list) and templates:
                    # Rule path: run every request the rule defines, in order (Q4).
                    responses = []
                    for template in templates:
                        if not isinstance(template, dict):
                            continue
                        request_ = _place_credential(template, cred, tokens)
                        responses.append(_redact(_execute_request(request_, **body_kwargs),
                                                 [cred, plaintext(finding_id) or ""]))
                        del request_
                    finding["ai_report"]["response_validators"] = responses
                    resp = responses[0] if responses else {
                        "status_code": None, "headers": {}, "body": "", "error": "no request to run"}
                else:
                    req_validator = _place_credential(req_validator, cred, tokens)
                    resp = _execute_request(req_validator, **body_kwargs)
                    # The response is uploaded and sent to the AI for the verdict: strip
                    # any echo of the credential (body, headers, error text).
                    resp = _redact(resp, [cred, plaintext(finding_id) or ""])
            else:
                resp = {
                    "status_code": 503,
                    "headers": req_validator.get("headers", None),
                    "body": req_validator.get("notes", None),
                    "error": "request_not_submitted",
                }
            finding.setdefault("ai_report", {})["response_validator"] = resp
            if not _secret_still_needed(finding):
                finding.pop("sensitive_secret", None)
            self.last_validation["executed"] += 1

        # Re-encrypt the secrets still needed by a later call under a NEW one-time
        # key. The key is sent with the upload (upload_responses) and stored by the
        # backend together with the report; it never goes into the report itself.
        still_needed = {fid: plaintext(fid) for fid, f in findings.items()
                        if f.get("sensitive_secret") and plaintext(fid) and _secret_still_needed(f)}
        if still_needed:
            subset = {"findings": {fid: {"sensitive_secret": p} for fid, p in still_needed.items()}}
            encrypted, raw_key = encrypt_sensitive_report(subset)
            for fid in still_needed:
                findings[fid]["sensitive_secret"] = encrypted["findings"][fid]["sensitive_secret"]
            self._pending_rekey = (report_uuid, base64.b64encode(raw_key).decode())
            self._rekeyed_findings = sorted(still_needed)
            self.last_validation["reencrypted"] = len(still_needed)
            del raw_key, encrypted, subset
        if key or still_needed:
            # This call used the one-time key: any other ciphertext is under that consumed
            # key (or the old key the rekey replaces) and can never be decrypted: drop it.
            for fid, f in findings.items():
                if f.get("sensitive_secret") and fid not in still_needed:
                    f.pop("sensitive_secret", None)
        del key
        del cred
        del still_needed
        del sensitive_findings
        del sensitive_report
        return remote_report

