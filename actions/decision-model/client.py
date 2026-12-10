"""Standalone stdlib-only Fastino GLiDE client enforcing wire privacy policy (#79)."""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, Union

try:
    from . import privacy
except ImportError:  # pragma: no cover - direct sys.path import
    import privacy  # type: ignore[no-redef]

PINNED_ENDPOINT = "https://api.fastino.ai/v1/systemone"
PINNED_REQUEST_MODEL = "fastino/GLiDE"
PINNED_SERVING_MODEL = "glide_ro27"
ALLOWED_RETENTION_VALUES = frozenset({"not-stored", "zero"})
RETRYABLE_STATUS_CODES = frozenset({425, 429, 503})
MAX_RETRIES = 2
API_KEY_ENV_VAR = "FASTINO_API_KEY"
API_KEY_PREFIX = "fast_sk_"
RETENTION_HEADER = "X-Fastino-Data-Retention"
ALLOWED_QUESTION_TYPES = frozenset({"noul", "choice", "score"})
ALLOWED_QUESTION_FIELDS = frozenset({"type", "instructions", "criteria"})
MAX_CRITERIA_ITEMS = 255

HeadersLike = Union[Mapping[str, str], Sequence[tuple[str, str]]]


class DecisionModelError(RuntimeError):
    exit_code: int = 4

    def __init__(self, message: str, *, error_code: str, exit_code: int | None = None) -> None:
        if exit_code is not None:
            self.exit_code = exit_code
        self.error_code = error_code
        super().__init__(message)


class BadRequestError(DecisionModelError):
    exit_code: int = 2


class WirePolicyError(DecisionModelError):
    exit_code: int = 3


class ApiTransportError(DecisionModelError):
    exit_code: int = 4

    def __init__(self, message: str, *, error_code: str, http_status: int | None = None) -> None:
        self.http_status = http_status
        super().__init__(message, error_code=error_code, exit_code=4)


class RedirectRefusedError(ApiTransportError):
    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status} redirect refused", error_code="redirect_refused", http_status=status)


class RetentionHardStopError(DecisionModelError):
    exit_code: int = 5

    def __init__(self, retention: str | None) -> None:
        norm = (retention or "").strip().lower()
        code = "request_was_stored" if norm == "stored" else "retention_unconfirmed"
        self.retention = retention
        super().__init__(f"RETENTION UNCONFIRMED — HARD STOP: {RETENTION_HEADER}={retention!r}", error_code=code, exit_code=5)


class ModelDriftError(DecisionModelError):
    exit_code: int = 4

    def __init__(self, *, serving_model: str, expected_model: str, metadata: dict[str, Any]) -> None:
        self.serving_model, self.expected_model, self.metadata = serving_model, expected_model, dict(metadata)
        super().__init__(f"serving model drift: got {serving_model!r}, expected {expected_model!r}", error_code="model_drift", exit_code=4)


@dataclass(frozen=True)
class TransportResponse:
    status: int
    headers: HeadersLike
    body: bytes


@dataclass(frozen=True)
class DecisionResponse:
    answers: dict[str, Any]
    usage: dict[str, Any]
    retention: str
    serving_model: str
    expected_model: str
    serving_model_ok: bool
    request_id: str
    store_sent: bool
    http_status: int
    attempts: int


TransportFn = Callable[[str, bytes, Mapping[str, str], float], TransportResponse]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RedirectRefusedError(code)


def _header_values_ci(headers: HeadersLike, name: str) -> list[str]:
    target = name.lower()
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    out: list[str] = []
    for k, v in pairs:
        if str(k).lower() == target:
            out.extend(part.strip() for part in str(v).split(","))
    return out


def _header_ci(headers: HeadersLike, name: str) -> str | None:
    vals = [v for v in _header_values_ci(headers, name) if v]
    return vals[0] if vals else None


def _verify_retention_headers(headers: HeadersLike) -> tuple[str | None, str | None]:
    """Return (confirmed_retention, error_code); fails closed on missing, invalid, or conflicting values."""
    values = _header_values_ci(headers, RETENTION_HEADER)
    if not values:
        return None, "retention_unconfirmed"
    normalized = [v.lower() for v in values]
    for raw, norm in zip(values, normalized):
        if norm not in ALLOWED_RETENTION_VALUES:
            return raw, ("request_was_stored" if norm == "stored" else "retention_unconfirmed")
    if len(set(normalized)) != 1:
        return ",".join(values), "retention_unconfirmed"
    return normalized[0], None


def _assert_pinned(endpoint: str | None, model: str | None, *, allow_none: bool) -> None:
    if (endpoint is not None or not allow_none) and endpoint != PINNED_ENDPOINT:
        raise WirePolicyError(f"endpoint override refused; pinned to {PINNED_ENDPOINT}", error_code="endpoint_override")
    if (model is not None or not allow_none) and model != PINNED_REQUEST_MODEL:
        raise WirePolicyError(f"model override refused; pinned to {PINNED_REQUEST_MODEL}", error_code="model_override")


def _validate_wire_questions(questions: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Enforce Fastino /v1/systemone wire schema fail-closed, preserving choice option order."""
    if not isinstance(questions, Mapping) or not questions:
        raise BadRequestError("questions must be a non-empty mapping", error_code="invalid_questions")
    validated: dict[str, dict[str, Any]] = {}
    for qid, q in questions.items():
        if not isinstance(qid, str) or not qid.strip():
            raise BadRequestError("each question id must be a non-empty string", error_code="invalid_questions")
        if not isinstance(q, Mapping):
            raise BadRequestError(f"question {qid!r} must be a mapping", error_code="invalid_questions")
        extra = sorted(str(k) for k in q if k not in ALLOWED_QUESTION_FIELDS)
        if extra:
            raise BadRequestError(
                f"question {qid!r} contains unsupported wire fields: {', '.join(extra)}",
                error_code="invalid_questions",
            )
        qtype = q.get("type")
        if not isinstance(qtype, str) or qtype not in ALLOWED_QUESTION_TYPES:
            raise BadRequestError(
                f"question {qid!r} has invalid type {qtype!r}; expected one of {sorted(ALLOWED_QUESTION_TYPES)}",
                error_code="invalid_questions",
            )
        instr = q.get("instructions")
        if not isinstance(instr, str) or not instr.strip():
            raise BadRequestError(f"question {qid!r} requires non-empty string instructions", error_code="invalid_questions")

        norm_q: dict[str, Any] = {"type": qtype, "instructions": instr}
        if qtype == "noul":
            if "criteria" in q:
                criteria = q["criteria"]
                if not isinstance(criteria, Mapping) or not criteria:
                    raise BadRequestError(f"noul question {qid!r} criteria must be a non-empty mapping", error_code="invalid_questions")
                norm_crit: dict[str, str] = {}
                for ck, cv in criteria.items():
                    if not isinstance(ck, str) or ck not in ("true", "false"):
                        raise BadRequestError(
                            f"noul question {qid!r} criteria key {ck!r} must be 'true' or 'false'",
                            error_code="invalid_questions",
                        )
                    if not isinstance(cv, str) or not cv.strip():
                        raise BadRequestError(
                            f"noul question {qid!r} criteria[{ck!r}] must be a non-empty string",
                            error_code="invalid_questions",
                        )
                    norm_crit[ck] = cv
                norm_q["criteria"] = norm_crit
        elif qtype == "choice":
            criteria = q.get("criteria")
            if not isinstance(criteria, Mapping) or not (2 <= len(criteria) <= MAX_CRITERIA_ITEMS):
                raise BadRequestError(
                    f"choice question {qid!r} requires criteria mapping with 2..{MAX_CRITERIA_ITEMS} items",
                    error_code="invalid_questions",
                )
            norm_crit_choice: dict[str, str] = {}
            for ck, cv in criteria.items():
                if not isinstance(ck, str) or not ck.strip() or not isinstance(cv, str) or not cv.strip():
                    raise BadRequestError(
                        f"choice question {qid!r} criteria keys and values must be non-empty strings",
                        error_code="invalid_questions",
                    )
                norm_crit_choice[ck] = cv
            norm_q["criteria"] = norm_crit_choice
        else:
            criteria = q.get("criteria")
            if (
                isinstance(criteria, (str, bytes, bytearray))
                or not isinstance(criteria, Sequence)
                or not (2 <= len(criteria) <= MAX_CRITERIA_ITEMS)
            ):
                raise BadRequestError(
                    f"score question {qid!r} requires criteria sequence with 2..{MAX_CRITERIA_ITEMS} items",
                    error_code="invalid_questions",
                )
            norm_levels: list[str] = []
            for item in criteria:
                if not isinstance(item, str) or not item.strip():
                    raise BadRequestError(
                        f"score question {qid!r} criteria items must be non-empty strings",
                        error_code="invalid_questions",
                    )
                norm_levels.append(item)
            norm_q["criteria"] = norm_levels
        validated[qid] = norm_q
    return validated


def _urllib_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> TransportResponse:
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    try:
        with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            if 300 <= status < 400:
                raise RedirectRefusedError(status)
            return TransportResponse(status=status, headers=tuple(resp.headers.items()), body=resp.read())
    except RedirectRefusedError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise RedirectRefusedError(exc.code) from exc
        hdrs = tuple(exc.headers.items()) if exc.headers else ()
        return TransportResponse(status=int(exc.code), headers=hdrs, body=exc.read() or b"")
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise ApiTransportError("Fastino transport request failed", error_code="transport_error") from exc


class FastinoClient:
    """Pinned Fastino GLiDE client enforcing non-retention, privacy scan, and model pin."""

    def __init__(
        self, *, endpoint: str = PINNED_ENDPOINT, model: str = PINNED_REQUEST_MODEL,
        require_pinned_model: bool = True, env: Mapping[str, str] | None = None,
        policy_path: Path | None = None, transport: TransportFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        metadata_logger: Callable[[dict[str, Any]], None] | None = None, timeout_seconds: float = 30.0,
    ) -> None:
        _assert_pinned(endpoint, model, allow_none=False)
        self._require_pinned_model = bool(require_pinned_model)
        self._env, self._policy_path = env, policy_path
        self._transport = transport or _urllib_transport
        self._sleep_fn, self._metadata_logger, self._timeout = sleep_fn, metadata_logger, float(timeout_seconds)

    def _log(self, *, ok: bool, error_code: str | None, http_status: int, attempts: int, q_count: int, req_bytes: int, **extra: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "event": "fastino_decide", "ok": ok, "error_code": error_code, "http_status": http_status,
            "attempts": attempts, "question_count": q_count, "request_bytes": req_bytes, "store_sent": False, **extra,
        }
        if self._metadata_logger is not None:
            self._metadata_logger(dict(record))
        return record

    def _read_api_key(self) -> str:
        raw = (os.environ if self._env is None else self._env).get(API_KEY_ENV_VAR, "")
        key = raw.strip() if isinstance(raw, str) else ""
        if not key:
            raise WirePolicyError(f"{API_KEY_ENV_VAR} missing from environment", error_code="missing_api_key")
        if not key.startswith(API_KEY_PREFIX) or len(key) <= len(API_KEY_PREFIX):
            raise WirePolicyError(f"{API_KEY_ENV_VAR} must start with {API_KEY_PREFIX}", error_code="not_a_fastino_key")
        return key

    def decide(
        self, *, state: Any, questions: Mapping[str, Any], store: bool = False,
        endpoint: str | None = None, model: str | None = None, require_pinned_model: bool | None = None,
    ) -> DecisionResponse:
        _assert_pinned(endpoint, model, allow_none=True)
        if store is not False:
            raise WirePolicyError("wire policy requires store=False", error_code="store_not_false")
        if state is None:
            raise BadRequestError("state must not be None", error_code="invalid_state")
        if not isinstance(questions, Mapping) or not questions:
            raise BadRequestError("questions must be a non-empty mapping", error_code="invalid_questions")

        api_key = self._read_api_key()
        wire_questions = _validate_wire_questions(questions)
        try:
            body = json.dumps(
                {"model": PINNED_REQUEST_MODEL, "store": False, "state": state, "questions": wire_questions},
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise BadRequestError("request payload is not JSON-serializable", error_code="invalid_json_request") from exc
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json", "Accept": "application/json"}

        resp: TransportResponse | None = None
        attempts = 0
        for attempt in range(MAX_RETRIES + 1):
            attempts = attempt + 1
            privacy.scan_outbound_bytes(body, policy_path=self._policy_path)
            try:
                resp = self._transport(PINNED_ENDPOINT, body, headers, self._timeout)
            except ApiTransportError as exc:
                self._log(ok=False, error_code=exc.error_code, http_status=exc.http_status or 0, attempts=attempts, q_count=len(questions), req_bytes=len(body))
                raise
            if 300 <= resp.status < 400:
                self._log(ok=False, error_code="redirect_refused", http_status=resp.status, attempts=attempts, q_count=len(questions), req_bytes=len(body))
                raise RedirectRefusedError(resp.status)
            if resp.status in RETRYABLE_STATUS_CODES and attempt < MAX_RETRIES:
                self._sleep_fn(0.5 * (2**attempt))
                continue
            break

        assert resp is not None
        if not (200 <= resp.status < 300):
            self._log(ok=False, error_code="api_error", http_status=resp.status, attempts=attempts, q_count=len(questions), req_bytes=len(body))
            raise ApiTransportError(f"Fastino API error: HTTP {resp.status}", error_code="api_error", http_status=resp.status)

        retention_val, retention_err = _verify_retention_headers(resp.headers)
        if retention_err is not None:
            self._log(
                ok=False, error_code=retention_err, http_status=resp.status, attempts=attempts, q_count=len(questions),
                req_bytes=len(body), retention=retention_val or "missing", request_id=_header_ci(resp.headers, "x-request-id") or "",
            )
            raise RetentionHardStopError(retention_val)
        assert retention_val is not None

        try:
            data = json.loads(resp.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._log(
                ok=False, error_code="invalid_json", http_status=resp.status, attempts=attempts,
                q_count=len(questions), req_bytes=len(body), retention=retention_val,
                request_id=_header_ci(resp.headers, "x-request-id") or "",
            )
            raise ApiTransportError("Fastino API returned invalid JSON", error_code="invalid_json", http_status=resp.status) from exc
        if not isinstance(data, dict) or not isinstance(data.get("answers"), dict):
            self._log(
                ok=False, error_code="invalid_response", http_status=resp.status, attempts=attempts,
                q_count=len(questions), req_bytes=len(body), retention=retention_val,
                request_id=_header_ci(resp.headers, "x-request-id") or "",
            )
            raise ApiTransportError("Fastino API response missing answers object", error_code="invalid_response", http_status=resp.status)

        pc = data.get("privacy_check")
        serving_model = str(data.get("model") or (pc.get("model") if isinstance(pc, dict) else "") or "").strip()
        serving_model_ok = serving_model == PINNED_SERVING_MODEL
        raw_usage = data.get("usage")
        usage = (
            {str(k): v for k, v in raw_usage.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
            if isinstance(raw_usage, dict)
            else {}
        )
        request_id = str(data.get("request_id") or _header_ci(resp.headers, "x-request-id") or "").strip()
        enforce = self._require_pinned_model if require_pinned_model is None else bool(require_pinned_model)

        metadata = self._log(
            ok=serving_model_ok or not enforce, error_code=None if (serving_model_ok or not enforce) else "model_drift",
            http_status=resp.status, attempts=attempts, q_count=len(questions), req_bytes=len(body),
            retention=retention_val, serving_model=serving_model, expected_model=PINNED_SERVING_MODEL,
            serving_model_ok=serving_model_ok, usage=usage, request_id=request_id,
        )
        if enforce and not serving_model_ok:
            raise ModelDriftError(serving_model=serving_model, expected_model=PINNED_SERVING_MODEL, metadata=metadata)

        return DecisionResponse(
            answers=dict(data["answers"]), usage=usage, retention=retention_val, serving_model=serving_model,
            expected_model=PINNED_SERVING_MODEL, serving_model_ok=serving_model_ok, request_id=request_id,
            store_sent=False, http_status=resp.status, attempts=attempts,
        )
