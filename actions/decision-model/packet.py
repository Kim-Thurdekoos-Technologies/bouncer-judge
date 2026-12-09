"""Deterministic XML PR-packet pruner and prompt-injection fencer (#79)."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
from xml.sax.saxutils import escape

DEFAULT_SLICING_SPEC_ID = "bouncer-pr-packet-v1"
DEFAULT_MAX_PACKET_BYTES = 120_000  # ~30k tokens (well under GLiDE's 65,536-token limit)
MAX_ALLOWED_PACKET_BYTES = 180_000
MAX_POLICY_WORDS = 500
MAX_TITLE_BYTES, MAX_BODY_BYTES, MAX_COMMITS_BYTES = 256, 4_096, 2_048

LOCKFILE_BASENAMES = frozenset({
    "cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "uv.lock", "gemfile.lock", "go.sum", "flake.lock",
})
STRIPPED_DIR_SEGMENTS = frozenset({
    "target", "dist", "build", "node_modules", ".git", "__pycache__", "vendor",
    "generated", ".generated", "private", ".judge-private", "negative-controls", "mutants", "mutants.out",
})
STRIPPED_EXTENSIONS = (
    ".lock", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".wasm", ".o", ".a", ".so", ".dylib", ".dll", ".exe", ".bin", ".pyc", ".snap",
    ".pb.rs", ".generated.rs", ".min.js", ".min.css", ".mutant.patch", ".control.json",
)
STRIPPED_PRIVATE_BASENAMES = frozenset({"controls.json", "verdicts.json", "assignments.json"})
PRIVATE_FORBIDDEN_MARKERS = (
    "controls.json", "verdicts.json", "assignments.json", "JUDGE_SECRET", "JUDGE_PRIVATE",
    "VERDICT_STORE", "NEGATIVE_CONTROL", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "expected_failed_assertion", "PRIVATE_MUTATION_PATCH",
)
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_DANGLING_ENTITY_RE = re.compile(r"&[A-Za-z0-9#]{0,8}$")
_CI_LOG_LINE_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+)?##\[(?:group|endgroup|debug|command|warning|error)\]"
)


class PacketBuildError(ValueError):
    exit_code: int = 2


class DeterministicPrerequisiteError(PacketBuildError):
    exit_code: int = 3


@dataclass(frozen=True)
class PrunedPacket:
    xml: str
    packet_sha256: str
    slicing_spec_id: str
    slicing_spec_hash: str
    raw_diff_bytes: int
    packet_bytes: int
    packet_tokens_est: int
    was_truncated: bool
    dropped_files: tuple[str, ...]


def _xml_escape(text: str) -> str:
    return escape(_XML_CTRL_RE.sub("", _ANSI_RE.sub("", text)), {'"': "&quot;", "'": "&apos;"})


def _truncate_utf8(escaped: str, max_bytes: int) -> tuple[str, bool]:
    raw = escaped.encode("utf-8")
    if len(raw) <= max_bytes:
        return escaped, False
    if max_bytes <= 0:
        return "", True
    marker = "\n...[truncated]"
    m_len = len(marker.encode("utf-8"))
    if max_bytes <= m_len:
        return _DANGLING_ENTITY_RE.sub("", raw[:max_bytes].decode("utf-8", errors="ignore")), True
    return _DANGLING_ENTITY_RE.sub("", raw[: max_bytes - m_len].decode("utf-8", errors="ignore")) + marker, True


def _has_marker(text: str, low_markers: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(m in low for m in low_markers)


def _should_drop_path(path: str, patch: str, low_markers: tuple[str, ...]) -> bool:
    norm = posixpath.normpath(path.replace("\\", "/")).lstrip("/")
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return True
    low_parts = [p.lower() for p in parts]
    low_base = low_parts[-1]
    if low_base in LOCKFILE_BASENAMES or low_base in STRIPPED_PRIVATE_BASENAMES:
        return True
    if any(seg in STRIPPED_DIR_SEGMENTS for seg in low_parts):
        return True
    if ".generated." in low_base or any(low_base.endswith(ext) for ext in STRIPPED_EXTENSIONS):
        return True
    if _has_marker("/".join(low_parts), low_markers):
        return True
    return "GIT binary patch" in patch or bool(re.search(r"^Binary files .+ differ$", patch, re.MULTILINE))


def _strip_forbidden(text: str, low_markers: tuple[str, ...]) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(ln for ln in lines if not _CI_LOG_LINE_RE.match(ln) and not _has_marker(ln, low_markers))


def _validate_evidence(evidence: Mapping[str, Any] | None, low_markers: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(evidence, Mapping):
        raise DeterministicPrerequisiteError("missing deterministic_evidence; stopping before Fastino")
    if evidence.get("checks_passed") is not True or evidence.get("slice_verdict_passed") is not True:
        raise DeterministicPrerequisiteError("deterministic checks/verdict not passed; stopping before Fastino")
    tree = evidence.get("candidate_tree")
    if not isinstance(tree, str) or not tree.strip() or _has_marker(tree, low_markers):
        raise DeterministicPrerequisiteError("deterministic candidate_tree missing or invalid; stopping before Fastino")
    safe: dict[str, Any] = {"candidate_tree": tree.strip(), "checks_passed": True, "slice_verdict_passed": True}
    if isinstance(evidence.get("run_id"), str) and evidence["run_id"].strip() and not _has_marker(evidence["run_id"], low_markers):
        safe["run_id"] = evidence["run_id"].strip()
    if isinstance(evidence.get("attempt_count"), int) and not isinstance(evidence["attempt_count"], bool):
        safe["attempt_count"] = int(evidence["attempt_count"])
    checks = evidence.get("passed_checks")
    if isinstance(checks, Sequence) and not isinstance(checks, (str, bytes)):
        safe["passed_checks"] = sorted(
            str(c).strip() for c in checks if str(c).strip() and not _has_marker(str(c), low_markers)
        )
    raw_items = evidence.get("items")
    if raw_items is not None:
        if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes)):
            raise DeterministicPrerequisiteError("deterministic evidence items must be a sequence")
        clean: list[dict[str, Any]] = []
        for r in raw_items:
            if not isinstance(r, Mapping) or r.get("item") is None or isinstance(r.get("item"), bool):
                raise DeterministicPrerequisiteError("malformed deterministic evidence item")
            try:
                item_num = int(r["item"])
            except (TypeError, ValueError) as exc:
                raise DeterministicPrerequisiteError("deterministic evidence item id must be integer") from exc
            status = str(r.get("status", "")).strip().upper()
            if status != "PASS":
                raise DeterministicPrerequisiteError(
                    f"deterministic evidence item {item_num} status is {status!r}, not 'PASS'"
                )
            test_names = sorted(
                str(t).strip()
                for t in (r.get("test_names") or ())
                if isinstance(t, str) and t.strip() and not _has_marker(t, low_markers)
            )
            clean.append({"item": item_num, "status": status, "test_names": test_names})
        if clean:
            safe["items"] = sorted(clean, key=lambda x: x["item"])
    return safe


def build_pr_packet(
    *, policy: str, slice_contract: str, deterministic_evidence: Mapping[str, Any] | None,
    diff_files: Sequence[Mapping[str, str]] | Mapping[str, str], pr_title: str = "", pr_body: str = "",
    commit_messages: Sequence[str] = (), pr_comments: Sequence[str] = (), raw_ci_logs: str = "",
    private_mutation_diffs: Sequence[str] = (), private_markers: Sequence[str] = (),
    max_packet_bytes: int = DEFAULT_MAX_PACKET_BYTES, slicing_spec_id: str = DEFAULT_SLICING_SPEC_ID,
) -> PrunedPacket:
    """Build a deterministic, fenced XML PR packet after verifying Principle 1 prerequisites."""
    del pr_comments, raw_ci_logs, private_mutation_diffs  # Intentionally stripped; never emitted.
    markers = tuple(dict.fromkeys(
        list(PRIVATE_FORBIDDEN_MARKERS) + [str(m).strip() for m in private_markers if len(str(m).strip()) >= 4]
    ))
    low_markers = tuple(m.lower() for m in markers)
    safe_evidence = _validate_evidence(deterministic_evidence, low_markers)

    for name, val in (("policy", policy), ("slice_contract", slice_contract), ("pr_title", pr_title), ("pr_body", pr_body)):
        if not isinstance(val, str):
            raise PacketBuildError(f"{name} must be a string")
    if not isinstance(slicing_spec_id, str) or not slicing_spec_id.strip():
        raise PacketBuildError("slicing_spec_id must be a non-empty string")
    if not policy.strip() or len(policy.split()) > MAX_POLICY_WORDS:
        raise PacketBuildError(f"policy must be non-empty and <= {MAX_POLICY_WORDS} words")
    if max_packet_bytes <= 0 or max_packet_bytes > MAX_ALLOWED_PACKET_BYTES:
        raise PacketBuildError(f"max_packet_bytes must be between 1 and {MAX_ALLOWED_PACKET_BYTES}")

    stripped_policy = _strip_forbidden(policy.strip(), low_markers).strip()
    if not stripped_policy:
        raise PacketBuildError("policy is empty after stripping forbidden lines")

    spec_hash = hashlib.sha256(json.dumps({
        "slicing_spec_id": slicing_spec_id, "max_packet_bytes": max_packet_bytes, "max_policy_words": MAX_POLICY_WORDS,
        "lockfiles": sorted(LOCKFILE_BASENAMES), "stripped_dirs": sorted(STRIPPED_DIR_SEGMENTS),
        "stripped_extensions": list(STRIPPED_EXTENSIONS), "stripped_private": sorted(STRIPPED_PRIVATE_BASENAMES),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    c_policy = _xml_escape(stripped_policy)
    c_contract = _xml_escape(_strip_forbidden(slice_contract.strip(), low_markers))
    c_evidence = _xml_escape(json.dumps(safe_evidence, sort_keys=True, separators=(",", ":")))

    u_budget = min(MAX_TITLE_BYTES + MAX_BODY_BYTES + MAX_COMMITS_BYTES, max_packet_bytes // 4)
    t_cap, b_cap = min(MAX_TITLE_BYTES, max(32, u_budget // 8)), min(MAX_BODY_BYTES, max(64, u_budget // 2))
    c_cap = min(MAX_COMMITS_BYTES, max(64, u_budget - t_cap - b_cap))
    t_txt, t1 = _truncate_utf8(_xml_escape(_strip_forbidden(pr_title.strip(), low_markers)), t_cap)
    b_txt, t2 = _truncate_utf8(_xml_escape(_strip_forbidden(pr_body.strip(), low_markers)), b_cap)
    commits_raw = "\n---\n".join(str(m).strip() for m in commit_messages if str(m).strip())
    cm_txt, t3 = _truncate_utf8(_xml_escape(_strip_forbidden(commits_raw, low_markers)), c_cap)
    was_truncated = t1 or t2 or t3

    pairs = sorted(
        ((str(k), str(v)) for k, v in diff_files.items()) if isinstance(diff_files, Mapping)
        else ((str(e["path"]), str(e.get("patch", ""))) for e in diff_files),
        key=lambda p: p[0],
    )
    raw_diff_bytes = sum(len(patch.encode("utf-8")) for _, patch in pairs)
    dropped: list[str] = []
    candidates: list[tuple[str, str]] = []
    for path, patch in pairs:
        if _should_drop_path(path, patch, low_markers):
            dropped.append(path)
        else:
            candidates.append((path, _strip_forbidden(patch, low_markers)))

    def _render(entries: list[str]) -> str:
        return (
            f'<pr_packet slicing_spec_id="{_xml_escape(slicing_spec_id)}" slicing_spec_hash="{spec_hash}">\n'
            f"<policy>{c_policy}</policy>\n<slice_contract>{c_contract}</slice_contract>\n"
            f"<verified_evidence>{c_evidence}</verified_evidence>\n<diff>{chr(10).join(entries)}</diff>\n"
            f"<untrusted_pr_title>{t_txt}</untrusted_pr_title>\n<untrusted_pr_body>{b_txt}</untrusted_pr_body>\n"
            f"<untrusted_commit_messages>{cm_txt}</untrusted_commit_messages>\n</pr_packet>"
        )

    base_bytes = len(_render([]).encode("utf-8"))
    if base_bytes > max_packet_bytes:
        raise PacketBuildError(f"packet envelope ({base_bytes} bytes) exceeds max_packet_bytes ({max_packet_bytes})")

    remaining, entries = max_packet_bytes - base_bytes, []
    for path, patch in candidates:
        prefix, suffix, sep = f'<file path="{_xml_escape(path)}">', "</file>", (1 if entries else 0)
        overhead = len(prefix.encode("utf-8")) + len(suffix.encode("utf-8")) + sep
        if remaining <= overhead:
            dropped.append(path)
            was_truncated = True
            continue
        clipped, did_clip = _truncate_utf8(_xml_escape(patch), remaining - overhead)
        was_truncated = was_truncated or did_clip
        entry = f"{prefix}{clipped}{suffix}"
        entries.append(entry)
        remaining -= len(entry.encode("utf-8")) + sep

    xml_text = _render(entries)
    try:
        ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise PacketBuildError("generated packet XML failed well-formedness check") from exc
    xml_bytes = xml_text.encode("utf-8")
    return PrunedPacket(
        xml=xml_text, packet_sha256=hashlib.sha256(xml_bytes).hexdigest(),
        slicing_spec_id=slicing_spec_id, slicing_spec_hash=spec_hash, raw_diff_bytes=raw_diff_bytes,
        packet_bytes=len(xml_bytes), packet_tokens_est=(len(xml_bytes) + 3) // 4,
        was_truncated=was_truncated, dropped_files=tuple(sorted(set(dropped))),
    )
