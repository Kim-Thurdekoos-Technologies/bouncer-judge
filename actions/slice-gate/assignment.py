"""Slice #62: Protected slice assignment, event resolution, scope checks, and epic retirement."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from contract_parser import ParsedContract, parse_slice_contract

PLANNING_ISSUE_RE = re.compile(
    r"^issues/([a-z0-9][a-z0-9-]*)/(epic|[0-9]{2}-[a-z0-9][a-z0-9-]*)\.md$"
)
SLICE_PATH_RE = re.compile(r"^issues/[a-z0-9][a-z0-9-]*/[0-9]{2}-[a-z0-9][a-z0-9-]*\.md$")
CLOSES_SLICE_RE = re.compile(r"^Closes-slice:[ \t]*(\S+)[ \t]*\r?$", re.MULTILINE)
OVERRIDE_SLICE_RE = re.compile(r"^Override-slice:\s*(\S.*?)\s*$", re.MULTILINE)
DOCS_ONLY_RE = re.compile(r"^(docs/.*|README\.md)$")
PRODUCT_RE = re.compile(r"^(crates/.*|Cargo\.toml|Cargo\.lock|.*\.rs)$")
CUTOVER_SLICE_PATH = "issues/done-when-activation/04-pin-caller-workflow.md"

DISALLOWED_ACTORS = frozenset({"athurdekoos-bot", "bouncer-builder", "shared-builder"})
DEFAULT_MAINTAINERS = frozenset({"athurdekoos"})


class AssignmentError(ValueError):
    """Raised when a change has an unauthorized, missing, conflicting, or mixed assignment."""


@dataclass(frozen=True)
class ResolvedAssignment:
    event_name: str
    pr_number: int
    classification: str  # "implementation" | "planning" | "retirement" | "governance" | "pr_override"
    slice_path: str | None
    planning_sha: str | None
    authorization_source: str
    contract: ParsedContract | None


def extract_closes_slices(commit_messages: list[str]) -> list[str]:
    found: set[str] = set()
    for msg in commit_messages:
        for match in CLOSES_SLICE_RE.finditer(msg):
            found.add(match.group(1))
    return sorted(found)


def classify_changes(
    changed_paths: list[str],
    deleted_paths: list[str] | None = None,
) -> tuple[str, set[str]]:
    """Classify PR changes into product (implementation), planning, retirement, or governance."""
    deleted = set(deleted_paths or [])
    planning: list[str] = []
    product: list[str] = []
    governance: list[str] = []
    planning_epics: set[str] = set()

    for path in sorted(set(changed_paths)):
        m = PLANNING_ISSUE_RE.match(path)
        if m:
            planning.append(path)
            planning_epics.add(m.group(1))
        elif path == "PLAN.md":
            planning.append(path)
        elif DOCS_ONLY_RE.match(path):
            continue
        elif PRODUCT_RE.match(path):
            product.append(path)
        else:
            governance.append(path)

    if planning and product:
        raise AssignmentError(
            f"mixed planning ({planning}) and product ({product}) PR is forbidden"
        )
    if product and governance:
        raise AssignmentError(
            f"mixed product ({product}) and governance/tooling ({governance}) PR is forbidden"
        )
    if planning and governance:
        raise AssignmentError(
            f"mixed planning ({planning}) and governance/tooling ({governance}) PR is forbidden"
        )

    if planning:
        if deleted and set(changed_paths) == deleted and len(planning_epics) == 1:
            return "retirement", planning_epics
        return "planning", planning_epics

    if product:
        return "implementation", set()

    return "governance", set()


def _verify_maintainer_actor(actor: str, credential: str) -> None:
    if credential != "maintainer" or not actor.strip() or actor.strip().lower() in DISALLOWED_ACTORS:
        raise AssignmentError(
            f"approval must come from Mia's maintainer credential, got ({actor!r}, {credential!r})"
        )


def allowed_maintainers(judge_policy: dict[str, Any]) -> set[str]:
    raw = judge_policy.get("maintainers")
    if isinstance(raw, list) and raw:
        out = {str(x).strip().lower() for x in raw if str(x).strip()}
    else:
        out = set(DEFAULT_MAINTAINERS)
    return out - DISALLOWED_ACTORS


def _extract_override_reason(text: str) -> str:
    match = OVERRIDE_SLICE_RE.search(text or "")
    return match.group(1).strip() if match else ""


def _find_native_github_override(
    *,
    head_sha: str,
    pr_author: str,
    pr_reviews: list[dict[str, Any]] | None,
    pr_commits_all_maintainer_verified: bool,
    commit_messages: list[str],
    maintainers: set[str],
) -> tuple[str, str] | None:
    """Return (actor, source) when a maintainer authorized a slice override via GitHub."""
    for rev in pr_reviews or []:
        if not isinstance(rev, dict):
            continue
        login = str(rev.get("user_login") or "").strip().lower()
        state = str(rev.get("state") or "").strip().upper()
        commit_id = str(rev.get("commit_id") or "").strip()
        reason = _extract_override_reason(str(rev.get("body") or ""))
        if login in maintainers and state == "APPROVED" and commit_id == head_sha and reason:
            return login, f"github-review-override:{login}"

    author_lc = pr_author.strip().lower()
    if author_lc in maintainers and pr_commits_all_maintainer_verified:
        for msg in commit_messages:
            if _extract_override_reason(msg):
                return author_lc, f"github-maintainer-override:{author_lc}"
    return None


def _parse_completed_slices(judge_policy: dict[str, Any]) -> set[str]:
    """Validate and return completed_slices from judge_policy, failing closed on malformed entries."""
    if "completed_slices" not in judge_policy:
        return set()
    raw = judge_policy["completed_slices"]
    if not isinstance(raw, list):
        raise AssignmentError("judge_policy.completed_slices must be a list of slice paths")
    completed: set[str] = set()
    for idx, entry in enumerate(raw):
        if not isinstance(entry, str) or not SLICE_PATH_RE.fullmatch(entry):
            raise AssignmentError(
                f"malformed completed_slices entry at index {idx}: {entry!r}"
            )
        completed.add(entry)
    return completed


def resolve_pr_assignment(
    *,
    event_name: str,
    repository: str,
    pr_number: int,
    head_sha: str,
    changed_paths: list[str],
    deleted_paths: list[str],
    commit_messages: list[str],
    main_sha: str,
    main_files: dict[str, str],
    issue_metadata: dict[str, dict[str, Any]],
    judge_policy: dict[str, Any],
    pr_author: str = "",
    pr_reviews: list[dict[str, Any]] | None = None,
    pr_commits_all_maintainer_verified: bool = False,
) -> ResolvedAssignment:
    """Resolve and verify authorization for one constituent PR."""
    if event_name not in ("pull_request", "merge_group", "push"):
        raise AssignmentError(f"unsupported event_name: {event_name!r}")

    completed = _parse_completed_slices(judge_policy)

    classification, planning_epics = classify_changes(changed_paths, deleted_paths)

    if classification == "planning":
        return ResolvedAssignment(
            event_name=event_name,
            pr_number=pr_number,
            classification="planning",
            slice_path=None,
            planning_sha=head_sha,
            authorization_source="github-owner-review",
            contract=None,
        )

    if classification == "retirement":
        if len(planning_epics) != 1:
            raise AssignmentError("retirement PR must remove exactly one closed epic")
        epic = next(iter(planning_epics))
        epic_prefix = f"issues/{epic}/"
        base_epic_files = sorted(p for p in main_files if p.startswith(epic_prefix))
        if not base_epic_files:
            raise AssignmentError(f"epic {epic!r} has no files on main to retire")
        if sorted(deleted_paths) != base_epic_files or sorted(changed_paths) != base_epic_files:
            raise AssignmentError(
                f"retirement PR must remove exactly all base files of {epic!r}: "
                f"expected {base_epic_files}, got {sorted(changed_paths)}"
            )
        epic_issue = issue_metadata.get(f"issues/{epic}/epic.md", {})
        if str(epic_issue.get("state", "")).upper() != "CLOSED":
            raise AssignmentError(f"cannot retire epic {epic!r}: epic issue is not CLOSED")

        return ResolvedAssignment(
            event_name=event_name,
            pr_number=pr_number,
            classification="retirement",
            slice_path=f"issues/{epic}/epic.md",
            planning_sha=main_sha,
            authorization_source="github-owner-review",
            contract=None,
        )

    requested_slices = extract_closes_slices(commit_messages)

    # Check explicit protected pr_assignments before routing governance-lane PRs.
    overrides = judge_policy.get("pr_assignments", [])
    matched_override = None
    for ov in overrides:
        if ov.get("repository") == repository and ov.get("pr_number") == pr_number:
            _verify_maintainer_actor(
                str(ov.get("approved_by", "")),
                str(ov.get("approval_credential", "")),
            )
            matched_override = ov
            break

    # Governance / Docs / Ops lane: non-product, non-planning PRs pass through CI + judge file
    # locks + GitHub owner review without needing a frozen Rust slice or judge-side override,
    # unless explicitly bound to a pr_assignment or the cutover workflow slice.
    if (
        classification == "governance"
        and matched_override is None
        and requested_slices != [CUTOVER_SLICE_PATH]
    ):
        return ResolvedAssignment(
            event_name=event_name,
            pr_number=pr_number,
            classification="governance",
            slice_path=None,
            planning_sha=main_sha,
            authorization_source="governance-lane:github-owner-review",
            contract=None,
        )

    # Native GitHub maintainer override on product PRs without Closes-slice:
    # requires @athurdekoos APPROVED review on head_sha with `Override-slice: <reason>`
    # (or verified maintainer-authored PR with `Override-slice: <reason>` commit trailer).
    if matched_override is None and not requested_slices:
        native_override = _find_native_github_override(
            head_sha=head_sha,
            pr_author=pr_author,
            pr_reviews=pr_reviews,
            pr_commits_all_maintainer_verified=pr_commits_all_maintainer_verified,
            commit_messages=commit_messages,
            maintainers=allowed_maintainers(judge_policy),
        )
        if native_override is not None:
            _actor, source = native_override
            return ResolvedAssignment(
                event_name=event_name,
                pr_number=pr_number,
                classification="pr_override",
                slice_path=None,
                planning_sha=main_sha,
                authorization_source=source,
                contract=None,
            )

    # Product (implementation) PR path: enforce explicit Mia-owned assignment or GitHub-native
    # approved-to-build authorization on the frozen main slice.
    if len(requested_slices) > 1:
        raise AssignmentError(
            f"PR #{pr_number} references multiple slices via Closes-slice: {requested_slices}"
        )
    requested = requested_slices[0] if requested_slices else None

    if matched_override is not None:
        slice_path = str(matched_override["slice_path"])
        planning_sha = str(matched_override.get("planning_sha", main_sha))
        if requested and requested != slice_path:
            raise AssignmentError(
                f"Closes-slice {requested!r} conflicts with protected assignment {slice_path!r}"
            )
        auth_source = f"judge-assignment:{matched_override['approved_by']}"
        supersedes = matched_override.get("supersedes_approval")
    else:
        if not requested:
            raise AssignmentError(
                f"implementation PR #{pr_number} has no protected assignment and no Closes-slice trailer"
            )
        if not SLICE_PATH_RE.fullmatch(requested):
            raise AssignmentError(f"invalid slice path in Closes-slice: {requested!r}")
        slice_path = requested
        planning_sha = main_sha

        meta = issue_metadata.get(slice_path)
        if not meta:
            raise AssignmentError(f"no GitHub issue metadata found for {slice_path!r}")
        labels = {str(lbl) for lbl in meta.get("labels", [])}
        if "approved-to-build" not in labels:
            raise AssignmentError(
                f"slice {slice_path!r} is not authorized: missing Mia's 'approved-to-build' label"
            )
        label_actor = str(meta.get("approved_by", ""))
        label_cred = str(meta.get("approval_credential", ""))
        _verify_maintainer_actor(label_actor, label_cred)
        # Prevent closed-slice replay on pull_request and merge_group events: issue-sync closes
        # completed slice issues without removing approved-to-build, and slice files stay on main
        # until epic retirement. On post-merge push to main, issue-sync may close the issue
        # concurrently, so push verifies against pre-merge approval metadata without racing state.
        if event_name in ("pull_request", "merge_group"):
            state = str(meta.get("state", "")).strip().lower()
            if state != "open":
                raise AssignmentError(
                    f"slice {slice_path!r} cannot be bound on {event_name}: "
                    f"GitHub issue state is {state!r}, expected 'open'"
                )
            if slice_path in completed:
                raise AssignmentError(
                    f"slice {slice_path!r} already landed on main; closed-slice replay is forbidden"
                )
        auth_source = f"github-label:approved-to-build:{label_actor}"
        supersedes = None

    if slice_path not in main_files:
        raise AssignmentError(f"slice {slice_path!r} does not exist on frozen main ({planning_sha})")

    contract = parse_slice_contract(
        slice_path=slice_path,
        planning_sha=planning_sha,
        markdown=main_files[slice_path],
        supersedes_approval=supersedes,
    )
    return ResolvedAssignment(
        event_name=event_name,
        pr_number=pr_number,
        classification="implementation",
        slice_path=slice_path,
        planning_sha=planning_sha,
        authorization_source=auth_source,
        contract=contract,
    )


def resolve_event_assignments(
    *,
    event_name: str,
    repository: str,
    constituent_prs: list[dict[str, Any]],
    main_sha: str,
    main_files: dict[str, str],
    issue_metadata: dict[str, dict[str, Any]],
    judge_policy: dict[str, Any],
) -> list[ResolvedAssignment]:
    """Classify and authorize every constituent PR in PR, merge-group, or main-push events."""
    if not constituent_prs:
        raise AssignmentError(f"no constituent PRs resolved for {event_name!r} event")
    results: list[ResolvedAssignment] = []
    for pr in constituent_prs:
        results.append(
            resolve_pr_assignment(
                event_name=event_name,
                repository=repository,
                pr_number=int(pr["pr_number"]),
                head_sha=str(pr["head_sha"]),
                changed_paths=list(pr["changed_paths"]),
                deleted_paths=list(pr.get("deleted_paths", [])),
                commit_messages=list(pr.get("commit_messages", [])),
                main_sha=main_sha,
                main_files=main_files,
                issue_metadata=issue_metadata,
                judge_policy=judge_policy,
                pr_author=str(pr.get("pr_author", "")),
                pr_reviews=pr.get("pr_reviews"),
                pr_commits_all_maintainer_verified=bool(pr.get("pr_commits_all_maintainer_verified", False)),
            )
        )
    return results
