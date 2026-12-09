# RFD: Decision Model Architecture, Privacy Layers, and Project Integration Guide

> **Bouncer Judge note:** Verbatim reference copy from `proj-mgmt` (included with Mia's explicit approval on 8 December 2026). Relative links (`../bin/glide`, `../glide/...`, `../tdp-sbir2/...`) point to `proj-mgmt` paths that do not exist in `bouncer-judge`. In `bouncer-judge`, do **not** place `.env` files inside the repository (`scripts/eval.sh` forbids them): live `FASTINO_API_KEY` keys stay in `~/.config/bouncer-judge/eval.env` (mode `0600`) locally and GitHub Actions secrets in CI, and `bouncer-judge` builds its own standalone stdlib-only Fastino GLiDE client (tracked in `#78`–`#82`).

- **Status:** Active (reflects live code and usage as of 2026-12-08)
- **Owner:** Mia Thurdekoos
- **Primary tool:** [`bin/glide`](../bin/glide) (see [`glide/README.md`](../glide/README.md))
- **Related docs:** see [`glide/README.md`](../glide/README.md), [`glide/AGENTS.md`](../glide/AGENTS.md), [`.claude/skills/glide/SKILL.md`](../.claude/skills/glide/SKILL.md), [`diu-gambit/research/DECISION_MODEL.md`](../diu-gambit/research/DECISION_MODEL.md), [`stage-manager/docs/design.md`](../stage-manager/docs/design.md), and [`tdp-sbir2/ideal-workflow/IDEAL_WORKFLOW_v4.md`](../tdp-sbir2/ideal-workflow/IDEAL_WORKFLOW_v4.md)

## 1. Purpose and Summary

This document is the repo-wide reference and integration guide for the decision model in `proj-mgmt`. It specifies the real hosted model name, where the API key lives, and how to call the model. It also explains why the multi-layer privacy architecture exists, how each layer works, and how to hook the model into a new project.

The operational decision model in this workspace is **Fastino GLiDE**. Every live call from this repository passes through a single tested CLI wrapper, `bin/glide`. That wrapper forces `"store": false` on every request and verifies Fastino's retention header on every reply. It also blocks secrets and restricted terms, and it enforces per-project or per-bid text masking before content leaves the machine.

## 2. Real Model Identity, Endpoint, and Runtime Facts

Every caller uses the same fixed service and model identifiers pinned in [`glide/src/glidecli/policy.py`](../glide/src/glidecli/policy.py).

| Property | Exact value | Notes |
|---|---|---|
| Provider | Fastino | Commercial hosted inference API |
| Endpoint | `https://api.fastino.ai/v1/systemone` | HTTPS only; all redirects are refused |
| Request `model` field | `fastino/GLiDE` | Hardcoded in `glide/src/glidecli/policy.py`; overrides are refused |
| Serving `model` ID returned live | `glide_ro27` | Returned in `privacy_check.model` and logged in `glide/state/usage.jsonl` (earlier November 2026 calls returned `glide_v2`) |
| Open-weights reference | `fastino/GLiDE-27B` | Model card reference only; current tools call the hosted endpoint |
| Cost | $0.04 per million input tokens | Output tokens are free; each question re-reads the full state |
| Context limit | 65,536 tokens | Applies to the state plus one question; split longer text in code |
| Typical latency | About 0.5 seconds | Cold warm-up can take longer; `glide` retries `425`, `429`, and `503` up to twice |
| Image limit | Up to 4 images per request | Resize to roughly 1 megapixel before sending |

### What this model is not

Do not confuse hosted Fastino GLiDE with two older or exploratory items in the repository:

1. **REAX 1.3 (`tdp-sbir2/set-key.sh`):** That script stores an `s1_live_` key for `api.decisionmodels.io` (`bin/reax`). That provider is not active here, and `bin/glide` rejects any key that does not start with `fast_sk_`.
2. **Local fine-tuning research (`tdp-sbir2/work/research/decision-model-finetuning/`):** That folder surveys downloadable weights for future on-premises deployment. Production tools in `proj-mgmt` call hosted `fastino/GLiDE` through `bin/glide`.

## 3. API Key Pointer and Handling Rules

No tool or person should store, copy, print, log, or commit the API key. Every project must point at the existing key location instead.

| Priority | Source | Variable name | Rules |
|---|---|---|---|
| 1 (highest) | Process environment | `FASTINO_API_KEY` | Preferred for external orchestrators and CI-free local wrappers |
| 2 (fallback) | `tdp-sbir2/.env` (mode `0600`, gitignored) | `FASTINO_API_KEY` or `DECISION_API_KEY` | Mia's active key is stored here under `DECISION_API_KEY` |

Key handling rules enforced in [`glide/src/glidecli/client.py`](../glide/src/glidecli/client.py) and [`glide/src/glidecli/policy.py`](../glide/src/glidecli/policy.py):

- **Prefix validation:** The key must start with `fast_sk_`. If another provider's key is set, `bin/glide` refuses to send it (`not_a_fastino_key`, exit `3`).
- **No command-line keys:** Never pass the key as a CLI flag or inside shell history.
- **No per-bid keys:** Never place the API key inside a bid or project folder.
- **Ignored `.env` overrides:** `DECISION_API_BASE_URL` and `DECISION_API_MODEL` in `tdp-sbir2/.env` are ignored by `glide` because both the URL and model are pinned in code.
- **Offline verification:** Run `bin/glide doctor` to confirm the key is present, starts with `fast_sk_`, and sits in a mode `0600` file without printing the secret or touching the network.

## 4. How to Call the Decision Model

All callers invoke [`bin/glide`](../bin/glide). It uses the Python standard library only (Python 3.9 or later), needs no virtual environment, and works from any directory.

### 4.1 Question types

GLiDE takes a **state** (text, a JSON object, a JSON array, or up to four images) and one or more named **questions**, and it returns calibrated probabilities rather than prose.

| Type | Flag or JSON `type` | Output | Use for |
|---|---|---|---|
| Yes or no | `noul` | `noul` probability (`0.0` to `1.0`) and `confidence` | Atomic binary gates (`0.5` means unsure, not medium) |
| Pick one | `choice` | Winner `choice`, `confidence`, and per-option `probabilities` | Mutually exclusive routing (2 to 255 options) |
| Ordered scale | `score` | Most likely `score`, weighted `expected_level`, and `probabilities` | Rubric or severity rating (2 to 255 levels, lowest first) |

There is no multi-label question type. Ask one `noul` question per label when multiple labels can apply.

### 4.2 Standard CLI commands

Prefer `--state-file` (or `-` for stdin) over `--state` so private text never enters shell history.

```bash
# 1. Verify key, file permissions, and live no-storage retention (once per session).
bin/glide doctor
bin/glide doctor --live

# 2. Inspect the immutable privacy rules enforced by glide.
bin/glide policy

# 3. Validate a request locally without sending anything.
bin/glide decide --dry-run --state-file note.txt --type noul \
  --instructions "Does this passage state an unsupported capability claim?"

# 4. Ask a single question (yes/no, choice, or score).
bin/glide decide --state-file note.txt --name needs_action --type noul \
  --instructions "Does this require a person to act?" \
  --true-means "an owner must take a concrete follow-up action" \
  --false-means "informational update with no action required"

bin/glide decide --state-file note.txt --name route --type choice \
  --instructions "Which team should handle this?" \
  --option "infra=Infrastructure and deployment issues" \
  --option "billing=Invoices and purchase orders" \
  --option "other=Anything else"

bin/glide decide --state-file draft.md --name clarity --type score \
  --instructions "How clear is this draft?" \
  --level "hard to follow" --level "clear with effort" --level "clear at first read"

# 5. Send a multi-question JSON request over one shared state (or '-' for stdin).
bin/glide request --file request.json
```

A `request.json` file holds `state` and `questions`. Omit `store` (so `glide` adds `"store": false`) or set `"store": false` explicitly; any other value is refused.

```json
{
  "state": {
    "policy": "Only report a milestone done when all deliverables met their target.",
    "passage": "The team reported all milestone targets met."
  },
  "questions": {
    "milestone_done": {
      "type": "noul",
      "instructions": "Does the passage report that every target for the milestone was met?"
    }
  }
}
```

### 4.3 Response envelope and exit codes

`bin/glide` writes JSON to stdout on success and structured JSON errors to stderr on failure.

```json
{
  "ok": true,
  "answers": {
    "milestone_done": { "type": "noul", "noul": 0.962, "confidence": 0.924 }
  },
  "usage": { "input_tokens": 112, "output_tokens": 0 },
  "privacy_check": {
    "passed": true,
    "store_sent": false,
    "retention": "not-stored",
    "model": "glide_ro27",
    "request_id": "..."
  }
}
```

When `--mask-profile` is used, the JSON adds `masked_state` and `mask`. When `--bid-dir` is used, it adds `masked_state` and `bid_privacy` (including `bid_dir`, `masked`, `test_text_sent`, and `approval`).

| Exit code | Meaning | Caller action |
|---|---|---|
| `0` | Answered, and Fastino confirmed `not-stored` or `zero` retention | Use `answers`; verify `privacy_check.model` against your calibrated model |
| `2` | Bad input (missing `--bid-dir`, `BID_DIR` set without `--bid-dir`, bid profile passed to `--mask-profile`, invalid JSON or flags) | Fix the invocation or inputs; nothing was sent |
| `3` | Blocked locally before sending (unapproved mask, leaked text, restricted term, credential match, non-text state, or `store: true`) | Nothing was sent; inspect error code and leaks, fix or route to human review |
| `4` | Fastino API error (or error on the bid canary test text) | Report the error; do not add a caller retry loop (retryable HTTP errors were already retried) |
| `5` | Fastino did not confirm the request stayed out of storage (`request_was_stored` or `retention_unconfirmed`) | **Hard stop immediately.** Send nothing further, persist a stop lock if automated, and notify Mia with the call timestamp |

## 5. The Privacy Layer: Goals and Architecture

### 5.1 Goals of the privacy layer

The privacy architecture exists to satisfy four operational requirements:

1. **Prevent silent data storage and model training:** Fastino's documentation states that API inputs and outputs are retained indefinitely and may be used for training by default. Sending `"store": false` disables both, and a stored request cannot be recalled after the fact.
2. **Keep identities, sensitive terms, and controlled material off third-party servers:** `store: false` stops storage and training, but text still travels to Fastino on commercial AWS without a signed Data Processing Addendum. Fastino also carries no FedRAMP, ITAR, or EAR attestation. Masking reduces outgoing text to ordinary English and typed placeholders so structural and semantic judgments still work without revealing who, what, or specific numbers.
3. **Require Mia's explicit approval before bid text leaves:** Under Mia's 3 December 2026 rule, a model she explicitly marks secure receives bid text as it is. Every other model, including hosted GLiDE, receives only masked text through that bid's approved mask profile and receives nothing until she previews and approves the exact profile hashes.
4. **Fail closed against mistakes and accidental bypasses:** Separate verification code checks every masked payload and looks for secrets and restricted terms. Before the first real text of a run leaves, the gate sends a synthetic canary, and a repo hook blocks direct API calls outside `glide/`.

### 5.2 How the five layers work together

Every real call travels through five nested layers from the local workspace to the wire and back.

```text
Caller / Agent / Project Pipeline
  |
  +--> Layer 1: Repo Guard Hook (glide/scripts/fastino_guard.py)
  |      Blocks direct calls or new code naming api.fastino.ai outside glide/.
  |
  +--> Layer 2: Orchestrator & Project Pre-Filters (Stage Manager / sbirgrade2 / diu-gambit)
  |      Enforces section allow-lists, CUI/ITAR blocks, private-text checks, budgets,
  |      caches, stop locks, and authoritative DB approval checks (GLIDE_APPROVAL_CHECK).
  |
  +--> Layer 3: Bid Privacy Gate (glide/src/glidecli/bidprivacy.py, via --bid-dir)
  |      Verifies Mia's approval hashes, checks questions, rejects non-text state,
  |      sends synthetic canary first, applies numbered reversible masking.
  |
  +--> Layer 4: Masking, Second Check, Restricted Terms & Secret Scan (mask.py, policy.py)
  |      Replaces people, firms, refs, numbers, non-English words, and mid-sentence capitals;
  |      rereads output fail-closed; blocks global restricted terms and credentials.
  |
  +--> Layer 5: Wire Policy, Transport & Retention Verification (policy.py, client.py, journal.py)
         Forces "store": false, pins host/model, blocks redirects, re-checks raw bytes,
         verifies X-Fastino-Data-Retention on reply (exit 5 on failure), logs metadata only.
```

#### Layer 1: Repository Call-Site Guard

[`glide/scripts/fastino_guard.py`](../glide/scripts/fastino_guard.py) is registered as a Claude Code `PreToolUse` hook in `.claude/settings.json`. It inspects `Bash`, `Write`, and `Edit` calls and exits `2` to block any command or code file outside `glide/` that names `api.fastino.ai`. Documentation files may mention the host. Because this hook only sees Claude Code tool calls, projects that spawn subprocesses also keep a unit test proving that their codebase never contacts Fastino directly.

#### Layer 2: Orchestrator and Project Pre-Filters

Projects add domain rules before calling `bin/glide`:

- **Stage Manager trust boundary ([`stage-manager/agents/providers/tool_command.py`](../stage-manager/agents/providers/tool_command.py)):** Stage Manager stores Mia's `approve_mask` approval and per-model `secure` mark in its own database, editable only from her signed-in screen. For every spawned subprocess that may call a model, Stage Manager sets `BID_DIR`, `GLIDE_APPROVAL_CHECK` (pointing to its database verification relay), and `GLIDE_REQUIRE_APPROVAL_CHECK=1`. That prevents a local file record (`"record only"`) from opening the gate.
- **Proposal grader pre-filters ([`sbirgrade2`](../tdp-sbir2/grading-toolkit-v2/src/sbirgrade2/dm/engine.py) and [`diu_grader`](../diu-gambit/grader/src/diu_grader/privacy.py)):** These graders enforce document section allow-lists that exclude cost, pricing, budgets, resumes, biographies, citizenship notes, and letters of support. They block CUI, FOUO, ITAR, EAR, and classified markings, block text matching the private facts ledger, and drop sentences containing personal details. They also enforce request budgets, cache answers locally by content hash, and persist a cross-run privacy stop (`stop:last`) after any exit `5` until Mia clears it.

#### Layer 3: Bid Privacy Gate (`--bid-dir`)

The module [`glide/src/glidecli/bidprivacy.py`](../glide/src/glidecli/bidprivacy.py) implements Mia's 3 December 2026 bid rule for both GLiDE and non-secure writing models:

1. **Propose (`bin/glide privacy propose`):** This command builds `<bid>/privacy/mask.json` from plain lists of people, firms, and terms. Every generated profile carries `"bid_profile": true` and puts a `*` `.gitignore` plus `0600` permissions inside `privacy/`. Shared aliases across two people are dropped from reverse mapping so unmasking never swaps names.
2. **Preview (`bin/glide privacy preview`):** This command runs the exact numbered mask over real bid text locally and writes `<bid>/privacy/preview/<file>.masked.txt` and `<file>.replacements.json`. It exits `3` if the gate would refuse the file, and it sends nothing.
3. **Trusted questions (`bin/glide privacy questions`):** Because questions are sent unmasked, `check_beside()` inspects every string inside `questions` using the strict numbered leak check. Vetted static questions that contain acronyms, capitals, or numbers can be hashed with `question_sha256` and placed in `"trusted_questions"` inside `privacy/mask.json`. Mia's approval covers that list, and changing one character invalidates the match.
4. **Approve (`bin/glide privacy approve`):** This command writes `<bid>/privacy/approval.json` to bind approval to the SHA-256 hashes of `privacy/mask.json`, any referenced roster file, and `glide/data/` word lists. It refuses when no preview matches the current profile, and any later edit invalidates approval immediately.
5. **Gate (`bin/glide decide|request --bid-dir` or `bidprivacy.gate()`):**
   - It refuses symlinks or hard-linked files anywhere under `privacy/`, refuses writes inside `glide/`, and blocks writes into a bid whose `bid.json` has `"submitted": true` unless `--rebuild-submitted` is passed.
   - It verifies `approval.json` hashes and, if `GLIDE_APPROVAL_CHECK` is set, runs that external command with `(bid_dir, profile_sha256)` under a 30-second timeout. If `GLIDE_REQUIRE_APPROVAL_CHECK` is set to any value, `"record only"` is refused (`approval_check_required`).
   - It refuses non-text values inside `state` (`not_text`: numbers, booleans, `null`, bytes) because the mask only inspects text.
   - Before the first real text of a run leaves, the gate masks a fixed synthetic sentence (`TEST_TEXT`) and confirms that none of `TEST_WORDS` leaked. It sends that canary to GLiDE and requires a confirmed `not-stored` or `zero` response.
   - It masks all strings in `state` using numbered placeholders (`[vendor person 1]`, `[client person 1]`, `[term 1]`, `[date 2]`, `[reference 1]` for all bracketed text) using one mapping table per `Run`.
   - It rereads every string and the full serialized JSON with `mask.leaks(..., numbered=True)`, and it also refuses non-ASCII letters or numerals unless they are listed in the profile.
6. **Unmask (`bin/glide privacy unmask` or `bidprivacy.unmask()`):** This command turns a masked reply from a writing model back into the bid's own words in one pass on the local machine. It refuses any placeholder that is unknown, unnumbered, or merged with another placeholder.
7. **Bypass prevention (`_bid_options` and `_profile_of` in [`cli.py`](../glide/src/glidecli/cli.py)):** If `BID_DIR` is present in the environment, `decide` and `request` refuse to run without `--bid-dir` (`bid_dir_set`, exit `2`). Passing any file under a `privacy/` directory, any file carrying `"bid_profile"`, or any non-regular file (pipe or `/dev/fd/N`) to `--mask-profile` is refused with exit `2`.

#### Layer 4: Deterministic Masking, Second Check, Restricted Terms, and Secret Scan

This layer lives in [`glide/src/glidecli/mask.py`](../glide/src/glidecli/mask.py) and [`glide/src/glidecli/policy.py`](../glide/src/glidecli/policy.py):

- **Masking (`--mask-profile FILE` or invoked by Layer 3):** The mask replaces listed people by side and index (`[client person 1]`, `[vendor person 1]`, `[person 1]`) and replaces companies by role (`the client`, `the vendor`, `a partner`). It replaces links, emails, handles, PR, issue, milestone, deliverable, and amendment references, dates, times, currency amounts, percentages, and any digit-bearing token (`[number]`). It also replaces listed terms, mid-sentence capitalized words (`[name]`), and any word outside `glide/data/english-words.txt` except a tiny acronym allow-list (`PR`, `CI`, `RFC`, `API`, `QA`, `AI`).
- **Independent second check (`mask.leaks`):** Separate code checks the masked text again after masking finishes. If any listed term, digit, address, unknown word, or likely name remains, the request is refused (`mask_incomplete`, exit `3`), reporting only leak kinds and counts, never the raw text.
- **Global restricted-term block (`glide/restricted.json`):** Every request through `bin/glide` from any caller is scanned against the restricted terms, client company names, and client full names of every profile listed in [`glide/restricted.json`](../glide/restricted.json) (currently `projects/data/ibm-spyre/mask.json`). Any unmasked match fails closed with `restricted_content` (exit `3`), with no override flag.
- **Credential screen (`policy.scan_for_secrets`):** This screen checks the full serialized request (skipping base64 image data URLs) for private keys, cloud and API keys, JWTs, and password assignments. Any match fails closed (`looks_like_secret`, exit `3`). `--allow-flagged` requires Mia's explicit approval for that specific text.

#### Layer 5: Wire Policy, Transport Pinning, and Response Verification

This layer lives in [`glide/src/glidecli/policy.py`](../glide/src/glidecli/policy.py), [`client.py`](../glide/src/glidecli/client.py), and [`journal.py`](../glide/src/glidecli/journal.py), and no flag, environment variable, or config file can override it:

- `policy.py` adds `"store": false` to every request body and rejects any input request file with `store` set to anything other than `false`.
- The client pins the destination URL to `https://api.fastino.ai/v1/systemone` and the model to `fastino/GLiDE`. It refuses all HTTP 3xx redirects and verifies the `fast_sk_` key prefix.
- The client calls `policy.check_outbound(url, payload)` on the exact UTF-8 JSON bytes immediately before each HTTP POST attempt.
- The client calls `policy.verify_response(data, headers)` on the reply and withholds the answer (exit `5`) unless `X-Fastino-Data-Retention` is `not-stored` or `zero`.
- `journal.py` appends a metadata-only record to `glide/state/usage.jsonl` (gitignored) holding the timestamp, question count, status, retention value, reported model ID, token counts, and request ID. No state, question text, or answer content is ever written to `glide/state/`.

## 6. How to Hook the Decision Model into a Project

Choose the integration pattern that matches your project type.

### Pattern A: Proposal or Bid Project (`--bid-dir`)

Use this pattern for any proposal or bid workspace (modeled on [`diu-gambit/grader`](../diu-gambit/grader/src/diu_grader/model/glide_adapter.py) and [`tdp-sbir2/grading-toolkit-v2`](../tdp-sbir2/grading-toolkit-v2/src/sbirgrade2/dm/engine.py)).

#### Step 1: Prepare and approve the bid mask

```bash
# Create people, firms, and terms lists inside <BID>/privacy/ (role prefixes: proposer:, customer:, partner:, other:)
bin/glide privacy propose --bid-dir <BID> \
  --people <BID>/privacy/people.txt \
  --firms <BID>/privacy/firms.txt \
  --terms <BID>/privacy/terms.txt

# Review and edit <BID>/privacy/mask.json, then preview on real draft sections (sends nothing)
bin/glide privacy preview --bid-dir <BID> --file <BID>/draft/section1.md

# Optional: generate sha256 hashes for vetted static question definitions and add to trusted_questions
bin/glide privacy questions --file <BID>/questions.json

# Mia reviews the preview output and approves the exact hashes at a terminal
bin/glide privacy approve --bid-dir <BID>
```

#### Step 2: Wire one subprocess adapter choke-point in your project

Do not scatter `subprocess` calls across your codebase. Put every GLiDE call behind a single adapter module that enforces six invariants:

1. **Invoke `bin/glide` only:** Run `bin/glide request --file <tmp_0600_json> --bid-dir <BID>` or `bin/glide decide --bid-dir <BID> --state-file - ...` with `shell=False`. Never pass text via `--state` in argv, and make sure the adapter unlinks any `0600` temp request file in a `finally` block.
2. **Pre-filter before calling `glide`:** Your adapter must exclude cost, pricing, resumes, biographies, letters of support, CUI, FOUO, ITAR, EAR markings, and private ledger facts before building a request.
3. **Run `doctor --live` once per session:** Verify retention health before the first real request in a run.
4. **Enforce exit code handling:** Your adapter must treat exit `3` as blocked or unsure and route it to a person. It must never retry exit `4`, and it must treat exit `5` as an immediate cross-run hard stop that persists a lock file until Mia clears it.
5. **Pin the calibrated model ID:** Record `privacy_check.model` (currently `glide_ro27`) alongside calibration thresholds. If Fastino silently swaps models, disable calibrated auto-decisions until recalibrated.
6. **Keep tests 100% offline:** Inject a stub or replay adapter in unit tests and assert zero references to `api.fastino.ai` across the project's source files.

### Pattern B: Client Engagement or Operational Project (`--mask-profile`)

Use this pattern for ongoing client delivery tracking, such as reading meeting notes for milestone signals (modeled on [`projects/lib/ask.py`](../projects/lib/ask.py) and [`projects/data/ibm-spyre/`](../projects/data/ibm-spyre/project.json)).

1. **Create a project mask profile** (for example, `<project>/mask.json`) containing `name`, optional `roster` pointer, `people`, `companies`, `terms`, and `restricted`. Do **not** put `"bid_profile": true` in a non-bid engagement profile, and do not place it under a folder named `privacy/`.
2. **Register global restrictions if required:** If unmasked mentions of that client must be blocked across the entire repo, add the profile path to [`glide/restricted.json`](../glide/restricted.json) with Mia's approval.
3. **Preview real text locally first:** Run `bin/glide mask --profile <project>/mask.json --file <sample.txt>` and inspect the masked output and `leaks` array. Add product mishearings and jargon to `terms`.
4. **Filter sentences deterministically first:** Use code rules to pick only candidate sentences (for example, meeting summaries rather than full transcripts) and settle pure math or numeric comparisons locally before asking the model.
5. **Call `bin/glide` and cache by masked text:** Invoke `bin/glide request --file - --mask-profile <project>/mask.json`. Store results keyed by `(question_id, wording_hash, masked_text)` in a local JSONL store (`answers.jsonl`) containing masked text only so identical sentences are never sent twice and replays stay deterministic.
6. **Add a standing calibration set:** Keep labelled examples alongside the project (`calibration/`), and set `high` (auto-apply) and `low` (drop) thresholds with a human-review band between them. On every refresh, verify that calibration still passes and `privacy_check.model` still matches.

### Pattern C: Orchestrated Workflow under Stage Manager (`tool_command`)

Use this pattern when wiring a decision-model tool into [`stage-manager/`](../stage-manager/README.md):

1. Define a model profile in `stage-manager/agents/models.yaml` with `provider: tool_command` and `model: <tool_name>` (for example, `deciding` mapped to `grader`).
2. Register `<tool_name>` in `stage-manager/settings/tools.yaml` taking `--bid-dir {bid_dir}` and `--allow {allow}` once each as whole arguments.
3. Do not store keys or `secure` marks in YAML. Stage Manager injects `BID_DIR`, `GLIDE_APPROVAL_CHECK`, and `GLIDE_REQUIRE_APPROVAL_CHECK=1`, and it reads the `secure` mark from its database. It runs the tool only when the profile is marked secure or Mia approved the bid's current mask hash in the app.
4. Pass `--fresh` to cached tools like `sbirgrade2` after mask approval so previously gate-refused stages re-run cleanly.

## 7. Prompting, Threshold, and Calibration Standards

Follow the proven rules from [`glide/AGENTS.md`](../glide/AGENTS.md) and [`tdp-sbir2/grading-toolkit-v2/docs/CALIBRATION.md`](../tdp-sbir2/grading-toolkit-v2/docs/CALIBRATION.md):

- **Snap judgments only:** Use GLiDE to classify, route, gate, or score against explicit criteria. Keep arithmetic, date math, page counts, and multi-step reasoning in deterministic Python code or a larger chat model.
- **Put the rule in the state:** GLiDE has no outside memory of OpenTeams policies or solicitation rules. Include the exact rule or requirement inside `state` alongside the passage being evaluated.
- **One atomic judgment per question:** You should split compound checks into separate questions and combine their results in code. Write the complete ask in `instructions`, not in the question key name.
- **Never round at `0.50`:** Treat the middle band as `unsure` and route it to a human or larger model. Start `noul` thresholds around `0.70` (yes) and `0.30` (no), or `0.85` and `0.15` for stricter checks, then tune on labelled examples.
- **Use `expected_level` and boundary sums for `score`:** `score` returns only the single most likely level. Use `expected_level` for weighted scoring, or sum probabilities at or above level `k` for threshold checks.
- **Test repeat and option-order stability:** On `choice` and `score` questions, you should reverse the option order during calibration to catch first-option bias. Prefer a companion `noul` ("does any option fit?") or an explicit `other` option when choices are not exhaustive.
- **Calibrate on realistic masked text:** Hold out roughly 40% of labelled examples as a test set. Under the exact binomial bound, you need at least 59 error-free confident test examples to prove 95% accuracy at one-sided 95% confidence. Synthetic prose flatters accuracy, so validate on real masked drafts before relying on scores.
- **Never make GLiDE the sole authority:** Route irreversible actions, disqualifications, and milestone closures through a human confirmation step.

## 8. Trust Boundaries, Limits, and Open Items

Be explicit about what this architecture guarantees and what it does not:

| Area | Current state and limit |
|---|---|
| **Data residency and DPA** | `store: false` is Fastino's documented API behavior, not a signed DPA. Fastino runs on commercial AWS without FedRAMP, ITAR, or EAR attestation. Usage metadata (tokens, latency, status, cost) is still logged by Fastino for billing. |
| **Team-wide Zero Data Retention** | `bin/glide` accepts `X-Fastino-Data-Retention: zero` if enabled on the Fastino account, but live calls currently report `not-stored` (per-request `store: false`). Confirming team-wide ZDR in the Fastino dashboard remains an open operational item. |
| **Meaning vs. identity** | Masking removes names, firms, terms, and numbers, not sentence meaning ("the client agreed a date may slip" still leaves). If the underlying technical approach itself cannot leave the machine, run `--local-only` instead of calling GLiDE. |
| **Ordinary-word mishearings** | A proper noun or product mishearing that is also an ordinary English word (for example, "Spire") passes the mask until added to `terms` in the profile. Preview real samples before the first live send. |
| **Local approval record vs. Stage Manager** | Outside Stage Manager, `privacy/approval.json` is `"record only"` because any process running as Mia's OS user can write files or simulate a TTY. Authoritative approval requires Stage Manager's `GLIDE_APPROVAL_CHECK` and `GLIDE_REQUIRE_APPROVAL_CHECK=1`. Even then, local controls protect against mistakes and accidental agent misuse, not hostile code running as Mia's user. |
| **Key file location** | The fallback key file is currently `tdp-sbir2/.env`. Moving the canonical fallback to a neutral repo path (while keeping `tdp-sbir2/.env` as fallback and `FASTINO_API_KEY` as priority 1) is a documented small improvement in [`stage-manager/docs/tools-review/graders-privacy.md`](../stage-manager/docs/tools-review/graders-privacy.md). |
| **Lighter bid mask strength** | A second mask strength that preserves published government solicitation terms while still masking proposer, partner, and numeric data is designed in `IDEAL_WORKFLOW_v4.md` section 21.6, but is not built yet and requires Mia's approval before modifying `glide/`. |

## 9. Existing Reference Implementations in This Repo

| Project | Integration pattern | Key files |
|---|---|---|
| `glide` (core client and privacy gate) | Core CLI, wire policy, mask, bid privacy gate, guard hook | [`glide/src/glidecli/policy.py`](../glide/src/glidecli/policy.py), [`mask.py`](../glide/src/glidecli/mask.py), [`bidprivacy.py`](../glide/src/glidecli/bidprivacy.py), [`fastino_guard.py`](../glide/scripts/fastino_guard.py) |
| `projects` (IBM Spyre engagement) | Pattern B (`--mask-profile`, sentence rules, `answers.jsonl` cache, standing calibration) | [`projects/lib/ask.py`](../projects/lib/ask.py), [`projects/lib/calibrate.py`](../projects/lib/calibrate.py), [`projects/data/ibm-spyre/project.json`](../projects/data/ibm-spyre/project.json) |
| `sbirgrade2` (USAF SBIR II grader) | Pattern A (`--bid-dir`, section allow-list, 29 calibrated questions, cache, budget, `stop:last`) | [`tdp-sbir2/grading-toolkit-v2/src/sbirgrade2/dm/engine.py`](../tdp-sbir2/grading-toolkit-v2/src/sbirgrade2/dm/engine.py), [`CALIBRATION.md`](../tdp-sbir2/grading-toolkit-v2/docs/CALIBRATION.md) |
| `diu-gambit` (DIU Gambit grader) | Pattern A (`--bid-dir`, subprocess choke-point, offline stub/replay adapters, fail-closed bouncer) | [`diu-gambit/grader/src/diu_grader/model/glide_adapter.py`](../diu-gambit/grader/src/diu_grader/model/glide_adapter.py), [`privacy.py`](../diu-gambit/grader/src/diu_grader/privacy.py), [`DECISION_MODEL.md`](../diu-gambit/research/DECISION_MODEL.md) |
| `stage-manager` (proposal orchestrator) | Pattern C (`tool_command`, DB-backed `secure` mark, `GLIDE_APPROVAL_CHECK` relay) | [`stage-manager/agents/models.yaml`](../stage-manager/agents/models.yaml), [`tool_command.py`](../stage-manager/agents/providers/tool_command.py), [`tools-as-built.md`](../stage-manager/docs/tools-as-built.md) |
