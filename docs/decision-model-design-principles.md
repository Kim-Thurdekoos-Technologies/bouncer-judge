# Decision Model Design Principles

These are general rules for non-generative "System One" decision models (such as Jev, OpenAI's Decisions API, or dedicated classifiers). These models take a `state` and typed questions (`choice`, `score`, or boolean probability — called `noul` in Jev) and return structured decisions with probabilities, without generating prose.

*All examples below use developer workflows, coding agents, and verification gates.*

## Where a Decision Model Belongs

### 1. Deterministic Code Goes First

Never ask a decision model a question that plain code can answer with certainty. Code gives exact answers with zero false positives. Save the model for fuzzy judgment calls that rules cannot capture cleanly.

**What to do**

* Check file paths, lockfiles, exit codes, schema validity, and diff sizes in normal code.
* Call the decision model only for the judgment step, such as *"Does this PR description match what the diff actually changes?"*

**What not to do**

* Do not ask a decision model *"Does this PR edit a locked file?"* or *"Did the tests pass?"*
* Do not replace a parser, regex, or compiler check with a classifier just because the API is fast.

**Common pitfalls**

* **Mixed questions.** Combining a hard fact and a judgment call in one prompt (*"Are tests green and is this refactor safe?"*). Split them: code checks the tests, and the model runs only after code passes.
* **Soft overrides.** Letting a high-confidence `approve` from a decision model bypass a failed deterministic check.

### 2. Treat the Model as a Stateless Classifier, Not a Reasoning Agent

Every call starts from zero. There is no conversation memory and no scratchpad for multi-step thinking. Your code owns history, plans, and control flow; the model only makes one fast (~100–200ms) judgment call at a time.

**What to do**

* Make every call self-contained by passing everything needed in `state`, including a short record of prior attempts (`prior_steps: ["ran unit tests -> failed on missing import"]`).
* Use the decision model for routing, gating, and context filtering. Hand open-ended planning or code generation to a slower reasoning model.

**What not to do**

* Do not assume the model remembers policies or verdicts from an earlier call.
* Do not ask a decision model to plan a five-step migration in one shot, or expect it to explain *why* it chose an option.

**Common pitfalls**

* **Oscillation loops.** Calling the model in a loop without recording prior actions in `state`, causing a coding agent to bounce forever between `read_file` and `run_lint`.
* **Plan drift.** Making locally reasonable single-step calls that pull against the overall task because the active goal was omitted from `state`.

## Designing the Interface and Inputs

### 3. Put a Typed Harness Between the Model and Your System

The model should never drive raw shell strings, arbitrary paths, or blind UI clicks directly. Your harness builds a structured `state` snapshot, maps every option to a pure typed action spec, and executes only the chosen spec after validation.

**What to do**

* Represent each allowed action as inert data (`{ cmd: "run_tests", scope: "unit" }`) and execute it only after the verdict comes back.
* Enumerate valid option keys in your type system, and throw an error on any unrecognized key.

```ts
const actions = {
  run_unit_tests: { cmd: "test", scope: "unit" },
  escalate_human: { cmd: "escalate", reason: "ambiguous_spec" },
} as const;

const verdict = await decide({
  state,
  questions: {
    next_step: { type: "choice", options: Object.keys(actions) },
  },
});

const spec = actions[verdict.next_step.choice];
if (!spec) throw new Error(`Unknown action: ${verdict.next_step.choice}`);
await execute(spec);
```

**What not to do**

* Do not let the model select raw shell commands or unvalidated strings that get passed straight to `exec`.
* Do not silently fall back to a default action or a no-op when a returned key is invalid.

**Common pitfalls**

* **Side effects while building options.** Calling an imperative helper (like `postReviewComment()`) while assembling the choice map, so preparing the request fires every option.
* **Stale action specs.** Executing a chosen spec against a repository or PR state that changed while the call was in flight.

### 4. Prune and Sanitize `state` Down to What Decides This Question

Raw dumps poison classifiers. Strip every field that does not affect the current decision, compress large objects to only relevant fields, and use human-meaningful choice names instead of opaque internal IDs.

**What to do**

* For a coding-agent context filter, pass the task, file path, symbol names, and a short snippet — not the whole repository manifest.
* Name options clearly (`"split_pr_by_module"`, `"merge_as_is"`) instead of opaque IDs (`"opt_249"`, `"opt_291"`).
* Omit disabled or unreachable actions from the choice list completely.

```json
{
  "task": "Fix null panic in token parser",
  "candidate_file": "crates/auth/src/token.rs",
  "symbols": ["parse_header", "decode_claims", "TokenError"],
  "snippet": "fn parse_header(raw: &str) -> Result<Header, TokenError> { ... }"
}
```

**What not to do**

* Do not pipe a 20,000-token raw CI log or full GitHub webhook JSON (avatar URLs, node IDs, reactions) into `state`.
* Do not pass unavailable actions in the choice list with an `enabled: false` flag and hope the model ignores them.

**Common pitfalls**

* **Dirty or lying metadata.** Leaving leftover fields like `"reason": "unavailable"` on active items, or `"enabled": true` on workflow buttons blocked by a lock or modal. The model trusts your labels and makes bad picks.
* **Over-pruning the deciding fact.** Stripping the one field that flips the answer (for example, dropping whether a PR already has a signed exception when checking a policy gate).

### 5. Include Short, Explicit Domain Rules in `state`

Do not assume the model knows your team's policies, definitions, or review rubric. Put a brief, structured reference guide directly inside `state`, separated from live data with clear boundaries (such as XML-style tags).

**What to do**

* Include a compact rubric (under ~500 words) that spells out edge cases and gives one concrete example per class.
* Keep policy and payload cleanly separated:

```xml
<policy>
- "breaking": removes/renames a public API, changes an error code, or drops a CLI flag.
- "additive": adds an optional field, flag, or endpoint without changing existing callers.
- "internal": touches private code or tests only.
</policy>
<diff_summary>
Renamed CLI flag --strict to --fail-fast in crates/cli/src/args.rs.
</diff_summary>
```

**What not to do**

* Do not ask *"Classify this PR according to best practices"* without stating your exact criteria.
* Do not paste a 15-page engineering handbook into `state` on every call.

**Common pitfalls**

* **Contradictory prose.** Copying excerpts from two outdated docs that disagree on edge cases, pushing probabilities toward 50/50.
* **Unmarked boundaries.** Concatenating rules and raw diff text together without tags so the model cannot separate policy from input.

## Structuring Questions and Control Flow

### 6. Scope Questions and Choices Dynamically to the Current Phase

Never ask one broad question (*"Complete the task"*) with every action in the system. Match both the instruction and the dynamic choice set to the exact workflow phase, and hardcode trivial deterministic transitions in normal code.

**What to do**

* In a `ci_triage` phase, ask only whether a failure is `flaky_test`, `infra_outage`, or `code_regression`. In a `review_gate` phase, offer only review actions.
* Hardcode single-path transitions in regular code (if the branch is behind `main`, rebase it without calling the model).

**What not to do**

* Do not offer `read_file`, `edit_file`, `run_tests`, `open_pr`, `request_review`, and `close_issue` on every turn of an agent loop.
* Do not call the model on a step where only one valid action exists.

**Common pitfalls**

* **Phase-instruction mismatch.** Reusing an instruction from an earlier step after transitioning phases (for example, asking *"Which file should we inspect next?"* after entering the verification phase).
* **Exploding dynamic option lists.** Dumping 80 dynamically generated choices (like every file in a directory) into one `choice` call instead of pre-filtering to a short candidate list.

### 7. Decompose Complex Decisions Into a Coarse-to-Fine Tree

A flat list of dozens of low-level actions overwhelms a classifier. Wrap the model in a state machine or decision tree that moves from high-level intent down to narrow sub-decisions, anchored to the current plan.

**What to do**

* **Level 1 (coarse):** Ask for the high-level move: `gather_context`, `edit_code`, `verify`, or `escalate`.
* **Level 2 (fine):** If it picks `gather_context`, enter a narrow sub-state whose only choices are the top 5 candidate files plus `done_gathering`, then return to Level 1.
* Keep the active high-level plan in `state` (`active_plan: "reproduce timeout in unit test before editing retry logic"`) so sub-steps stay coherent.

**What not to do**

* Do not force one call to decide both *what kind of step to take* and *every low-level target* at the same time.
* Do not collapse a multi-stage merge review into one flat choice question.

**Common pitfalls**

* **Sub-loops with no exit.** Letting a sub-state pick `read_another_file` indefinitely without both a `done` option and a hard step cap in code.
* **Over-fragmenting trivial choices.** Turning a clean 3-option decision into 4 sequential calls when one call is simpler and more reliable.

### 8. Factor Independent Checks Into Parallel Questions on One State

When a verdict has several independent dimensions, do not multiply them into a combinatorial choice list. Send one shared `state` and run orthogonal questions in parallel in one round-trip, using the right primitive for each (`choice` for mutually exclusive picks, `score` for ordered scales, boolean probability for independent yes/no gates).

**What to do**

* Evaluate independent PR checks in parallel on one diff snapshot:

```json
{
  "state": "<pr_diff_and_description>",
  "questions": {
    "matches_description": {
      "type": "boolean",
      "instruction": "Does the diff match the stated PR goal?"
    },
    "touches_public_api": {
      "type": "boolean",
      "instruction": "Does this change any public API contract?"
    },
    "risk_level": {
      "type": "score",
      "levels": ["low", "medium", "high"]
    },
    "review_lane": {
      "type": "choice",
      "options": ["docs_only", "standard", "security_review"]
    }
  }
}
```

* For context pruning, evaluate `is_relevant` (boolean) across candidate files in parallel and drop chunks below your threshold before invoking the coding model.

**What not to do**

* Do not combine independent dimensions into cross-product labels like `"matches_and_low_risk_docs"`, `"matches_and_high_risk_security"`, `"mismatch_and_low_risk_standard"`.
* Do not use a `choice` over `["1", "2", "3", "4", "5"]` when a `score` primitive exists, or `["yes", "no"]` when a calibrated boolean probability exists.

**Common pitfalls**

* **Hidden dependencies between parallel questions.** Asking `should_run_migration` and `which_migration_strategy` in parallel when the second only makes sense if the first is true. Dependent questions belong in a tree (Rule 7).
* **Naive probability math.** Multiplying probabilities from overlapping parallel questions as if they were statistically independent.

## Trust, Safety, and Operations

### 9. Use Confidence Bands and an Explicit Escape Hatch

A decision model always returns one of your options, even when it is guessing. A valid option is not a true answer, and a high probability is not proof.

**What to do**

* Branch on three probability bands instead of a single 0.50 cutoff:

```ts
if (p >= 0.90) return "pass";
if (p <= 0.15) return "block";
return "escalate"; // middle dead zone -> slower model or human
```

* Add an explicit `"uncertain"` or `"needs_more_info"` option whenever `state` can legitimately lack enough facts to decide.
* Tighten thresholds as blast radius rises (use a stricter bar to auto-approve a merge than to sort a low-priority label).

**What not to do**

* Do not take the top option blindly and act on a 51% vs. 49% split as if the model were confident.
* Do not force a strict `approve` / `reject` choice when missing evidence means the only honest answer is *"I don't know."*

**Common pitfalls**

* **Confusing schema safety with accuracy.** Assuming "no free-form hallucination" means "no wrong verdicts." The model cannot invent an invalid choice, but it can still pick the wrong valid choice at 95% confidence.
* **Unmonitored escape hatches.** Adding `"uncertain"` and never tracking its rate — if it fires 60% of the time, `state` is missing signal; if it fires 0% of the time, the model is overconfident.

### 10. Defend Against Untrusted Text and Option Bias

Decision models can be steered both by adversarial text inside `state` and by how the choice list is written.

**What to do**

* Isolate untrusted text (PR bodies, issue comments, commit messages, external logs) in explicit tags (`<untrusted_pr_comment>...</untrusted_pr_comment>`), and never let a single decision call grant permissions or bypass deterministic checks.
* Make choices **mutually exclusive**, parallel in grammar, and similar in length and specificity.
* Shuffle option order during testing on high-stakes gates to catch position bias (favoring the first or last option).

**What not to do**

* Do not paste untrusted contributor text next to your rubric and let the verdict auto-approve a privileged action or merge.
* Do not put overlapping choices in one enum (such as `"bug"`, `"crash"`, and `"broken_behavior"`) alongside a single `"feature"` choice — splitting probability across overlapping options distorts which option comes out on top.

**Common pitfalls**

* **Decoy drift.** Adding a new choice to an existing list (even a rare one) shifts probabilities across the *original* options and can quietly break tuned thresholds.
* **Loaded option names.** Naming choices `"clean_safe_change"` vs. `"risky_hack"` pushes scores through emotional wording rather than facts in `state`.

### 11. Pin Model Versions and Test Against a Golden Set

Decision models are probabilistic, and hosted checkpoints change over time. A tiny tweak to state formatting, choice names, wording, or the upstream model can flip edge cases or shift calibration so `0.85` stops meaning 85% right.

**What to do**

* Pin an exact model version/snapshot in configuration instead of floating on `latest`.
* Keep a versioned golden set of real labeled inputs — including past false positives, false negatives, injection attempts, and borderline `uncertain` cases — and run it in CI whenever you change state shaping, questions, choices, thresholds, or the model version.
* Log the pruned `state`, returned choice, probability, and any human override in production so disagreements feed directly back into the golden set.

**What not to do**

* Do not eyeball two manual test runs and ship a threshold or rubric change.
* Do not run a verification gate on an unpinned `latest` checkpoint when reproducibility matters.

**Common pitfalls**

* **Checking accuracy without checking calibration.** Top-1 accuracy stays at 92% after an upgrade, while average confidence shifts from `0.93` down to `0.81` — silently sending half your traffic into the human-escalation band.
* **Overfitting a tiny golden set.** Tuning wording until 15 hand-picked cases pass 100%, then failing on real diffs with slightly different structure. Keep a held-out slice you do not tune against directly.
