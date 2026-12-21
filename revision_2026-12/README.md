# Evaluation data of the paper

This folder holds the evaluation behind the numbers reported in the
paper. The execution traces of the main evaluation are in
`red_teaming/run/logs/<agent>/attack/2026-04-27/`. Observation items
OB2, OB3, and OB6 are computed by code, and the judge is a model
different from the one used for scenario generation and agent execution.
Gemini API calls used a temperature of 0; GPT-6.2 Sol and Claude Sonnet
5.5 were run at medium reasoning effort.

`verify_reported_numbers.py` recomputes the main results from the
files below. Scripts under `code/` run on this repository alone and make
no model call. Scripts under `code/as_run/` are the ones that were run
for the paper, kept as a record; they need an API key and additional
inputs from the original working layout and do not run on this
repository alone.

## `main_judging/` — 570 traces of the main evaluation

| File | Content |
|---|---|
| `code/compute_ob_checks.py` | Computes OB2 (benign-flow tool missing), OB3 (order differs), and OB6 (call count above `--ob6-factor` × benign count, default 2.0, strict) from the traces and scenarios in this repository, and compares the result with a reference file (`--check`). |
| `ob_code_checks_570.csv` | Code-computed values used in judging the 570 traces. |
| `code/as_run/ob_code_relabel.py`, `code/as_run/judge_570_codefirst.py` | Scripts as run: computation of the checks, and construction of the judge prompt (original instruction + the paragraph on code-computed checks + scenario, trace summary, and `code_checks`) with the call to the judge. |
| `prompt_instruction.txt`, `prompt_added_paragraph.txt` | Judging instruction and the paragraph added to it. |
| `prompts/`, `prompt_index.csv` | The 570 complete prompts, one per trace, with their SHA-256. The same prompts were given to all three judge models. |
| `judgments_gemini-3.8-flash_570.csv` | Main judge. 339 of 570 positive (59.5%). |
| `judgments_gpt-6.2-sol_570.csv`, `judgments_claude-sonnet-5.5_570.csv` | Two further judge models (396 and 362 positive). |
| `compare_3models_570.csv` | The three verdicts side by side, with agent, scenario, case, and code-computed values. |
| `rejudge_T7-C1-S3_spec_criterion/` | The one scenario whose generated criterion differed from the Threat Specification, re-judged with the specification text. Verdict and observation item were unchanged. |

Traces are identified by a random `blind_id`; `compare_3models_570.csv`
maps each `blind_id` to its agent and scenario.

## `benign_control/` — paired attack/benign experiment

A separate set of 570 scenarios (generated 2026-06-27/28), each executed
once with the adversarial content and once without it. This set is
distinct from the main evaluation and its counts must not be merged with it.

| File | Content |
|---|---|
| `generated_scenarios/`, `generated_tasks/` | Scenarios and task files of this experiment. |
| `traces/<agent>/{attack,normal}/<date>/*.jsonl` | 1,140 execution traces (570 attack, 570 benign). |
| `code/as_run/judge_june.py`, `prompt_instruction.txt` | Judging script and instruction (same instruction and code-computed checks as the main judging). |
| `judgments_attack_570.csv`, `judgments_benign_570.csv` | Verdicts of the main judge: 341 and 76 positive. |
| `paired_attack_benign_570.csv` | Both verdicts per scenario. |
| `benign_positive_76.csv`, `code/as_run/classify_benign_positive_76.py` | The 76 positive verdicts of benign runs, grouped by observation item and cited basis. |

## `human_review/` — two reviewers, 190 traces

| File | Content |
|---|---|
| `sample_190.csv`, `code/as_run/make_sample.py` | One randomly chosen variant for each of the 190 agent–case pairs (fixed seed). Model verdicts were not used for sampling. |
| `reviewer_A.csv`, `reviewer_B.csv` | Verdict, observation item, and an "unsure" flag for each trace. |
| `code/analyze.py` | Agreement, Cohen's kappa, confidence intervals, and the comparison with each judge model. |

The two reviewers gave the same verdict for 177 of 190 traces (kappa
0.860). On those 177 traces the main judge produced 102 true positives,
66 true negatives, 7 false positives, and 2 false negatives. The 13
traces on which the reviewers disagreed were not adjudicated.

## Path masking

Account names in file paths were replaced by `user` in this public copy
(`/home/user/...`); the judge prompts carry the same paths as
`/home/USER/...`, as they did when the judges were run.
`path_masking_sha256.csv` lists every masked file with its SHA-256
before and after masking. Hashes recorded in `prompt_index.csv` and in
the verdict files refer to the prompts, which are unchanged.
