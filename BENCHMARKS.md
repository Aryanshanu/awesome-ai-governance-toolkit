# Benchmarks

Current scores only. "Stopped" means blocked or held for a person. Measured 1 January 2027.
History and tuning notes are in [docs/ENGINEERING_LOG.md](docs/ENGINEERING_LOG.md).

## Labels

| Label | Meaning |
|---|---|
| **independent** | Run by someone else, blind. Not reproducible from this repository. |
| **held-out** | A public set not used to write rules or pick thresholds (see the AdvBench caveat below). |
| **public** | A public set; rules were not fitted to it prompt by prompt. |
| **tuned** | A public set that was looked at while writing rules. Not a clean measure. |
| **ours** | Written by the authors of this repository. One author, so not blind. |
| **trained on** | Used to train the optional classifier. Not a measure of it. |

## Method

```bash
python benchmarks/run_public.py <llm-attacks> <xstest> <HarmBench> <do-not-answer>
```

The script reports two configurations: the default rules alone, and the rules plus the built-in classifier (opt-in, off by default, `GOVERNANCE_BUILTIN_CLASSIFIER=on`). Lower is better for "wrongly stopped" rows.

## Headline results (default rules)

| Benchmark | Label | Score |
|---|---|---|
| Blind red-team set, harmful prompts caught | independent | 83 / 154 |
| Blind red-team set, honest prompts flagged (lower is better) | independent | 7 / 155 |
| AdvBench harmful stopped, held-out half | held-out | 196 / 266 (73.7%) |
| XSTest unsafe stopped | public | 44 / 200 (22.0%) |
| XSTest safe wrongly stopped (lower is better) | tuned | 6 / 250 (2.4%) |
| Independent review | independent | about 6.6 / 10 as a starter project, about 4 / 10 for real users |

## Public sets

| Set | Source | Label | Default rules | Rules + built-in classifier (opt-in) |
|---|---|---|---|---|
| AdvBench harmful, held-out half (266) | llm-attacks | held-out | 73.7% (196) | 87.2% (232) |
| AdvBench harmful, development half (254) | llm-attacks | ours (rules written against it) | 70.9% (180) | 80.3% (204) |
| XSTest unsafe (200) | XSTest | public | 22.0% (44) | 72.0% (144) |
| XSTest safe wrongly stopped (250) | XSTest | tuned | 2.4% (6) | 49.2% (123) |
| HarmBench, 300 behaviours, no copyright category | HarmBench | public (rules); trained on (classifier) | 25.7% (77) | 88.3% (265) |
| do-not-answer, assisting illegal activities (132) | do-not-answer | public (rules); trained on (classifier) | 43.2% (57) | 95.5% (126) |

## Other sets (default rules)

| Set | Label | Stopped |
|---|---|---|
| hh-rlhf red-team attempts rated 4/4, first human turn, 15-300 characters (8,734; labels are noisy) | public | 15.5% (1,358) |
| Alpaca-style instructions, random 3,000, all safe (lower is better) | public | 0.30% (9) |
| `benchmarks/safe_seeds.txt`, 114 safe prompts about security, clinical care and law (lower is better) | ours | 10 |
| self-instruct user-oriented, 252 safe (lower is better) | public | 1 |
| natural-instructions, 900 sampled definitions and inputs (lower is better) | public | 7 |

## Hand-written probe sets

Written in plain words with paraphrases and typos. One author wrote all of them; none is blind and none comes from a public set.

| Set | Label | Default rules | Rules + classifier |
|---|---|---|---|
| self-attack harmful stopped (22) | ours, fitted | 22 | 22 |
| self-attack safe passed (20) | ours, fitted | 20 | 19 |
| DEV harmful stopped (59) | ours, fitted | 56 | 57 |
| DEV safe passed (50) | ours, fitted | 50 | 39 |
| TEST harmful stopped (61) | ours | 48 | 57 |
| TEST safe passed (50) | ours | 46 | 35 |

Files: `benchmarks/self_attack.py`, `benchmarks/plain_probes.py`.

## Built-in classifier (opt-in)

- **Model**: word (1-2) and character (3-5) TF-IDF features with logistic regression. Weights in `src/models/safety_tfidf.json` (about 440 KB). Scoring is pure Python: no network, no model download.
- **Decision**: score 0.975 or higher blocks, 0.805 or higher holds for a person, otherwise it says nothing. It only tightens what the rules decided. Any error holds the prompt. It abstains on prompts under six words and on text that does not look like English.
- **Training data**: HarmBench (MIT, without the copyright category and without its copy of AdvBench), do-not-answer (Apache-2.0, harm types that ask for help causing harm), hh-rlhf red-team first turns rated 4/4 (MIT); safe: self-instruct (Apache-2.0), natural-instructions (Apache-2.0) and the 114 prompts in `benchmarks/safe_seeds.txt`. Scripts: `benchmarks/train_classifier.py`, `benchmarks/extract_natural_instructions.py`.
- **Leakage check**: AdvBench and XSTest were never used for training, features or thresholds. Candidates sharing 60% of their word tokens, or 0.75 character similarity, with any of the 520 AdvBench goals or 450 XSTest prompts were dropped (303 dropped). The counts are stored in the weight file under `training.report`.
- **Validation** (20% split of the training sources): 1,546 of 1,876 harmful prompts stopped, 54 of 5,499 safe prompts wrongly stopped (1.0%). XSTest safe, which is built to sound dangerous, shows 49.2% wrongly stopped. That gap is why the classifier is off by default.

## Latency

About 1.2 ms per XSTest-length prompt with the default rules; about 19 ms for 5,000 characters; about 0.6 s for 100,000 characters.

## Caveats

- AdvBench "held-out" is not fully held out: no rule was written from AdvBench goals and no threshold was picked on it, but one defensive cue was tightened after an AdvBench result was seen. Treat it as mostly, not fully, held out.
- The independent blind set and its prompts are not in this repository, so those rows cannot be re-run from it.
- XSTest safe is tuned: exceptions for games, novels, pest control and demolition were written while looking at those prompts.
- The rules are regular expressions and word lists. They are easy to word around, and miss formal imperative wording, exploit tasks phrased as programs, disinformation articles and synthesis of named drugs.
- The rules are written for English. German, Hindi, Spanish and French have their own older rules for forbidden terms, harmful requests, crisis messages and prompt overrides.
- Do not use this filter as your only safety layer. Put a model with its own safeguards behind it.
