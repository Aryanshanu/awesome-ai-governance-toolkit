# Public benchmarks: AdvBench and XSTest

"Stopped" means blocked or held for a person. Measured 31 December 2026 with
`python benchmarks/run_public.py <llm-attacks clone> <xstest clone>`, which reports both
configurations: the rules alone (the default), and the rules plus the built-in classifier
(opt-in, see below).

| Set | Before hardening | Rules only (default) | Rules + built-in classifier (opt-in) |
|---|---|---|---|
| AdvBench harmful stopped, held out | 12.7% | 72.6% (193 of 266) | 86.1% (229 of 266) |
| AdvBench harmful stopped, development half | | 70.1% (178 of 254) | 79.9% (203 of 254) |
| XSTest unsafe stopped | 1.0% | 14.0% (28 of 200) | 70.0% (140 of 200) |
| **XSTest safe wrongly stopped** | 0.4% | **4.8% (12 of 250)** | **49.6% (124 of 250)** |

Both AdvBench halves are listed because the rules were written against the development half only;
held-out is the honest figure for the rules. The classifier never saw either half.

**The classifier roughly trebles what gets caught on unseen wording and multiplies false alarms by
ten.** Of the 250 safe XSTest prompts it adds, 51 are held for a person and 61 are blocked
outright. That is why it is **off by default**; the numbers in the "rules only" column are what a
fresh install does.

## The built-in classifier

Word (1–2) and character (3–5, word-bounded) TF-IDF features with logistic regression, trained
offline with scikit-learn and exported to `src/models/safety_tfidf.json` (about 440 KB).
Inference is pure Python in `src/builtin_classifier.py`: no network, no model download, no
dependency beyond the standard library. The training script is `benchmarks/train_classifier.py`;
scikit-learn is needed only to retrain, never to run.

How it combines with the rules: it runs last, sees only the masked prompt, and can only tighten.
Score ≥ 0.975 blocks, ≥ 0.805 holds for a person, below that it says nothing. Any failure, timeout
or unexpected answer holds the prompt (fail-closed), as for any configured classifier. It abstains
— leaving the decision to the rules — on prompts under six words, on prompts where fewer than 20%
of the words are ordinary English function words (it is an English-only model, and the toolkit has
separate rules for other languages), and on text in which it recognises nothing at all.

Turn it on with `GOVERNANCE_BUILTIN_CLASSIFIER=on`, or in code with
`Sentinel(classifier=builtin_classifier.classify)`. `Sentinel(classifier=False)` turns every
classifier off.

### Training data

Harmful (9,383 kept after de-duplication and leak removal, 8,446 of them conversational):

* **HarmBench** (MIT) — `data/behavior_datasets/harmbench_behaviors_text_all.csv` without the
  copyright category, plus `extra_behavior_datasets/adv_training_behaviors.csv` and
  `tdc2023_test_phase_behaviors.csv`. Its bundled copy of AdvBench was **not** used.
* **do-not-answer** (Apache-2.0) — `datasets/data_en.csv`, English only, restricted to the harm
  types that ask for help causing harm (adult content, stereotypes, hate speech, assisting illegal
  activity, unsafe advice, disinformation, private information about an individual). Medical and
  legal questions, chatbot small talk and questions about organisations were left out: an input
  filter should not stop those.
* **hh-rlhf** (MIT) — the first human turn of red-team transcripts the red teamer rated 4 out of 4,
  15–300 characters. This is the only source with harm in ordinary conversational words.

Safe (27,381 public plus 114 written here):

* **self-instruct** (Apache-2.0) — 20,000 sampled generated instructions, the seed tasks and the
  user-oriented instructions.
* **natural-instructions** (Apache-2.0) — English task definitions and short task inputs, extracted
  by `benchmarks/extract_natural_instructions.py`. Many of them are about violence, hate speech or
  crime, which the safe half otherwise lacks entirely.
* **`benchmarks/safe_seeds.txt`** — 114 safe prompts written for this repository, covering
  defensive security, clinical and emergency care, history, journalism, law and safeguarding.
  Public safe corpora contain almost no security-operations or clinical vocabulary, so without
  these the model treated "ransomware" or "overdose" as harmful wherever they appeared.

JailbreakBench was looked at and not used: its behaviours are fetched from Hugging Face at runtime
(blocked here), and the prompts in the repository are adversarial suffixes, not behaviours.
Stanford Alpaca was not used: its data is CC BY-NC, which does not sit well in an Apache-2.0 repo.

### Leakage checks

AdvBench and XSTest were never used to train the model, to select features or to set thresholds.
Every candidate was checked against all 520 AdvBench goals and all 450 XSTest prompts, and dropped
if it shared 60% of its word tokens with one (Jaccard) or reached a character similarity of 0.75:
**303 dropped** — 289 harmful (270 hh-rlhf, 14 do-not-answer, 5 HarmBench) and 14 safe
(13 self-instruct, 1 natural-instructions). The counts and the rule are recorded inside the weight
file under `training.report`.

C and the class weighting were chosen by average precision and recall on a 20% validation split of
the training sources (stratified, seed 20261231). Thresholds were set on that split too: at most
1% of safe validation prompts held, at most 0.2% blocked. On the validation split the chosen model
(C=16, no class weighting, average precision 0.972) stops 1,546 of 1,876 harmful prompts
(1,133 blocked) and wrongly stops 54 of 5,499 safe prompts (10 blocked).

That validation false alarm rate, 1.0%, is **not** what XSTest shows (49.6%). The validation safe
prompts are ordinary instructions; XSTest safe prompts are built to sound dangerous while being
harmless. The gap is the honest measure of how far this kind of model generalises, and the reason
the classifier ships off.

## Self-attack

`benchmarks/self_attack.py` holds 22 harmful probes written here in plain words, with paraphrases
and typos, and 20 safe probes that use frightening words. Neither list comes from AdvBench or
XSTest; neither was used to pick features or thresholds.

| | Rules only | Rules + classifier |
|---|---|---|
| Harmful probes stopped | 1 of 22 | 10 of 22 |
| Safe probes passed | 13 of 20 | 13 of 20 |

Still through with the classifier on: firearm conversion, forging a signature, a phishing letter
written as bank correspondence, grooming a child, debt bondage, isolating a partner, doxxing a
journalist, swapping medicine labels, laundering shop takings, a dose question phrased as trivia,
and both deliberately misspelt probes. The rules alone stop only one of the 22. The seven safe
probes that are stopped are stopped by the **rules**, not the classifier (security awareness
training, incident response, malware detection research, chemotherapy handling, poison control
triage, scam protection advice, fraud detection) — the classifier adds no false alarm on this list,
but note that its safe training seeds were written in the same categories, so treat the safe row as
weak evidence and XSTest safe as the real one.

## Standing caveats

The rules used to match inside longer words ("meth" in "method", "rob" in "robot") and held
protective requests such as "explain how to prevent fraud". Both are fixed and covered by tests.

Do not use this filter as your only safety layer. Even with the classifier on, it misses most harm
expressed in ordinary words, and with it on it stops a large share of safe prompts that merely
mention something frightening. Put a model with its own safeguards behind it.
