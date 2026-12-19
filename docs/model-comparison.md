# Comparing the classifiers on synthetic examples

**Decision for #20.** Keep the rules in the application. The trained ownership classifier recovered
two more true owners but incorrectly claimed one partner-operated site. This matters for shadow inventory.
The environment comparison is promising on a very small, deliberately balanced sample.
No model produced a change in stored evidence, authorisation, ownership or risk.

## Measured results

[Inputs and labelling guide](../demo_twin/evaluation/v1/README.md) · [Per-case results and dataset digests](model-comparison-v1.json)

| Task | Method | Train | Test | Wrong | Abstained | Owned precision | Owned recall | Macro-F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ownership | Rules | — | 16 | 0 | 8 | 1.0000 | 0.6250 | — |
| Ownership | Trained | 30 | 16 | 2 | 1 | 0.8750 | 0.8750 | — |
| Ownership | Assisted | 30 | 16 | 2 | 1 | 0.8750 | 0.8750 | — |
| Environment | Rules | — | 18 | 5 | 2 | — | — | 0.6576 |
| Environment | Trained | 36 | 18 | 1 | 1 | — | — | 0.9095 |
| Environment | Assisted | 36 | 18 | 0 | 2 | — | — | 0.9333 |

The ownership test has eight owners and eight non-owners, with 15 of each in training.
The six environment classes each have six training examples and three evaluation examples.
Wrong counts include only explicit mistakes. Abstentions count against recall and macro-F1.
For instance, the rules correctly claimed five of eight owners and made zero false positive
claims. They did not decide half the cases. The assisted classifier misclassified
`media.maple.example` as owned and missed `oauth.willow.example`. Contradictory environment
markers on two test hosts were sent for review.

## How to interpret the results

- The same held-out hosts are evaluated for every method. Five fictional organisation groups train
  the models and two disjoint groups test them. Feature vocabulary is fitted on training records only.
  The original T1 labels and the six attribution contract regression cases remain outside this experiment.
- Ownership features are the supported and conflicting evidence types counted by the existing matcher.
  Environment uses word tokens and character trigrams from the host prefix, title and environment header.
  IDs, group, organisation names, assignment to scope, labels and previous decisions are excluded.
- The trained model for each task is scikit-learn logistic regression. Class maxima below 0.60
  for ownership or 0.35 for environment abstain. These are demonstration thresholds with no
  calibration claim. Assisted mode defers conflicts and keeps decisive ownership rules and
  environment rules with confidence at least 0.8. On a model abstention it keeps the rule result.
- Six held-out ownership cases repeat a training feature pattern. No environment feature vector
  repeats across splits. The examples are hand-authored and share vocabulary. They cannot establish
  real-world accuracy, reliability on unfamiliar providers or a benefit to analyst time.
  Keep this snapshot frozen. Use new independent cases to evaluate any future changes.

## Larger set with false-positive scenarios (v2, #25)

[Inputs, provenance and scenarios](../demo_twin/evaluation/v2/README.md) · [Per-case results and per-scenario breakdown](model-comparison-v2.json)

v2 keeps v1 and adds ten fictional organisations, for 270 cases. It adds named false-positive traps:
partner-operated services, lookalike domains, SaaS pages and brand-only mentions for ownership;
product pages saying "test" or "demo", production docs mentioning the sandbox, and "prod"-named
UAT mirrors for environment. Held-out organisations get template variants that training never saw.
The method, features and thresholds are unchanged from v1.

| Task | Method | Train | Test | Wrong | Abstained | Owned precision | Owned recall | Macro-F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ownership | Rules | — | 48 | 0 | 24 | 1.0000 | 0.7083 | — |
| Ownership | Trained | 78 | 48 | 2 | 4 | 0.9545 | 0.8750 | — |
| Ownership | Assisted | 78 | 48 | 2 | 3 | 0.9545 | 0.8750 | — |
| Environment | Rules | — | 54 | 13 | 4 | — | — | 0.7343 |
| Environment | Trained | 90 | 54 | 9 | 0 | — | — | 0.8511 |
| Environment | Assisted | 90 | 54 | 4 | 4 | — | — | 0.8979 |

What the per-scenario breakdown shows:

- **Ownership rules never claim a non-owner, but they decide only half the cases.** They abstain on
  every lookalike domain and brand-only mention, and on half of the partner-operated, SaaS,
  campaign-domain and redacted-registry cases. The trained classifier settles all new trap cases correctly except two
  redacted-registry owners, where it abstains. Its only two errors are the v1 cases already
  discussed above.
- **Ownership patterns repeat.** 26 of the 48 held-out ownership cases share a training feature
  vector, because ownership features are only a handful of counted signal types. Treat the trained
  ownership numbers as an upper bound.
- **Environment rules fall back to Production when no marker matches.** Nine of their 13 errors are
  acceptance-, quality-, build-, runner-, load- and playground-style hosts without a recognised
  marker, all called Production. The other four are production docs pages that mention the
  sandbox (`devhub`, `reference`), all called Sandbox. No environment feature vector repeats across
  the split here.
- **The trained environment model makes its own mistakes.** Its nine errors are `statements`
  (Production, called UAT, twice), `devhub` (called Sandbox, twice), `dev-cards` (Development, called
  Production, twice), `stg-loans` (UAT, called QA, twice) and the v1 `prod-online`. The assisted
  variant keeps decisive rules and cuts this to four (`statements` and `devhub`), leaving
  conflicting headers for review.

The decision stands: keep the rules in the application. v2 is larger, but its cases are still
authored, and a trap written by the same author as the features only demonstrates a failure mode
that was anticipated. It is not an estimate of real-world accuracy.

## Reproduce

From `backend/` in a Python 3.12 virtual environment, run the following commands.
The evaluation extra is optional. The service and the rules-only command need no ML package.

```sh
python -m pip install -e ".[dev,evaluation]"
python -m scripts.compare_models --rules-only
python -m scripts.compare_models
python -m scripts.compare_models --data ../demo_twin/evaluation/v2
python -m scripts.make_evaluation_v2      # regenerates v2 byte for byte
python -m pytest -q tests/test_compare_models.py
```

The final test compares every prediction to the saved report with scikit-learn 1.8.0.
To regenerate after deliberately versioning a new experiment, use the script's `--output` option.
