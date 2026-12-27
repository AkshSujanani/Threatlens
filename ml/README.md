# Host activity model and evaluation

Run from the backend directory with the backend environment and an explicit
`DATABASE_URL`. Run one worker per database. The platform alert and incident
services must be installed before processing real batches.

```sh
uv run python -m app.worker
PYTHONPATH=. uv run python ../ml/train.py --directory ../ml/models --synthetic
PYTHONPATH=. uv run python ../ml/evaluate.py /path/to/windows.jsonl
```

The platform CLI can call
`app.modules.detection.training.train_model(db, directory, synthetic=False, seed=42)`
inside its transaction. The function takes a pathlib Path, returns the new
ModelVersion and flushes without committing. Mount the artifact directory at the
same absolute path for training and inference. Keep it writable only by the
training process. The artifact digest is checked against the database, so
protect both stores.

Training uses only endpoints by default. The synthetic option selects simulators
and always yields a provisional model. Ingestion enforces the device kind for
every event. Training excludes windows with a medium-or-higher severity rule
finding linked to an alert unless marked false positive. The most recent 30%
of eligible samples calibrate the rank. A minimum of two windows is required.
Model activation retains prior rows and artifacts. Only subsequent window
closures use a new model.

The worker stores ten observed feature values per nonempty UTC quarter hour.
Scored windows store each observation as `{value, usual_low, usual_high}` for
the alert detail API. Unscored windows store plain numbers. Retraining reads
only the values. The worker uses UTC when the device has no offset. The model consumes log1p of failed
logons, new process paths, connections and new destination IP counts.
`app.modules.detection.ml_scorer.deviations(features, model_version)` returns
feature explanations ranked by absolute robust z. Each usual range is the
intersection of the training range and three robust scales around the median.
ML-only findings include the top three features. A rank is relative to the
calibration population and says nothing about attack probability.

## Offline protocol

Freeze the rules and weights before an independent author writes labelled
scenarios. Keep the baseline separate from validation and test. Supply one
JSON object per seed, host and 15-minute window. Include benign windows with
no rule hits. Use at least five independent seeds. Each record contains

- `seed` as an integer, `split` as `validation` or `test`, `host` as a stable host ID
  and `start` as an offset-aware ISO timestamp at a quarter-hour boundary.
- `episode` as a unique attack episode ID, or null for a benign window.
- `inputs` as an array of frozen RiskInput objects, one per matched rule.
  If none matched, include one input with null rule ID and severity, zero
  rule confidence and zero links. Supply the same window rank and model state
  on every input for a window.
- `latency` as an object with `rule`, `ml` and `hybrid` values in seconds since
  episode onset for each detected positive window. Only detections enter the
  latency distribution. This field may be omitted for benign windows.

Each system uses the maximum window score and its own validation threshold.
Ties are handled conservatively to keep validation FPR at or below 1%.
Held-out FPR can exceed that budget. The ML comparison uses a score threshold
without the operational persistence gate. A positive window counts once.
False alerts per host-day divide false positive windows by distinct observed
host and date pairs. PR-AUC uses average precision. Intervals are 95% bootstrap
intervals of the mean across seeds. The report includes episode misses,
first detection latency and counts of input band changes under individual
20% weight perturbations. Do not treat smoke-test data as benchmark results.
