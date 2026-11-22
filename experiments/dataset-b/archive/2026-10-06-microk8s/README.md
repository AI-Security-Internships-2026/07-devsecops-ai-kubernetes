# Dataset B, October 2026 run — superseded

The Dataset B results reported in the manuscript draft up to November 2026: seven
scenarios scored against a live MicroK8s cluster, scored on 2026-10-06, with the
escalation-bound sweep beside them.

**Kept for the record, not for citation.** It is superseded by the November re-run in
`experiments/dataset-b/`, for three reasons, each of which affects how these numbers can
be read:

1. **The inputs were never committed.** `decisions/` was gitignored as "regenerable", so
   `results.json` here cannot be audited against the scans it was scored from, and cannot
   be re-scored.
2. **The bound sweep had no committed generator.** The four `bound-sweep/` files were
   produced by an unrecorded run and cannot be rebuilt from the repository.
3. **The runtime results cannot be verified.** The live Falco capture path was later found
   to return nothing under the Kubernetes client in use on the evaluation host — it read
   `str()` of a bytes object, so each log arrived as one unparseable line. If this run hit
   the same defect, `runtime-attributable` (0 of 540) and `runtime-unattributable`
   (560 of 560 unchanged) were produced with **no runtime evidence reaching the engine**,
   and the second would not show that unattributable evidence is declined. Whether it did
   cannot be determined, because the decision files that would show it were not kept.

The November run fixes all three: decision files committed and recording the context and
alerts the engine used, the bound sweep regenerated from them by
`python scripts/build_dataset_b.py bound-sweep`, and the capture path repaired and tested.
