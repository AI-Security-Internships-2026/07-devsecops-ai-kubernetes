# Runtime escalation, first run — before the attribution fix

Kept as evidence of a defect, not as a result.

Error-tier "Create files below dev" alerts attributable to curl, perl and openssl were
captured and reached the engine (see `decisions/runtime-error-high.json`,
`runtime_alerts`), and **no finding moved**. The pre-registered prediction was 19.

Cause: the live pipeline gives the engine EPSS-enriched records carrying the package as
`package` (singular), and attribution read only `affected_packages` / `packages`. It found
no packages on any live finding, so runtime escalation could not fire in the live pipeline
under any Falco ruleset. Fixed in `src/triage/ssvc.py::_packages_of`.

Re-scoring this run's own recorded evidence offline — where the packages are read
correctly — escalates exactly the 19 predicted findings. The method was right; the live
pipeline could not exercise it. The run after the fix is in the parent directory.
