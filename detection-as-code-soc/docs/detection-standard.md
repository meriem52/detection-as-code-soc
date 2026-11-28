# Detection standard

Every rule in `detections/sigma/` must have:
- unique UUID, title, description, author, date, status
- ATT&CK tactic tag and technique tag (`attack.tXXXX[.XXX]`)
- at least one documented false positive
- a severity level
- a test: a row in `purple-team/tests.yml` or a documented manual test

Lifecycle: `experimental` -> `test` -> `stable`. Any change goes through a pull request;
CI must pass (pytest + sigma check + conversion).

Tuning: record every false positive and the change made in `docs/lessons-learned.md`.
