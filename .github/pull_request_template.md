## Work package and task

WP-__ / T__ — <title>

## What changed

<!-- Files created or changed, one line each with why. -->

## Acceptance criteria → proof

| # | Criterion (from the work package) | Test(s) that prove it |
| --- | --- | --- |
| 1 | | |

**Needs lab verification:** <!-- criteria that can only be proven on the lab, or "none" -->

## Decisions I made

<!-- Anything the work package left open, and what you chose. "None" if none. -->

## Blocked

<!-- Anything in the spec that was wrong or impossible, with evidence. "None" if none. -->

## New dependencies

<!-- name==version — licence — why. "None" if none. -->

## QA gate

```
<paste the QA SUMMARY block from tools/qa/check.sh>
```

## Self-QA (docs/qa/QA_AUDIT.md §A)

- [ ] A1 `check.sh` passes; G7 ran (or reason given); nothing skipped/loosened without a reason
- [ ] A2 every acceptance criterion mapped to a test; lab-only items listed
- [ ] A3 no write calls, no credentials anywhere, fixtures sanitized by the tool, partial failures handled
- [ ] A4 only named files changed; no released migration edited; deps pinned; docs updated
