<!-- One checkable outcome per PR. The boss/maintainer re-runs tests before merging. -->

## What this changes

<!-- One outcome, plain words. Link the issue / ledger task if any. -->

## How to verify

<!-- Exact command(s) a stranger can run from a clean clone, and the
     result you got. Paste real output; do not summarise it away. -->

```
$ 
```

## What this does not do

<!-- Honest limits of this change. -->

## Checklist

- [ ] Tests added/updated and passing (command + output above)
- [ ] No secrets, credentials, personal data, or real user data anywhere
      in this change; demo data is fake and labelled fake
- [ ] No hand-rolled cryptography; any new dependency is named here with
      its licence and why it is needed
- [ ] Docs/README claims match what the code and tests actually prove
      (no feature described as working before it passes tests)
- [ ] Hindi/Hinglish docs or messages updated, or noted as still needed
- [ ] Security-sensitive areas touched (auth/sessions/uploads/
      permissions/rate limits) are called out explicitly above, or
      "none" is stated
