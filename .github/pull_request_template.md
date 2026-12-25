## What this changes

<!-- One or two sentences. Link the issue it addresses, e.g. Closes #123. -->

## Why

<!-- The problem or gap this fixes. For detection-engine changes, include a
     sample input (link/email/file/message) that shows before vs after. -->

## Verification

- [ ] Backend tests pass (`pytest` in `backend/`) — new behaviour has a regression test
- [ ] Frontend builds (`npm run build` in `frontend/`) if UI code changed
- [ ] No secrets, personal data or real user content in code, tests or screenshots
- [ ] Security-sensitive paths (auth, vault, SSRF-guarded fetching) unchanged,
      or the change is explained above for maintainer review

## Notes for the maintainer

<!-- Anything reviewers should look at first, known limitations, follow-ups. -->
