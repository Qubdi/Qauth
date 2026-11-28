<!-- SPDX-License-Identifier: Apache-2.0 -->
## What and why


## How it was tested
- [ ] `scripts/test.sh` passes (ruff, mypy and pytest)
- [ ] A test covers the change

## Checklist
- [ ] A change to tokens, claims, events or errors covers both the redirect and the REST way, with docs
- [ ] A schema change has a migration
- [ ] New files carry the SPDX header
- [ ] A route or schema change has `docs/openapi.json` and the site pages regenerated (`make openapi`)
