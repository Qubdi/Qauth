# QAuth plan

Planned features, in the order I'd do them. They come from gaps seen while building the pool work.

## Do next

### 1. Audit view for each pool's own admins (small) — done
Audit rows are tagged per pool now, but a pool admin only sees events about their app. Add a "pool activity" page (sign-ins, failures, lockouts, role changes) so they get what QAuth admins have for their own people.

### 2. Key rotation in the UI, automatic and per pool (small to medium) — done
Rotation is a CLI command today (`qauth rotate-keys`). Add scheduled rotation (for example every 90 days) with a visible "last rotated" date, so a manual chore that is easy to forget goes away.

## Close the known gaps

### 3. Single sign-on per group (large) — done
Let a group or app connect its own identity provider, such as a company's Google or Entra login. This is the biggest gap for any customer-facing use, because today SSO works for QAuth's own people only.

### 4. Optional self-sign-up per group (small to medium) — done
An opt-in "anyone with a company email domain can join" setting for one group. The mechanism already exists for QAuth's own pool.

## Worth having later

### 5. User lifecycle events to apps — done
Notify an app when a person is created, disabled or deleted. This matters most if an app keeps its own roles keyed on `sub`, because it needs to know when to clean up.

### 6. Bulk invite or CSV import
Bulk invite or CSV import into a pool, and optionally SCIM provisioning from company directories.

### 7. Passwordless sign-in with passkeys — done
Passkeys are already supported as a second factor. Using them as the main login is a natural next step.

### 8. Operations — done
- A Prometheus metrics endpoint.
- Audit retention set per pool.
