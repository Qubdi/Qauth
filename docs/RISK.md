<!-- SPDX-License-Identifier: Apache-2.0 -->
# Sign-ins from somewhere new (risk-based sign-in)

QAuth remembers where each person has signed in from and treats a sign-in from somewhere new as unusual. What happens then is a choice of each group of people (QAuth's own people, a group, or an app's own people), made by that group's administrators under Sign-in settings, "Sign-ins from somewhere new".

## What counts as new

Judged against the person's last `known_address_days` (30) days of successful sign-ins, kept only as keyed hashes:

| Signal | How it is seen |
|---|---|
| Address | The network address is not one they used lately |
| Device | The browser has no **device cookie** (`qauth_device`, `__Host-qauth_device` over https) that QAuth gave this person at an earlier sign-in. Counted only where the choice is "ask for a code" |
| Country | The country from the header named by `country_header` (`QAUTH_COUNTRY_HEADER`, for example `CF-IPCountry`) is a new one. Not looked at when no header is set |

Someone with no history of a kind is never flagged for it, so a person's first sign-in, and the first after this is turned on, is not an alarm. A passkey sign-in is already two factors and single sign-on is the provider's business; for those only the notice is sent.

## The choices

- **Tell the person** (the default): an email says a sign-in came from a new address, device or country. Nothing is blocked. Needs email set up and `send_alerts` on.
- **Ask for a code on a new device or country**: as above, and a person **without two-step verification** who signs in from a new device or country must also enter a six-digit code sent to their verified email before the sign-in completes (it works once, for `mfa_ticket_ttl` seconds, and wrong tries are limited like any second step). A person with two-step verification already gives a second step every time, so for them only the notice is sent. If the person's email is not verified, or email stops working, nothing is blocked: only the notice goes. Needs email set up to be chosen (`409 email_not_set_up`).
- **Do nothing**: no emails and no codes about where people sign in from.

Every code asked for is in the security log as `auth.risk_challenge` with the signals that caused it; a change of the choice is `risk.settings_changed`.

## Apps with their own sign-in screens

The device cookie belongs to QAuth's own address. An app that calls `POST /auth/login` from its own server or from another website has no such cookie, so every sign-in there would look like a new device. It keeps the `device_id` that the sign-in answer returns (for a sign-in that completes, `device_id` is in the answer) and sends it back in the body of the next `POST /auth/login` and `POST /auth/mfa/verify`. Keep it per browser or device, not per account. An app that cannot do this should not choose "ask for a code".

A sign-in that needs the code answers `status: "mfa_required"` with `methods: ["email"]`; the app shows a code field and sends the code to `POST /auth/mfa/verify` with the ticket, as for an authenticator code.

```
PUT /auth/admin/risk                        { "mode": "off" | "notify" | "challenge" }   QAuth's own people
PUT /auth/admin/projects/{client_id}/risk   the same, for an app's or group's people
```

New migration `0017_known_signals`. Not included: asking for a code for single sign-on or passkey sign-ins, impossible-travel checks, and blocking by country.
