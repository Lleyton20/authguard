# Security Notes & Threat Model

AuthGuard exists to demonstrate a specific set of authentication defenses.
This document states what each control is for, and — just as important — what
it does not protect against.

## Assets being protected

- User credentials (passwords)
- Session material (access and refresh tokens)
- Account integrity (only the owner can authenticate)
- Availability of the auth endpoints themselves

## Threats and controls

### Credential stuffing & brute force
Attackers replay breached password lists (stuffing) or guess passwords
(brute force / spraying) against the login endpoint.

Controls:
- **Per-IP rate limit** (20 req/min) slows a single source.
- **Per-account rate limit** (10 req/min) slows distributed guessing against
  one account, where each source IP stays under its own limit.
- **Account lockout** after 5 consecutive failures (15 min) caps online
  guessing even below the rate limit. Failure counts reset on success, so an
  attacker can't keep a victim permanently locked by failing once in a while —
  and a legitimate user who finally remembers their password isn't punished
  for the attacker's attempts in between.
- **Argon2id hashing** makes the offline version of this attack (cracking a
  leaked database) expensive per guess.

Residual risk: distributed stuffing from many IPs against many accounts is
only slowed, not stopped. Real deployments add breached-password screening,
bot detection, and MFA.

### Token theft & replay
If a refresh token is stolen (XSS, logs, a compromised device), the attacker
can mint access tokens indefinitely — unless rotation is enforced.

Controls:
- **Rotation**: every refresh issues a new token and spends the old one, so a
  stolen token has a short useful life.
- **Reuse detection**: if a spent token is presented again, someone has a copy
  they shouldn't. The **entire token family is revoked**, forcing a fresh
  login for everyone — including the attacker.
- **Hashed storage**: only SHA-256 hashes of refresh tokens are in the DB, so
  reading the database yields nothing replayable.
- **Short-lived access tokens** (15 min) bound the damage of an access-token
  leak; they are stateless and cannot be individually revoked, by design.

Residual risk: an attacker who steals the *current* token and uses it before
the legitimate client does will look legitimate until the client's next
refresh triggers reuse detection.

### Session fixation
Because session material is only ever minted by the server at login/refresh
and is a high-entropy random value, there is no client-chosen session ID for
an attacker to fixate. Logout revokes the whole family server-side.

### User enumeration
Login returns the same `401 Invalid email or password` for unknown emails and
wrong passwords, and verifies against a dummy Argon2 hash when the account
doesn't exist, so neither the message nor the response time reveals whether
an email is registered.

## Known limitations (deliberate, for scope)

- **No MFA / TOTP** — the single biggest missing control for real deployments.
- **No email verification or password reset flow.**
- **Storage is SQLite and rate limits are in-memory** — single process only.
  Multi-instance deployments need a shared store (e.g., Postgres + Redis).
- **JWT signing uses HS256 with a shared secret** — fine for one service;
  multi-service verification would call for asymmetric keys (RS256/EdDSA).
- **No TLS in the app itself** — tokens travel in request bodies/headers and
  must be behind HTTPS in any real deployment.
- **The default `AUTHGUARD_SECRET_KEY` is a placeholder** and must be replaced
  via environment configuration outside local development.
- **Lockout is a blunt instrument**: an attacker who knows a victim's email
  can deliberately lock them out for 15 minutes at a time (a mild DoS tradeoff
  accepted here; CAPTCHA/step-up challenges are the usual mitigation).

## Audit log

Every auth event is appended to `audit.log` as a JSON line:
`register_success`, `register_failed`, `login_success`, `login_failed`,
`account_locked`, `login_blocked_locked`, `login_rate_limited`,
`token_refreshed`, `refresh_reuse_detected`, `refresh_failed`, `logout` —
each with timestamp, email, and client IP. In production this would ship to a
central log store/SIEM rather than a local file.
