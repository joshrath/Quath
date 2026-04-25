# Quath
Local-first biometric-gated secrets vault with encrypted local storage and short-lived web unlock sessions.

## Auth failure hardening
- Failed unlock attempts are persisted to a local state file (`.megavault_auth_failures.json`) with exponential backoff.
- At the lockout threshold (default `10`), unlock attempts move to locked state until reset.
- Lockout wipe behavior is scaffolded and disabled by default; it only runs when `MEGAVAULT_ENABLE_LOCKOUT_WIPE=true`.

## Session auto-lock
- Successful biometric unlock creates an HTTP-only session with a short max lifetime (`SESSION_TTL_SECONDS`, currently 60 seconds).
- Sessions also enforce inactivity auto-lock via `AUTO_LOCK_SECONDS` (default `300`), refreshed on authenticated vault interactions such as loading `/` and posting `/add`.
