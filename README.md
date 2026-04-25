# Quath
Local-first biometric-gated secrets vault with encrypted local storage and short-lived web unlock sessions.

## Auth failure hardening
- Failed unlock attempts are persisted to a local state file (`.megavault_auth_failures.json`) with exponential backoff.
- At the lockout threshold (default `10`), unlock attempts move to locked state until reset.
- Lockout wipe behavior is scaffolded and disabled by default; it only runs when `MEGAVAULT_ENABLE_LOCKOUT_WIPE=true`.
- Auth attempt events are written to an encrypted, tamper-evident local audit log (`.megavault_auth_audit.log`) without storing secret values or biometric payloads.

## Session auto-lock
- Successful biometric unlock creates an HTTP-only session with a short max lifetime (`MEGAVAULT_SESSION_TTL_SECONDS`, default `60`).
- Sessions also enforce inactivity auto-lock via `MEGAVAULT_AUTO_LOCK_SECONDS` (default `300`), refreshed on authenticated vault interactions such as loading `/` and posting `/add`.

## Security environment variables
- `MEGAVAULT_SESSION_TTL_SECONDS` (default `60`): absolute authenticated session lifetime.
- `MEGAVAULT_AUTO_LOCK_SECONDS` (default `300`): inactivity timeout before forced re-auth.
- `MEGAVAULT_AUTH_FAILURE_STATE_FILE` (default `.megavault_auth_failures.json`): auth failure policy state path.
- `MEGAVAULT_AUTH_LOCKOUT_THRESHOLD` (default `10`): failed-attempt threshold that triggers lockout.
- `MEGAVAULT_AUTH_BACKOFF_BASE_SECONDS` (default `1`): exponential backoff base delay.
- `MEGAVAULT_AUTH_BACKOFF_MAX_SECONDS` (default `300`): exponential backoff cap.
- `MEGAVAULT_ENABLE_LOCKOUT_WIPE` (default `false`): enables lockout wipe hook scaffold.
- `MEGAVAULT_AUDIT_LOG_PATH` (default `.megavault_auth_audit.log`): encrypted auth-attempt audit log file.
