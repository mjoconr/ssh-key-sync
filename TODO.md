# TODO

## Expired enrolment requests still display as `pending`

Observed 2026-12-13 on `admin`: request `26CXTFF0` for `swarm.pineview.net`
expired at 20:33:43 UTC, but `enrollment list` kept printing
`status=pending` because the stored status is not recomputed against
`expires_at`. It is refused by `approve`, so it is dead, not actionable — but
sec-ops read it as "waiting for Mike to approve" and the operator was asked
for an approval that did not exist.

Rows are only purged after `EXPIRED_ENROLLMENT_RETENTION` (3600 s), so an
expired request is visible as `pending` for up to an hour.

Fix when next touching the TUI or `enrollment`:

- derive a display status from `expires_at` against now, the way
  `TokenRecord::check_in` already derives `stale`/`expired` for tokens;
- render `expired` in `enrollment list`, `enrollment show` and the TUI, and do
  not count expired rows in the header's `pending` number;
- test: an expired pending row renders `expired`, and `approve` still refuses it.

Not urgent: `approve` already fails closed. This is a visibility defect, the
same class as the conflict/duplicate work in v0.7.2.
