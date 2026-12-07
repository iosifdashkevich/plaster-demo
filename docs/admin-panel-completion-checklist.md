# PLASTER PARTNERS — Admin panel completion backlog

This is an active unfinished worklist. The current `admin.html` is a public static prototype with fictitious records in browser localStorage. It is not a private CRM and must not receive real personal data.

## P0 — Admin flow before production

- [ ] Server-side administrator authentication; no client-side or hardcoded password.
- [ ] Review queue for partner applications: approve, request clarification, decline, pause/reactivate partner.
- [ ] Partner profile: partner ID, verified contact, category, agreement version and acceptance.
- [ ] Lead review queue: accept, reject, mark duplicate, resolve attribution conflict with reason.
- [ ] Server-side unique lead check and immutable partner attribution after review (admin override audited).
- [ ] Lead status history persisted server-side, not only in JavaScript memory.
- [ ] Export-to-PLASTER batch workflow: select approved leads, create batch ID, download XLSX/CSV, record exported lead IDs and timestamp.
- [ ] Prevent accidental duplicate export; allow explicit re-export with reason.
- [ ] Lead detail screen with consent record, source/referral token and audit history.
- [ ] Partner data isolation and admin role checks on every API endpoint.

## P1 — Operations and reconciliation

- [ ] Company feedback fields: contacted, estimate, contract, paid amount/date.
- [ ] Reward ledger: estimated, accrued, approved, paid; configurable approved rate and basis.
- [ ] Partner notifications for status changes, without exposing internal notes or other partners.
- [ ] Admin search/filter by partner, status, date, city, batch, duplicate flag.
- [ ] Audit log export and backup/restore procedure.
- [ ] Data retention and deletion/withdrawal workflow.

## P2 — UX and quality

- [ ] Mobile detail drawer/modal for lead and partner records.
- [ ] Empty/loading/error states and safe network retry.
- [ ] Accessible labels, keyboard focus, clear status colors and confirmation before destructive actions.
- [ ] Test iPhone Safari viewport, add-to-home-screen behavior and CSV/XLSX download.
- [ ] Automated tests for attribution, duplicates, export, permissions and reward calculation.

## Release gate

Do not switch the “Test mode” label off or accept real leads until P0 is complete, privacy and consent requirements are reviewed, and production hosting/authentication are verified.
