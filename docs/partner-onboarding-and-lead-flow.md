# PLASTER PARTNERS — Partner onboarding and lead workflow

## Product rule

All referrals are received and reviewed in PLASTER PARTNERS. Partners do not send leads directly to PLASTER employees, company Telegram, or company inboxes. The administrator reviews referrals and exports an approved batch to PLASTER as a spreadsheet.

The current public admin page is a prototype. This workflow becomes operational only after server-side authentication, database, consent capture, and secure storage are implemented.

## Roles

- Visitor: reads the program and submits a partner application.
- Applicant: waits for administrator review; cannot submit active referrals yet.
- Approved partner: receives a partner ID, referral URL, QR code, and personal dashboard.
- Administrator (owner): approves partners, reviews referrals, resolves duplicates, manages statuses and reward records, and exports approved referrals.
- PLASTER recipient: receives only the approved spreadsheet batch through a company-approved secure channel.

## Partner onboarding

1. Visitor clicks “Become a partner”.
2. Application asks for: full name, phone, city/region, professional category, optional company/business name, preferred contact channel, and a short description of their network.
3. Display program rules and privacy notice. Obtain a separate, affirmative personal-data consent where required; store consent version, timestamp, and submission evidence.
4. Application status is “Pending review”. No referral code is active yet.
5. Administrator reviews and sets “Approved”, “Need clarification”, or “Declined”.
6. On approval, create a unique partner ID (e.g. PT-000123), a random referral token, a referral URL, and QR code. Notify the partner by their chosen verified channel.
7. Partner accepts the current program terms electronically; store the terms version and acceptance timestamp. If terms change materially, request re-acceptance.

## Partner dashboard

Mobile-first, usable on iPhone:
- Referral link and QR with copy/share controls.
- “Recommend a client” button.
- Lead list with referral ID, date, service/city, status, and status history.
- No access to other partners' records.
- Contact information should be masked in the partner dashboard after submission; show only what is needed to recognize the referral.
- Partner's reward ledger: eligible base, approved rate, accrued amount, paid amount, and payout status. Do not display estimates as confirmed rewards.
- Help / program rules / contact support.
- Account state: pending, active, paused, rejected.

## Lead intake — preferred route

1. Partner shares their personal referral URL or QR with the prospective client.
2. The URL carries a non-guessable referral token. Attribution is captured server-side and cannot be changed by editing a form field.
3. Client fills out their own short form: name, phone, city, property type, requested service, approximate budget (optional), preferred contact time, and consent to be contacted and to transfer the request to PLASTER for the stated purpose.
4. The system records consent text/version, timestamp, source, and referral token.
5. Create a lead ID (e.g. PP-000123). Show a confirmation page to the client.
6. Partner sees a “Submitted / awaiting review” card, not the client's full contact details.

## Alternative assisted referral

If a partner submits a referral on behalf of a client, require the partner to confirm that the client has been informed and has provided permission for their contact details to be sent to PLASTER. Prefer sending the client a consent link before accepting contact details. Do not accept passport data, sensitive personal data, or unnecessary documents.

## Duplicate and attribution rules

- Normalize phone numbers server-side and compare using a keyed HMAC; do not use plain phone hashes as a security control.
- Check for an existing lead before accepting a new one.
- If the same client is already in the system, mark the new submission “Duplicate / under review”; do not automatically assign it to the new partner.
- Administrator resolves conflicts using recorded first submission, valid consent, existing customer relationship, and documented program terms.
- Freeze partner attribution after review unless the administrator records a reason and audit event.
- Referral token is unique, unguessable, and stored separately from public partner profile data.

## Lead status lifecycle

1. Submitted
2. Review
3. Accepted / assigned to partner
4. Ready for PLASTER
5. Exported to PLASTER (store batch ID and export date)
6. PLASTER contacted / in progress (manual update from company feedback)
7. Estimate / proposal
8. Contract signed
9. Payment received
10. Reward calculated
11. Reward approved
12. Reward paid

Terminal or exception states: duplicate, declined, client withdrew, invalid contact, no response, cancelled.

Only “Ready for PLASTER” referrals with a recorded valid consent and no unresolved duplicate may enter an export batch.

## Spreadsheet handoff to PLASTER

Administrator selects approved referrals and downloads XLSX or CSV. Each export is a batch with a unique batch ID and timestamp. Recommended columns:

- Batch ID
- Lead ID
- Referral date
- Partner ID (or partner display name, if agreed with PLASTER)
- Client name
- Client phone
- City
- Property type
- Requested service
- Approximate budget
- Client preferred contact time
- Consent recorded (Yes/No)
- Consent timestamp / consent record ID
- Lead notes (no sensitive data)
- PLASTER processing status

Do not include partner payout rate, internal risk notes, authentication data, referral secret, or other partners' information in the company spreadsheet. Export only the minimum fields PLASTER needs to contact the client.

After export, mark each row “Exported”, record the batch ID, and prevent accidental re-export unless an administrator explicitly selects “Export again” and enters a reason. Use a secure company-approved delivery channel; avoid public links or open shared spreadsheets.

## Partner reward policy

Before launch, PLASTER must approve in writing:
- commission rate or tier;
- what amount it is calculated from (signed contract value, actually received payment, or another defined base);
- attribution window and duplicate rules;
- milestone schedule (e.g. after client payment milestones);
- payment deadline and required payout details;
- treatment of cancellations, refunds, and contract changes.

Do not advertise guaranteed income or show a reward as payable before the relevant contract/payment conditions are met. Keep estimated, accrued, approved, and paid amounts separate.

## Administrator controls

- Approve, pause, or deactivate partner accounts.
- Review/accept/reject leads and resolve duplicates.
- Record every status change and manual attribution change in an append-only audit log.
- Export selected leads; view batch history; prevent accidental duplicate export.
- Update contract/payment milestones and approve rewards.
- Handle client withdrawal/consent revocation and partner requests.
- Restrict administrator access with server-side authentication and role checks.

## Privacy and security release gate

Before accepting real data:
- Confirm the data controller/operator, purpose, legal basis, privacy notice, consent wording, retention period, and deletion/withdrawal process with Russian counsel.
- Ensure consent explicitly covers the intended transfer/contact by PLASTER; partner's checkbox alone is not the client's consent.
- Configure appropriate Russian data localization and hosting for Russian citizens' personal data, access control, encryption, backups, audit logging, and incident response.
- Complete applicable operator notification and internal documentation requirements.
- Never store real leads in browser localStorage or in a public static-site admin page.

## Build phases

1. Prototype: UI and fictitious records only.
2. Partner registration + administrator approval + server authentication.
3. Client referral form + referral token + consent evidence + duplicate checks.
4. Admin lead review + spreadsheet export + batch audit.
5. Partner status dashboard + company feedback.
6. Contract/payment ledger + reward approval and payout tracking.
