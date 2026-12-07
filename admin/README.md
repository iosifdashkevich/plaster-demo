# PLASTER PARTNERS — Admin prototype

## Current state
- Mobile-first admin UI optimized for iPhone 11 Safari (CSS viewport 414 × 896).
- Demo-only records; status changes and added demo entries are stored in this browser's localStorage.
- Search, status filter, CSV export, partner list, deal calculations, and local demo activity history.
- Installable web app metadata and a small service worker for offline shell loading.

## Important
This is a front-end prototype, not a production CRM. Do not enter real names, phone numbers, addresses, passport data, or other personal data. GitHub Pages serves static files publicly; localStorage is not a shared database and does not provide authentication, access control, backups, or audit integrity.

## Add to Home Screen on iPhone 11
1. Open https://iosifdashkevich.github.io/plaster-demo/admin/ in Safari.
2. Tap Share.
3. Choose Add to Home Screen.
4. Launch PLASTER PARTNERS from the new home-screen icon.

## Production prerequisites
Before collecting real partner/client information, implement and test:
- private backend and database with appropriate Russian data localization for Russian citizens' personal data;
- administrator authentication, secure sessions, role-based access, and server-side authorization;
- partner accounts with access limited to their own referrals;
- server-side unique lead registration and duplicate review;
- immutable audit trail, backups, retention/deletion rules, and consent logging;
- secure handoff/export to PLASTER only after administrator approval;
- verified partner reward terms and calculation basis.

The existing Supabase projects connected to the account are in the EU and are not used by this prototype. Do not connect real Russian client data to them without a proper legal and infrastructure review.
