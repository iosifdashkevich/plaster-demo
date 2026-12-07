# PLASTER PARTNERS backend

The intended zero-upfront-cost MVP is a serverless stack in Yandex Cloud:
- GitHub Pages: public site and responsive admin/partner interface.
- API Gateway: HTTPS API.
- Cloud Functions Node.js 22: authentication, validation, duplicate checks, audit logging.
- YDB Serverless in a Russian region: primary records and personal data.

The published Yandex Cloud free tier currently includes, per billing account and month, 100,000 API Gateway requests, 1,000,000 Cloud Functions invocations plus 10 GB×hour execution, and 1,000,000 YDB request units plus 1 GB of storage (with two automatic backup copies for the latest two days). These are allowances, not a hard spending cap: over-quota usage is billable. A billing account in ACTIVE or TRIAL_ACTIVE status is required before provisioning. No resources have been created and no real data is being accepted.

## iPhone-only workflow
All GitHub code changes can be made through the connected GitHub integration. Cloud account creation and the first authorization/billing confirmation cannot be performed from this chat without the owner's authenticated cloud session. The Yandex Cloud Console is accessible from iPhone Safari; once the owner creates the cloud and database, identifiers can be used to configure deployment. Never send passwords, private keys or service-account JSON in chat.

## Current frontend
Open the demo admin panel at:
https://iosifdashkevich.github.io/plaster-demo/admin.html

It is intentionally demo-only and uses browser localStorage. It is not connected to this schema. Keep real personal data out until API, authentication, permissions, backup and Russian-region storage are deployed and tested.

## Files
- `schema.yql`: initial YDB table schema.
- `api-contract.md`: endpoint and security contract.
- `../admin.html`: mobile-first demo UI.
