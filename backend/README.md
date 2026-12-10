# AfriVault backend (secure v1)

This backend is a separate deployment from GitHub Pages. It uses Flask, SQLite and Paystack.

## Environment variables

Required:
- PAYSTACK_SECRET_KEY: Paystack test secret for staging, live secret only after acceptance testing.
- PAYSTACK_WEBHOOK_SECRET: recommended Paystack webhook signing secret (`whsec_...`). The backend supports the timestamped `Paystack-Signature` header and legacy `X-Paystack-Signature` fallback.
- FLASK_SECRET_KEY: random 32+ byte secret.
- ADMIN_API_TOKEN: random admin-only token for vendor/product provisioning.
- BASE_URL: public HTTPS backend URL, no trailing slash.
- COOKIE_SECURE=true in HTTPS production.

Optional:
- DATABASE_PATH (default backend/afrivault.sqlite3)
- DOWNLOAD_DIR (default backend/private_downloads)
- PLATFORM_COMMISSION_PERCENT=20 (percentage retained by AfriVault; Paystack's subaccount percentage_charge is the platform share)
- DOWNLOAD_TOKEN_TTL_HOURS=72
- MAX_DOWNLOADS=3

## Local run
```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export PAYSTACK_SECRET_KEY=sk_test_...
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export ADMIN_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export BASE_URL=http://127.0.0.1:8000
export COOKIE_SECURE=false
python app.py
```

## Admin-provision a vendor
First get the bank's code from Paystack's bank list endpoint. Resolve and confirm the account name before creating the subaccount:
```sh
curl -X POST "$BASE_URL/api/vendors" -H "Authorization: unused" -H "X-Admin-Token: $ADMIN_API_TOKEN" -H "Content-Type: application/json" -d '{"business_name":"Vendor Ltd","email":"seller@example.com","bank_code":"058","account_number":"0123456789","confirmed_account_name":"VENDOR LTD"}'
```
The API creates a Paystack subaccount and stores its code. Keep account details private. Never collect or commit secret keys.

## Add a product
Put a non-empty ZIP into the private download directory, then call:
```sh
curl -X POST "$BASE_URL/api/products" -H "X-Admin-Token: $ADMIN_API_TOKEN" -H "Content-Type: application/json" -d '{"vendor_id":1,"title":"Example kit","description":"Description","price_ngn":50000,"filename":"example.zip"}'
```
The product is not exposed until its archive exists and is non-empty.

## Paystack
- Checkout initializes a transaction with the vendor subaccount. The configured percentage is AfriVault's platform share.
- The callback verifies reference, success status, exact kobo amount and NGN currency directly with Paystack.
- Webhooks validate the timestamped `Paystack-Signature` over timestamp + exact raw body (300-second replay window), with legacy HMAC-SHA512 `X-Paystack-Signature` fallback. Events are idempotent by event/reference.
- Configure Paystack's webhook URL as `https://YOUR_BACKEND_HOST/webhook/paystack`.

## Security notes
- Downloads are stored outside the public web root. Tokens are SHA-256 hashed in SQLite, expire after 72 hours by default, and allow at most three downloads.
- CSRF protection applies to browser forms. Admin provisioning endpoints require a separate admin token.
- Rate limiting is SQLite-backed and suitable only for a single-instance deployment. Use Redis/shared rate limiting before scaling horizontally.
- SQLite is appropriate for a low-volume first release on persistent storage. Configure persistent disk storage on the host and backups.
- Run behind HTTPS. Do not deploy the SQLite database or product archives to GitHub.
- This is a staging foundation, not a security certification. Add vendor login/ownership workflows, email delivery, refund/revocation handling, monitoring and restore-tested backups before public scale.
