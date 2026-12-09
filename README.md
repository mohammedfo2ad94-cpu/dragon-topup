# DRAGON TOPUP

A responsive manual digital top-up storefront with a protected admin area.

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env` and set strong values.
3. Run `npm install` then `npm start`.
4. Visit `http://localhost:3000` and `/admin.html`.

## Railway deployment
- Deploy this repository using the Dockerfile.
- Add a persistent volume mounted at `/app/data`.
- Set `DB_FILE=/app/data/dragon-topup.sqlite`.
- Set `SESSION_SECRET` to a random secret of 32+ characters.
- Set `ADMIN_USERNAME` and `ADMIN_PASSWORD` before the first boot.
- Railway supplies `PORT`; do not hardcode it.
- Health check path: `/health`.

## Important before public launch
- Add only real products, package prices, and currencies through `/admin.html`.
- Set up a real customer support WhatsApp contact in the storefront before launch.
- Configure a payment method and publish clear refund/fulfillment policies before accepting paid orders.
- This version records orders for manual fulfillment; it does not process payments or connect to supplier APIs.
- Never request customer passwords. Collect only the UID/player ID and details needed by the selected service.
- Use HTTPS and keep credentials private. Do not commit `.env`.
