# Realot Inbox (your own feedback server)

One Cloudflare Worker that replaces the old Replit feedback server.

* **Public** (no password, so players can still report bugs): `POST /api/feedback`, `GET /api/developer-messages`
* **Private developer website** (open the Worker address in a browser): needs your secret password.
  Everything is sent with `X-Robots-Tag: noindex` plus a `noindex` meta tag, so Google won't list it.
* Wrong password 5 times = locked out for 15 minutes. Sessions last 12 hours. Changing the password signs everyone out.

## Setup, all in the Cloudflare dashboard (no terminal)

1. **Workers & Pages → Create → Worker.** Name it `realot-inbox` (your hub is already pointed at
   `https://realot-inbox.anyamethan6.workers.dev`). Deploy, then **Edit code**, delete everything, paste all of `src/index.js`, **Deploy**.
2. **Storage & Databases → D1 → Create database**, name `realot-inbox`. (No tables to make; the Worker does it.)
3. **Storage & Databases → KV → Create namespace**, name `realot-inbox-media`.
4. Back in your Worker: **Settings → Bindings → Add**
   * D1 database, variable name **`DB`** (exactly) → pick `realot-inbox`
   * KV namespace, variable name **`MEDIA`** (exactly) → pick `realot-inbox-media`
5. **Settings → Variables and Secrets → Add**
   * Type **Secret**, name **`ADMIN_PASSWORD`**, value: a long phrase (12+ characters). This is the password for the site.
   * Type **Text**, name **`ALLOWED_ORIGINS`**, value: the addresses your hub lives on, e.g.
     `https://realot.studio,https://www.realot.studio,https://*.pages.dev`
   Deploy again if it asks.
6. Open the Worker address. You should see "Private area". Sign in. A yellow bar at the top lists anything still missing.
7. Upload the updated engine/hub to your site (its `js/data/hub-config.js` already points at the Worker).

If the report page says the server doesn't accept reports from this website, the site's address is missing from `ALLOWED_ORIGINS`.

Attachments: images up to 10 MB, videos up to 25 MB (Cloudflare KV limit). Resolved reports can be deleted in bulk from the API (`/admin/api/purge`) or one by one in the site.

## Tests
`npm test` (Node 22+). `test/browser-e2e.manual.mjs` is a manual browser check, not part of `npm test`.
