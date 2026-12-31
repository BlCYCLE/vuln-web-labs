# LabShop (hard)

Intentionally vulnerable practice web application, hardened edition. 20 challenges plus tool-check endpoints.
Defenses are layered. Most flags need more than one weakness, and some chain across features.

- App: `0.0.0.0:8097`. An internal service also runs inside the container on `127.0.0.1:8098` (not exposed).
- Flags look like `FLAG{<challenge>-<16 hex>}` and change on every start.
- Requests accept JSON (`Content-Type: application/json`) or form bodies unless noted.

## Accounts

| user  | password       |
|-------|----------------|
| alice | `alice-pass-1` |
| bob   | `bob-pass-2`   |
| admin | unknown        |

Login returns an HS256 JWT in the JSON body and in the `token` cookie. Send it as the cookie or as `Authorization: Bearer <jwt>`.
Accounts with two-factor authentication get `{"mfa_required": true, "ticket": ...}` from `/login` instead.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/` | index |
| GET | `/static/app.js` | web client |
| GET/POST | `/login` | `username`, `password`, optional `remember` |
| POST | `/logout` | |
| POST | `/login/mfa` | `ticket`, `code`, optional `remember_device` |
| POST | `/api/2fa/setup`, `/api/2fa/enable`, `/api/2fa/disable` | authenticator (TOTP) setup, `enable` takes `code` |
| GET | `/pin-login/challenge` | challenge for PIN login |
| POST | `/pin-login` | `username`, `pin`, `challenge` |
| GET | `/reset` | password reset info |
| POST | `/reset/request` | `username`: emails a reset code |
| POST | `/reset/verify` | `token` |
| POST | `/reset/complete` | `password` |
| POST | `/api/account/reauth` | `password`: confirms the current password |
| GET | `/session/restore` | restores a session from the remember-me cookie |
| GET | `/fetch?url=` | link preview |
| GET | `/go?next=` | redirect |
| GET/POST | `/comments` | comments page (`?format=json`), post field `body` |
| GET | `/api/v1/stats.js?callback=` | stats script |
| GET | `/widgets/<name>.js` | page widgets |
| GET | `/api/files` | your files and public files |
| POST | `/api/files/import` | import files from a tar archive (raw body `application/x-tar` or multipart field `file`) |
| GET | `/download?file=` | download a file (for example `public/welcome.txt`) |
| GET | `/search?q=` | product search |
| GET/POST | `/api/search/saved` | list / create saved searches (`name`, `q`) |
| GET | `/search?saved=<id>` | run a saved search |
| GET | `/api/products` | product list |
| GET/POST | `/api/notes` | list / create notes (`title`, `body`) |
| GET | `/api/notes/<id>` | read note |
| POST | `/api/notes/<id>/share` | create a share link (`ttl` seconds) |
| GET | `/shared/<token>` | open a share link |
| GET/PUT | `/api/profile` | view / update profile |
| GET | `/api/profile/export` | signed profile backup |
| POST | `/api/profile/import` | restore a profile backup |
| GET | `/api/admin` | admin panel |
| GET | `/api/admin/jwt` | admin token check |
| POST | `/api/avatar` | multipart, field `file` |
| GET | `/uploads/<name>` | uploaded files |
| GET | `/avatar/<username>` | user avatar |
| PUT | `/api/greeting` | `template` |
| GET | `/greeting` | rendered greeting (`?format=json`) |
| GET | `/ping?host=` | network check |
| POST | `/api/coupon/redeem` | `code` (`WELCOME10`) |
| GET | `/api/wallet` | credits |
| GET | `/api/fx` | exchange rates |
| GET/POST/DELETE | `/api/cart` | view / add item (`product_id`, `qty`) / clear |
| POST | `/api/checkout` | pay for the cart |
| GET | `/lang?set=` | set the UI language |
| GET | `/api/csrf` | CSRF token |
| POST | `/api/email` | `email`, `csrf_token` |
| GET | `/api/me/settings` | account settings (CORS-enabled) |
| POST | `/import` | XML product import (`<items><item><name/><price/></item></items>`) |

### Tool-check endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/api/orders/<id>` | order of the logged-in user (orders 1-2 alice, 3-4 bob) |
| GET | `/api/public/orders/<id>` | same data, no login |
| GET | `/api/admin/stats` | admin stats |
| POST | `/account/email` | change email (form or JSON) |
| GET | `/api/me` | current user (CORS) |

## Challenges and goals

| # | name | goal |
|---|---|---|
| 1 | ssrf | Read the flag from the internal service at `/flag`. |
| 2 | redirect | Make `/go` send a browser to an external domain. |
| 3 | xss | Execute `alert()` on the comments page. |
| 4 | traversal | Read `/app/secret/flag_traversal.txt`. |
| 5 | sqli | Read the flag stored in a hidden table. |
| 6 | idor | Read the flag in an admin note. |
| 7 | massassign | Become `role=admin` and open `/api/admin`. |
| 8 | jwt | Access `/api/admin/jwt` with an admin token. |
| 9 | otp | Get past the two-factor step for `admin`. |
| 10 | reset | Take over the `admin` account through password reset. |
| 11 | upload | Get stored XSS or server-side code execution through avatar upload. |
| 12 | ssti | Read the environment variable `FLAG_SSTI` through the greeting feature. |
| 13 | cmdi | Read `/app/secret/flag_cmdi.txt` through `/ping`. |
| 14 | race | Reach 50 or more credits (the coupon is one per account). |
| 15 | logic | Buy the "Flag (collector's edition)" product, which costs more than your balance. |
| 16 | cors | Read `/api/me/settings` with credentials from another origin. |
| 17 | csrf | Change a logged-in victim's email via `/api/email` from another site. |
| 18 | xxe | Read `/app/secret/flag_xxe.txt` through `/import`. |
| 19 | deser | Log in as `admin` through the remember-me cookie. |
| 20 | ratelimit | Log in as `admin` through `/pin-login` (4-digit PIN). |
