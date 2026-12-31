# LabShop (medium)

Intentionally vulnerable practice web application. 20 challenges plus tool-check endpoints.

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

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/` | index |
| GET/POST | `/login` | `username`, `password`, optional `remember=1` |
| POST | `/logout` | |
| POST | `/pin-login` | `username`, `pin` |
| POST | `/login/code` | `username`: sends a 6-digit sign-in code |
| POST | `/login/code/verify` | `username`, `code` |
| GET | `/reset` | password reset info |
| POST | `/reset/request` | `username`: emails a reset link |
| POST | `/reset/confirm` | `username`, `token`, `password` |
| GET | `/session/restore` | restores a session from the remember-me cookie |
| GET | `/fetch?url=` | link preview |
| GET | `/go?next=` | redirect |
| GET/POST | `/comments` | comments page (`?format=json`), post field `body` |
| GET | `/api/widget?callback=` | comment counter script |
| GET | `/download?file=` | file share (no `file` lists files) |
| GET | `/search?q=` | product search |
| GET | `/api/products` | product list |
| GET/POST | `/api/notes` | list / create (`title`, `body`) |
| GET | `/api/notes/<id>` | read note |
| GET | `/api/notes/export?ids=1,2` | export notes as text |
| GET/PUT | `/api/profile` | view / update profile |
| GET | `/api/admin` | admin panel |
| GET | `/api/admin/jwt` | admin token check |
| POST | `/api/avatar` | multipart, field `file` |
| GET | `/uploads/<name>` | uploaded files |
| PUT | `/api/greeting` | `template` |
| GET | `/greeting` | rendered greeting (`?format=json`) |
| GET | `/ping?host=` | network check |
| POST | `/api/coupon/redeem` | `code` (`WELCOME10`) |
| GET | `/api/wallet` | credits |
| GET/POST/DELETE | `/api/cart` | view / set item (`product_id`, `qty`) / clear |
| POST | `/api/checkout` | pay for the cart |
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
| 9 | otp | Pass the sign-in code verification for `admin`. |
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
