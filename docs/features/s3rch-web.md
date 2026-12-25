# Static s3r.ch sign-in

The public client `s3rch-web` uses authorization code with S256 PKCE.
The browser returns to its current page on https://s3r.ch, https://www.s3r.ch
or https://test.s3r.ch. The realm imports and reconciles those three exact
web origins and seven redirect paths on each origin.

- `/`
- `/contacts`
- `/feed`
- `/feed/squad`
- `/forum`
- `/identity/devices`
- `/media`

The Workers Assets SPA fallback in [the static build](https://github.com/FyberLabs/s3r.ch/pull/931)
does not declare path normalization. Use the canonical pages before starting
sign-in. A path such as `/feed/` fails exact matching. Local development
requires a separate local realm. The shared client has no loopback redirects.

The production bootstrap accepts a production page or a list of production
pages from the [operator catalog](https://github.com/FyberLabs/infra/pull/5286).
It derives origins from that selection and leaves login disabled.
See [the delivery order](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md)
and [the API index](https://github.com/hyperme-sh/spanopticon/issues/245).
