# Captive Portal pages

Copy a single-file HTML page to `/recon/portals/` on the SD card. The file name
must end in `.html`, use letters, numbers, dots, underscores, or hyphens, and be
at most 96 bytes long. The page picker lists up to 16 pages of at most 64 KiB.

Select the page, enter an SSID of 1–32 bytes, and start the AP. Stop the portal
before changing the page or SSID. **Configure** on the stopped screen rescans the
SD directory.

Custom pages replace the built-in landing page. URL-encoded forms can use
`method="post"` with a same-origin action such as `/submit`. Forms that use GET,
including those without a `method`, are also recorded when their action is
`/get`. Prefer POST: GET puts submitted values in the URL.
Query parameters in a POST action are ignored. The device accepts up to 16 fields
per submission, with names up to 64 bytes, values up to 256 bytes, and a total
encoded body or query up to 16 KiB. It writes one CSV row per field to
`/recon/captive_portal_custom.csv`, including the SSID, page name, and a
submission ID. A `complete` row with the same ID marks the end of each saved
submission; rows without one may be from an interrupted write. The built-in
demo form continues to use `/recon/captive_portal_demo.csv`. Both logs store
values in plaintext; use synthetic values for testing.

A saved custom submission opens a light thank-you page with “You're all set. You
can close this page.” The reader's count covers the current activity session and
resets when you leave and reopen Captive Portal; CSV rows remain on SD.

Keep CSS inline and images embedded as data URLs. The custom page response
blocks scripts and external resources, and forms can submit only to this AP.
