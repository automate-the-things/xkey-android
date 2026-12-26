# Store listing graphics

> **Status: REFERENCE** · Scope: the store listing graphics in this folder · Last verified: 2026-12-22
> The graphics the Play Console asks for on the main store listing, and the
> state of each draft in this folder.

| Asset | Play's requirement | File | State |
|---|---|---|---|
| App icon | 512×512 PNG, 32-bit with alpha, up to 1 MB; Play applies the rounded mask and shadow | `icon-512.png` | draft: the launcher icon (`app/src/main/res/drawable/ic_launcher_foreground.xml` on its background) |
| Feature graphic | 1024×500 JPEG or 24-bit PNG (no alpha), up to 15 MB | `feature-1024x500.png` | draft: icon, app name and tagline on the app's gradient |
| Phone screenshots | 2 to 8, JPEG or 24-bit PNG, each side 320 to 3840 px, the long side at most twice the short; 1080×1920 or larger recommended | `phone-1-oath-codes.png`, `phone-2-oath-details.png` | draft: the OATH codes list and one credential's details, 1080×1920 |

Rules for the drafts:

- Screenshots show the app as built, with sample data only: example names
  (`example.com`, `example.org`), documentation IP addresses (192.0.2.0/24)
  and no real keys, accounts or devices.
- No device frames, no "free"/"best"/ranking text and no Google Play badge in
  the feature graphic or screenshots (Play's metadata policy).
- The drafts are drawn from the app by `make store-graphics`
  (`app/src/test/kotlin/com/automatethethings/xkey/ui/StoreGraphicsTest.kt`),
  which also runs as a unit test that checks their sizes. Run it again
  after a UI change and review the result before committing it.
- The owner reviews and uploads them; see
  [owner-checklist.md](../owner-checklist.md).
