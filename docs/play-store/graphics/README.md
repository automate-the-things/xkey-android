# Store listing graphics

> **Status: DRAFT** · Last verified: 2026-12-22
> The graphics the Play Console asks for on the main store listing, and the
> state of each draft in this folder.

| Asset | Play's requirement | File | State |
|---|---|---|---|
| App icon | 512×512 PNG, 32-bit with alpha, up to 1 MB; Play applies the rounded mask and shadow | `icon-512.png` | to do: rendered from the launcher icon (`app/src/main/res/drawable/ic_launcher_foreground.xml` on its background) |
| Feature graphic | 1024×500 JPEG or 24-bit PNG (no alpha), up to 15 MB | `feature-1024x500.png` | to do |
| Phone screenshots | 2 to 8, JPEG or 24-bit PNG, each side 320 to 3840 px, the long side at most twice the short; 1080×1920 or larger recommended | `phone-*.png` | to do: at least two, from the app's main screens |

Rules for the drafts:

- Screenshots show the app as built, with sample data only: example names
  (`example.com`, `example.org`), documentation IP addresses (192.0.2.0/24)
  and no real keys, accounts or devices.
- No device frames, no "free"/"best"/ranking text and no Google Play badge in
  the feature graphic or screenshots (Play's metadata policy).
- The owner reviews and uploads them; see
  [owner-checklist.md](../owner-checklist.md).
