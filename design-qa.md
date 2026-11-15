# ShopSafe design QA

final result: local desktop visual pass completed; exact pixel comparison remains unavailable

## Targets and evidence

- Source visual truth: `C:\Users\Ahmed\Downloads\ShopSafe — Security-focused Storefront (1).png` and `C:\Users\Ahmed\Downloads\ShopSafe — Security-focused Storefront.png`.
- Implementation: `http://localhost:4173/`, running from this project.
- State captured: public storefront, catalogue, and product detail opened in the in-app browser after the latest visual changes. The unauthenticated add-to-cart sign-in prompt was inspected earlier.
- Implementation capture: captured inline in the Codex in-app browser during this turn. The browser tool returned the image inline and did not provide a local screenshot filename, so there is no durable screenshot path to attach here.
- Viewport: in-app browser desktop screenshot approximately 1265 CSS pixels wide. The browser capture API did not expose an exact CSS viewport size.
- Comparison limitation: high-resolution source frames were cropped from the supplied Figma export for review, but they were not normalized to the browser viewport for a pixel diff.

## Preliminary visual review

- The live storefront now includes the Figma hero product card, category tiles, popular-essentials grid, badges, ratings marked as demo catalogue content, and the four reassurance items.
- The camera illustration is cropped from the user-supplied high-resolution Figma export. The other product illustrations use the supplied SVG assets.
- The Sensor, USB, and Cover artwork now use the three SVGs supplied separately by the user. Cart thumbnails use the product artwork as well.
- The mobile layout was adjusted after the first capture to remove horizontal overflow; the refreshed storefront and product detail rendered without the prior horizontal scrollbar.
- Product detail includes image previews, trusted price and stock, quantity selection, add-to-cart, buy-now checkout, and related items. Adding while signed out led to the sign-in screen with a clear notice in the earlier inspection.

## Fidelity surfaces

- Fonts and typography: Inter with system fallbacks; compact hierarchy follows the source. Exact desktop-size comparison remains unavailable.
- Spacing and layout rhythm: responsive card and form layouts follow the source structure; the mobile capture stacks desktop columns as expected. Desktop spacing has not been normalized against a single frame.
- Colors and visual tokens: pale background, navy headings, blue buttons, thin gray borders, and green/amber/red states align with the source language.
- Image quality and asset fidelity: product illustrations come from the supplied vector export; no screenshot is used as app artwork.
- Copy and content: ShopSafe wording and the report's no-card-data demo constraint are reflected in the interface.

## Remaining QA gate

- [P2] Capture individual source frames and implementation at the same desktop viewport for pixel-level comparison. The user chose to use the overview exports for now; the Figma connector reports a Starter-plan tool-call limit.
- The university payment flow uses a separate local hosted sandbox and a signed server callback. It processes no real money. The team chose a local demonstration, so public deployment is outside this handoff.
- Automated integration tests now cover CSRF/session controls, ownership/RBAC, server-authoritative pricing, final-stock concurrency, signed callback replay, administrator MFA, SQL-injection/XSS payload handling, foreign-Origin rejection, logout revocation, forged callbacks and audit-chain tamper detection. This is automated verification, not a professional penetration test. Encrypted local backups and isolated restore checks exist; off-computer backup automation and external alert delivery remain deployment work.

## Comparison history

1. First narrow storefront capture showed horizontal overflow because of the 320px body minimum. The mobile CSS was changed to allow the viewport to shrink below that width and hide the desktop nav at very narrow widths.
2. Refreshed storefront and product detail captures showed no horizontal overflow in the available viewport. A normalized desktop comparison could not be captured in this environment.
