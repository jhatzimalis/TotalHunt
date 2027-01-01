# Changelog

## Unreleased

### Changed
- README: TotalOSINT 2.1 receives the values sent from here. No change to the app.

## 1.0.0 - 2026-12-30

First release.

### Added
- 26 recipes for identity, email, endpoint, network, and cloud questions, and a search across every table.
- Queries for Microsoft Sentinel and Defender XDR (KQL), Cortex XDR / XSIAM (XQL), and Splunk (SPL). A recipe without a query for a platform says why.
- Each recipe says what to look for, common false positives, limits, the vendor docs it was checked against, and what to run next. **The queries were not run in a tenant.**
- Paste lists as they are, defanged or not. Values that do not fit are listed with a reason.
- Custom recipes, backup and restore, and **My environment** for your own index, table, and dataset names.
- Handoff with TotalOSINT and TotalTriage, and deep links by recipe and platform.
- Quick guide, keyboard shortcuts, dark and light themes, six accent colors.

### Security
- Every value is escaped for its query language. Queries that could write, send, or fetch data are refused.
- A Content Security Policy makes the browser block all requests from the page.
- Inputs stay in memory. Nothing from a case is saved in the browser.
