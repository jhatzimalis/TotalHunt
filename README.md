# 🏹 TotalHunt

**Pick a question, fill in what you know, and copy a query for your platform.**

TotalHunt is a client-side query generator for SOC analysts, incident responders, and threat hunters. A new analyst gets a working sign-in query without knowing the table name. An experienced one gets a clean starting point.

Built with OpSec in mind: **no backend, no network calls, no case data saved, no build step.**

[![Live Demo](https://img.shields.io/badge/demo-Live%20on%20GitHub%20Pages-brightgreen?style=for-the-badge&logo=github)](https://jhatzimalis.github.io/TotalHunt/)
[![License](https://img.shields.io/badge/license-Elastic--2.0-blue.svg)](LICENSE)
![Security](https://img.shields.io/badge/Security-Client%20Side%20Only-green.svg)
![Deployment](https://img.shields.io/badge/Deployment-Static%20Files-orange.svg)

> **Before you rely on a query:** every query was written against vendor documentation, and **none has been run in a tenant**. Each recipe shows when it was checked. Table and field names differ between environments, Splunk most of all. Read the query and its limits first.

## ✨ Features

* **❓ Questions, not tables:** 26 recipes for identity, email, endpoint, network, and cloud work, and a search across every table. Search in plain words, or start from what you have: a user, IP, host, hash, URL, or email.
* **🧱 Broad to narrow:** A recipe works with nothing filled in. Each value or option adds one clause, and the changed lines are highlighted.
* **🗣️ Four platforms:** Microsoft Sentinel and Defender XDR (KQL), Cortex XDR / XSIAM (XQL), and Splunk (SPL). Queries are written by hand for each one. Where a platform can't answer a question, the recipe says why.
* **📋 Paste as it is:** Lists with commas, quotes, `or`, `and`, or bullets, defanged or not. A value that doesn't fit is listed with a reason, never silently dropped.
* **🧭 Explanations:** What the query shows, what to look for, common false positives, what it can't see, and what to run next.
* **🏢 Your environment:** Use your own index, table, and dataset names, and hide platforms you don't have.
* **🧩 Custom recipes:** Copy a built-in one, edit it, and share it with your team.
* **🔗 Works with its siblings:** Deep links by recipe and platform, and handoff with [TotalOSINT](https://jhatzimalis.github.io/TotalOSINT/) and TotalTriage.
* **⌨️ Keyboard & Screen Readers:** Every control works from the keyboard and has a name. Dark and light themes, six accent colors, usable on a phone.

## 🚀 Usage

1. **Pick a question.** Search for it, or choose from the list.
2. **Choose your platform** above the query.
3. **Fill in what you know.** An empty input leaves the query broader. The time range is 7 days unless you change it.
4. **Read the notes** under the query.
5. **Copy** the query and run it in your SIEM.

The **?** button in the header has a worked example.

### Keyboard Shortcuts

| Keys | Action |
| :--- | :--- |
| `/` | Go to the recipe search |
| `Enter` in search | Open the first match |
| `Ctrl+Enter` (`⌘+Enter` on a Mac) | Copy the query |
| `Enter` in a list input | Add the values (`Shift+Enter` for a new line) |
| `Esc` | Close the open window |

### Links and handoff

A link can name a recipe and a platform: `index.html#r=identity.signin.by-ip&p=sentinel`. Platforms are `sentinel`, `defender`, `cortex`, and `splunk`. Links never carry values.

Values sent from a sibling app are shown first, and nothing is filled in until you choose **Use**. **Look up in TotalOSINT** sends the indicators in your inputs. TotalOSINT receives them from version 2.1. If it doesn't answer within 10 seconds, **Copy instead** puts them on the clipboard.

## 📦 Running TotalHunt

### Option 1: Live Web App (GitHub Pages)
[jhatzimalis.github.io/TotalHunt](https://jhatzimalis.github.io/TotalHunt/)

### Option 2: Local / Air-Gapped (Recommended)
1. Download the release ZIP, or **Code > Download ZIP**.
2. **Extract the ZIP first.** Opening `index.html` inside the ZIP viewer leaves out the other files, so the app doesn't work.
3. Open `index.html` in a modern browser.

Keep `index.html` next to `css/`, `js/`, and `data/`.

To open one app from another on disk, put the folders side by side and name them `TotalOSINT`, `TotalHunt`, and `TotalTriage`. GitHub's ZIPs add a suffix such as `-main`, so rename them or set the address in Settings. Copy and paste always works.

Tested in Microsoft Edge (Chromium) from disk. Firefox and Safari have not been tested.

## 🗂️ Project Structure

```
index.html            Page layout. Loads everything below.
css/                  base, layout, dialogs, responsive
js/                   One file per area: adapters (escaping), query, validation, handoff, UI
data/recipes-*.js     Built-in recipes, by area
data/defaults.js      What a new browser starts with
tools/                Development checks (see tools/README.md)
```

If you change or add files: use relative paths (`./js/main.js`), lowercase file and folder names, and plain `<script>` tags (no `type="module"`, no `fetch()` of local files). Script order in `index.html` matters.

## 🛠️ Customization

### My environment
**Settings > My environment** renames the indexes, source types, tables, and datasets the queries use, and hides platforms. A name must be a plain identifier, so it can't change what a query does. The profile is saved in backups. It describes your environment, so share it only inside your team.

### Custom recipes
Choose **Copy as custom** on a recipe, edit the text, then paste it in Settings and choose **Add items**. A small one:

```json
{"customRecipes": [{
  "id": "custom.signin.ip",
  "title": "Sign-ins from an IP",
  "params": [
    {"id": "ips", "type": "ip", "list": true, "label": "IP addresses"},
    {"id": "time", "type": "timerange", "default": "7d"}
  ],
  "variants": {"sentinel": {"lines": [
    {"t": "{{table:SigninLogs}}"},
    {"t": "| where {{time:TimeGenerated}}"},
    {"t": "| where IPAddress in ({{ips}})", "when": "ips"}
  ]}}
}]}
```

| Part | Rule |
| :--- | :--- |
| `id` | `custom.` then lowercase letters, digits, dots, and hyphens, 64 characters at most |
| `params[].type` | `user`, `ip`, `domain`, `url`, `hash`, `email`, `host`, `file`, `process`, `text`, `regex`, `toggle`, or `timerange` (ID `time`, or `window`) |
| `variants` | `sentinel`, `defender`, `cortex`, `splunk` |
| `{{ips}}` | The quoted, escaped values. Don't add quotes. A line whose input is empty is left out |
| `{{time:Column}}` | The time range in KQL. XQL uses `config {{time}}`, SPL `{{time}}` on the search line |
| `{{table:Name}}` | A table, index, or dataset that **My environment** can rename |
| `when`, `unless` | Keep a line only when an input is, or isn't, filled or on |
| `any`, `all`, `end`, `each` | Clauses joined by "or" or "and". `each` repeats one per value |
| `{{hashes:sha256}}` | Only that hash type (`md5`, `sha1`, `sha256`) |
| `{{terms:contains}}` | SPL only: the value wrapped in `*` |

Custom recipes are marked **Custom, not checked**. One that could write, send, or fetch data is refused. That check is a best effort, so read a recipe from someone else before you run it.

### Data files and backups
Built-in recipes, custom recipes, and backups share one format:

```json
{"app": "totalhunt", "schemaVersion": 1, "customRecipes": [], "favorites": [], "environment": {}, "settings": {}, "suite": {}}
```

A data file is the same JSON inside one call. Between the parentheses is strict JSON (double quotes, no comments, no trailing commas):

```js
totalhuntData('defaults', {
  "schemaVersion": 1,
  "customRecipes": []
});
```

| You want to | Do this |
|---|---|
| Back up | **Settings > Generate Backup**, and save the text |
| Restore | Paste it and choose **Restore** (replaces what the text holds) |
| Add recipes without replacing yours | Paste them and choose **Add items** |
| Give everyone who uses your copy the same recipes and names | Replace the `{ ... }` in `data/defaults.js` with your backup. A new release overwrites that file, so keep your own |

`suite` holds the theme, accent, and defang settings, which the sibling apps share. Restore also accepts a whole data file as text, and never runs it. A data file that you copy into the folder **is** run, so only use one you trust.

## 🔒 Security & Privacy

* **Inputs stay in memory.** Users, IPs, hosts, and hashes are never written to browser storage or a URL. Your SIEM does keep the queries you run.
* **Saved in the browser:** custom recipes, favorites, your environment profile, and settings. Don't put case data in custom recipes. **Reset Site** deletes TotalHunt's data.
* **Escaping:** every value goes through the escaping rules of its query language.
* **Read-only:** queries with operators that write, send, or fetch data are refused.
* **No requests:** a Content Security Policy blocks them. No analytics, cookies, external fonts, or API calls. Links open only when you click them.
* **Not encrypted:** saved backups are plain text, and clipboard history or sync can keep what you copy.
* **What it can't protect against:** a malicious browser extension, a compromised computer, another page on the same web address, or a compromised GitHub account. From disk, Chrome and Edge let every local HTML file read the same storage.
* **Organizations:** run a reviewed, downloaded copy. Each release publishes the SHA-256 of its ZIP.

## 📄 License

TotalHunt is source-available under the [Elastic License 2.0](LICENSE) (ELv2). In plain English:

* **You may** use it for free, for personal use and inside your company, and you may change it and share copies.
* **You may not** offer it to third parties as a hosted or managed service, or remove the license and copyright notices.
* If you share a copy, include the license. If you changed it, say so clearly.

This summary is not the license. The [LICENSE](LICENSE) file is what counts.

See the [changelog](CHANGELOG.md) for what changed in each version.

---

*Disclaimer: TotalHunt produces starting points for investigation. You are responsible for reviewing each query and for what you run in your systems. Product names belong to their owners. TotalHunt is not affiliated with them.*
