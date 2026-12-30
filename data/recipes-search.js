// Search recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-search', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "search.any.keyword",
      "title": "Where does this appear? (search every table)",
      "keywords": ["search", "keyword", "entity", "anywhere", "any table", "blast radius", "ioc", "hash", "ip", "command line", "where is", "where else", "everything"],
      "attack": [],
      "shows": "Searches many tables at once and counts the matches in each, so you know where to look next. With nothing filled in it shows which tables hold data.",
      "lookFor": ["Tables you did not expect to hold the value.", "The earliest match across all tables."],
      "falsePositives": ["A short term matching unrelated text.", "Your own searches and security tooling."],
      "params": [
        {"id": "terms", "type": "text", "label": "Search for", "list": true, "hint": "An IP, hash, user, host, or any text, one per line. Any one matches.", "wildcard": true},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "rows", "type": "toggle", "label": "Show the matching rows, not only the counts", "platforms": ["sentinel", "defender", "splunk"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {
              "t": "search",
              "any": [
                {"t": "{{terms}}", "each": "terms"}
              ]
            },
            {"t": "union withsource=SourceTable *", "unless": "terms"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceTable = $table", "when": "terms", "unless": "rows"},
            {"t": "| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceTable", "unless": ["terms", "rows"]},
            {"t": "| order by Events desc", "unless": "rows"},
            {"t": "| take 1000", "when": "rows"}
          ],
          "limits": [
            "Heavy on a large workspace. Start with a short time range.",
            "KQL search matches whole terms, not parts of words, and treats * in a term as a wildcard.",
            "Only searches tables you can read in this workspace."
          ],
          "docs": ["https://learn.microsoft.com/en-us/kusto/query/search-operator", "https://learn.microsoft.com/en-us/kusto/query/union-operator"],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {
              "t": "search in ({{table:DeviceProcessEvents}}, {{table:DeviceNetworkEvents}}, {{table:DeviceFileEvents}}, {{table:DeviceLogonEvents}}, {{table:DeviceRegistryEvents}}, {{table:DeviceEvents}}, {{table:EmailEvents}}, {{table:EmailUrlInfo}}, {{table:UrlClickEvents}}, {{table:CloudAppEvents}}, {{table:EntraIdSignInEvents}}, {{table:IdentityLogonEvents}})",
              "any": [
                {"t": "{{terms}}", "each": "terms"}
              ]
            },
            {"t": "union withsource=SourceTable {{table:DeviceProcessEvents}}, {{table:DeviceNetworkEvents}}, {{table:DeviceFileEvents}}, {{table:DeviceLogonEvents}}, {{table:DeviceRegistryEvents}}, {{table:DeviceEvents}}, {{table:EmailEvents}}, {{table:EmailUrlInfo}}, {{table:UrlClickEvents}}, {{table:CloudAppEvents}}, {{table:EntraIdSignInEvents}}, {{table:IdentityLogonEvents}}", "unless": "terms"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by SourceTable = $table", "when": "terms", "unless": "rows"},
            {"t": "| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by SourceTable", "unless": ["terms", "rows"]},
            {"t": "| order by Events desc", "unless": "rows"},
            {"t": "| take 1000", "when": "rows"}
          ],
          "limits": [
            "Searches a fixed set of device, email, cloud app, and identity tables. A table your licences do not include makes the query fail: remove it.",
            "Heavy on a large tenant. Start with a short time range.",
            "KQL search matches whole terms and treats * in a term as a wildcard."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/kusto/query/search-operator",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| search {{terms}} mode=all", "when": "terms"},
            {"t": "| dataset = {{table:xdr_data}}", "unless": "terms"},
            {"t": "| comp count() as events, min(_time) as first_seen, max(_time) as last_seen by _vendor, _product", "unless": "terms"}
          ],
          "limits": [
            "The search stage covers at most the last 90 days and cannot be followed by comp.",
            "With search terms, results list the dataset in _dataset.",
            "mode=all searches raw and normalized datasets. Without it, endpoint data in xdr_data is skipped.",
            "With nothing to search for, it counts xdr_data events by vendor and product."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/search",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/config",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:search_index}} {{time}}"},
            {"t": "(", "any": [{"t": "{{terms}}", "each": "terms"}], "end": ")"},
            {"t": "| stats count as events, min(_time) as first_seen, max(_time) as last_seen by index, sourcetype", "unless": "rows"},
            {"t": "| sort 0 - events", "unless": "rows"},
            {"t": "| convert ctime(first_seen) ctime(last_seen)", "unless": "rows"},
            {"t": "| head 1000", "when": "rows"}
          ],
          "limits": [
            "Searches every index you can read, until you set one in Settings, My environment. Start with a short time range.",
            "Matches indexed terms, and treats * as a wildcard.",
            "Internal indexes, whose names start with _, are not included."
          ],
          "docs": [
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.by-ip", "endpoint.network.by-indicator", "endpoint.file.by-hash"]
    }
  ]
});
