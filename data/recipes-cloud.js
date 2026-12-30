// Cloud recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-cloud', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "cloud.audit.by-actor",
      "title": "Control-plane actions by one identity",
      "keywords": ["azure activity", "control plane", "cloud", "resource", "subscription", "service principal", "audit"],
      "attack": ["T1578", "T1098.003"],
      "shows": "What an identity created, changed, or deleted in the cloud control plane.",
      "lookFor": ["Role assignments, new keys, and new compute.", "Actions from an unfamiliar IP address.", "Many deletions, or changes to logging and diagnostic settings."],
      "falsePositives": ["Deployment pipelines and infrastructure automation.", "Platform services acting under their own identity."],
      "params": [
        {"id": "users", "type": "user", "label": "Callers", "list": true, "hint": "A UPN, or the object or app ID of a service principal."},
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "writesOnly", "type": "toggle", "label": "Only changes (write, delete, action)", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:AzureActivity}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where Caller in~ ({{users}})", "when": "users"},
            {"t": "| where CallerIpAddress in ({{ips}})", "when": "ips"},
            {"t": "| where OperationNameValue has_any (\"write\", \"delete\", \"action\")", "when": "writesOnly"},
            {"t": "| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, ResourceGroup, _ResourceId"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Azure control plane only: not data access, and not Microsoft 365.",
            "Needs the Azure Activity connector for each subscription.",
            "Table and field names are the vendor defaults. A managed or customised environment may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:change_index}} tag=change {{time}}"},
            {"t": "user IN ({{users}})", "when": "users"},
            {"t": "src IN ({{ips}})", "when": "ips"},
            {"t": "| table _time, user, src, action, object_category, object, status, vendor_product"},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Change data model (its tags and field names) by your cloud add-on (AWS, Azure, or Google). Field names that your add-ons do not map stay empty or match nothing.",
            "The Change model also holds changes from other systems.",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/change",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.by-ip", "cloud.storage.access"],
      "gaps": {"defender": "Advanced hunting has no control-plane log table. Use Sentinel.", "cortex": "Cloud audit logs need a source-specific dataset whose fields are not checked here."}
    },
    {
      "id": "cloud.storage.access",
      "title": "Bulk reads or downloads from storage",
      "keywords": ["storage", "blob", "download", "exfiltration", "bucket", "data access"],
      "attack": ["T1530"],
      "shows": "Who read, listed, or copied blobs, from where, and how much.",
      "lookFor": ["Large or sudden downloads, or a listing followed by many reads.", "Anonymous or SAS access from an unfamiliar address."],
      "falsePositives": ["Backup and analytics jobs.", "Public content that is meant to be read by anyone."],
      "params": [
        {"id": "users", "type": "user", "label": "Requesters", "list": true},
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "storageAccounts", "type": "text", "label": "Storage accounts", "list": true},
        {"id": "time", "type": "timerange", "default": "24h"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:StorageBlobLogs}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where OperationName in (\"GetBlob\", \"ListBlobs\", \"CopyBlob\")"},
            {"t": "| where RequesterUpn in~ ({{users}})", "when": "users"},
            {"t": "| where CallerIpAddress has_any ({{ips}})", "when": "ips"},
            {"t": "| where AccountName in~ ({{storageAccounts}})", "when": "storageAccounts"},
            {"t": "| summarize Requests = count(), Bytes = sum(ResponseBodySize), Objects = dcount(Uri), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by AccountName, CallerIpAddress, RequesterUpn, AuthenticationType, OperationName"},
            {"t": "| order by Bytes desc"}
          ],
          "limits": [
            "Needs diagnostic settings on each storage account to send blob logs.",
            "CallerIpAddress includes the port.",
            "RequesterUpn is empty for key and SAS access.",
            "Table and field names are the vendor defaults. A managed or customised environment may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["cloud.audit.by-actor", "identity.signin.by-ip"],
      "gaps": {"defender": "Advanced hunting has no storage access log. Use Sentinel.", "cortex": "Storage logs need a source-specific dataset whose fields are not checked here.", "splunk": "CIM has no field set for storage reads, and add-on fields differ by cloud. Use Search everywhere."}
    }
  ]
});
