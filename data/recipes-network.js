// Network recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-network', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "network.traffic.by-indicator",
      "title": "Firewall and proxy traffic to an indicator",
      "keywords": ["firewall", "proxy", "palo alto", "pan", "fortinet", "cef", "commonsecuritylog", "allowed", "denied", "ip", "domain", "network logs"],
      "attack": ["T1071.001", "T1041"],
      "shows": "Firewall and proxy events that involve the indicators, as source or destination.",
      "lookFor": ["Traffic that was allowed, not only blocked.", "Large SentBytes to the indicator.", "Internal sources you did not expect."],
      "falsePositives": ["Scans from the internet that the firewall blocked.", "Shared hosting and CDN addresses."],
      "params": [
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "domains", "type": "domain", "label": "Domains", "list": true, "hint": "Subdomains match too."},
        {"id": "urls", "type": "url", "label": "URLs", "list": true},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "allowedOnly", "type": "toggle", "label": "Leave out denied and dropped", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:CommonSecurityLog}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {
              "t": "| where",
              "any": [
                {"t": "SourceIP in ({{ips}})", "when": "ips"},
                {"t": "DestinationIP in ({{ips}})", "when": "ips"},
                {"t": "DestinationHostName has_any ({{domains}})", "when": "domains"},
                {"t": "RequestURL has_any ({{domains}})", "when": "domains"},
                {"t": "RequestURL has_any ({{urls}})", "when": "urls"}
              ]
            },
            {"t": "| where not(DeviceAction has_any (\"deny\", \"denied\", \"drop\", \"dropped\", \"block\", \"blocked\", \"reset-both\", \"reset-client\", \"reset-server\"))", "when": "allowedOnly"},
            {"t": "| project TimeGenerated, DeviceVendor, DeviceProduct, DeviceAction, Activity, SourceIP, SourcePort, DestinationIP, DestinationPort, Protocol, DestinationHostName, RequestURL, SourceUserName, SentBytes, ReceivedBytes"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs your firewall or proxy to send CEF to Sentinel (CommonSecurityLog). Which columns are filled depends on the vendor.",
            "Azure Application Gateway and Azure Firewall write to other tables, which this does not search.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "DeviceAction words differ by vendor. Check yours before you trust \"Leave out denied and dropped\"."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:network_story}}"},
            {
              "t": "| filter",
              "any": [
                {"t": "action_remote_ip in ({{ips}})", "when": "ips"},
                {"t": "action_local_ip in ({{ips}})", "when": "ips"},
                {"t": "action_external_hostname contains {{domains}}", "each": "domains"}
              ]
            },
            {"t": "| fields _time, _vendor, _product, agent_hostname, action_local_ip, action_remote_ip, action_remote_port, action_external_hostname"},
            {"t": "| sort desc _time"}
          ],
          "limits": [
            "Shows the firewall and agent sources that Cortex stitches into network_story.",
            "No URL field is searched. Add the domain.",
            "That the preset exposes every field listed has not been confirmed in a tenant."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/presets"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.network.by-indicator", "identity.signin.by-ip"],
      "gaps": {
        "defender": "Advanced hunting has no firewall or proxy log table. Use the device query, or Sentinel."
      }
    }
  ]
});
