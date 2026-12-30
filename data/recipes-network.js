// Network recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-network', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "network.traffic.by-indicator",
      "title": "Firewall and proxy traffic to an indicator",
      "keywords": ["firewall", "proxy", "palo alto", "pan", "fortinet", "cef", "commonsecuritylog", "allowed", "denied", "ip", "domain", "network logs", "blocked traffic", "allowed traffic"],
      "attack": ["T1071.001", "T1041"],
      "shows": "Firewall and proxy events that involve the indicators, as source or destination.",
      "lookFor": ["Traffic that was allowed, not only blocked.", "Large SentBytes to the indicator.", "Internal sources you did not expect."],
      "falsePositives": ["Scans from the internet that the firewall blocked.", "Shared hosting and CDN addresses."],
      "params": [
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "domains", "type": "domain", "label": "Domains", "list": true, "hint": "Subdomains match too."},
        {"id": "urls", "type": "url", "label": "URLs", "list": true},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "allowedOnly", "type": "toggle", "label": "Leave out denied and dropped", "platforms": ["sentinel", "splunk"]}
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
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:network_index}} ((tag=network tag=communicate) OR tag=web) {{time}}"},
            {"t": "(", "any": [{"t": "src IN ({{ips}})", "when": "ips"}, {"t": "src_ip IN ({{ips}})", "when": "ips"}, {"t": "dest IN ({{ips}})", "when": "ips"}, {"t": "dest_ip IN ({{ips}})", "when": "ips"}, {"t": "dest={{domains:contains}}", "each": "domains"}, {"t": "url={{domains:contains}}", "each": "domains"}, {"t": "url={{urls:contains}}", "each": "urls"}], "end": ")"},
            {"t": "action=\"allowed\"", "when": "allowedOnly"},
            {"t": "| table _time, sourcetype, vendor_product, action, src, src_port, dest, dest_port, transport, url, user, bytes_out, bytes_in"},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Network Traffic and Web data model (its tags and field names) by your firewall and proxy add-ons. Field names that your add-ons do not map stay empty or match nothing.",
            "Network Traffic uses allowed and blocked. A source that writes other words is missed by \"Leave out denied and dropped\".",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/network-traffic",
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/web",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.network.by-indicator", "identity.signin.by-ip"],
      "gaps": {
        "defender": "Advanced hunting has no firewall or proxy log table. Use the device query, or Sentinel."
      }
    },
    {
      "id": "network.dns.by-domain",
      "title": "DNS lookups for a domain",
      "keywords": ["dns", "lookup", "resolve", "query", "domain", "c2", "beacon"],
      "attack": ["T1071.004"],
      "shows": "Which clients looked up a domain, and how often.",
      "lookFor": ["Regular lookups at fixed intervals.", "Long, random-looking subdomains, which can carry data.", "The first client to look it up."],
      "falsePositives": ["Security tools and mail gateways that resolve every link they see.", "Content delivery networks with random-looking names."],
      "params": [
        {"id": "domains", "type": "domain", "label": "Domains", "list": true, "hint": "Subdomains match too."},
        {"id": "ips", "type": "ip", "label": "Client IP addresses", "list": true, "platforms": ["sentinel", "splunk"]},
        {"id": "hosts", "type": "host", "label": "Client hosts", "list": true, "platforms": ["defender", "cortex", "splunk"]},
        {"id": "time", "type": "timerange", "default": "24h"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:DnsEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where Name has_any ({{domains}})", "when": "domains"},
            {"t": "| where ClientIP in ({{ips}})", "when": "ips"},
            {"t": "| summarize Lookups = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by ClientIP, Name, QueryType, Computer"},
            {"t": "| order by Lookups desc"}
          ],
          "limits": [
            "DnsEvents comes from Windows DNS servers. Other DNS servers and proxies are not here.",
            "Computer is the DNS server, not the client.",
            "Table and field names are the vendor defaults. A managed or customised environment may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dnsevents"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:DeviceEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where ActionType == \"DnsQueryResponse\""},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {"t": "| where AdditionalFields has_any ({{domains}})", "when": "domains"},
            {"t": "| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "The DnsQueryResponse action is used in Microsoft hunting queries but is not listed on the table page. Check that your tenant records it.",
            "No results does not prove that nothing was looked up."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table",
            "https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries/blob/master/Command%20and%20Control/DNSPattern%20%5BNobelium%5D.md"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter dns_query_name != null"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {"t": "| filter", "any": [{"t": "dns_query_name contains {{domains}}", "each": "domains"}]},
            {"t": "| comp count() as lookups, min(_time) as first_seen, max(_time) as last_seen by agent_hostname, actor_process_image_name, dns_query_name, dns_query_type"},
            {"t": "| sort desc lookups"}
          ],
          "limits": [
            "Only lookups that Cortex agents record.",
            "contains also matches a longer name that holds the domain."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/stages-list"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:network_index}} tag=network tag=resolution tag=dns {{time}}"},
            {"t": "(", "any": [{"t": "query={{domains:contains}}", "each": "domains"}], "end": ")"},
            {"t": "(", "any": [{"t": "src IN ({{ips}})", "when": "ips"}, {"t": "src IN ({{hosts}})", "when": "hosts"}], "end": ")"},
            {"t": "| fillnull value=\"-\" src, query, record_type, reply_code"},
            {"t": "| stats count as lookups, min(_time) as first_seen, max(_time) as last_seen by src, query, record_type, reply_code"},
            {"t": "| sort 0 - lookups"},
            {"t": "| convert ctime(first_seen) ctime(last_seen)"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Network Resolution (DNS) data model (its tags and field names) by your DNS add-ons. Field names that your add-ons do not map stay empty or match nothing.",
            "contains also matches a longer name that holds the domain.",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/network-resolution-dns",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.network.by-indicator", "network.traffic.by-indicator"]
    },
    {
      "id": "network.egress.volume",
      "title": "Outbound data volume",
      "keywords": ["egress", "exfiltration", "upload", "bytes", "data transfer", "volume", "large"],
      "attack": ["T1048", "T1567"],
      "shows": "Which internal sources sent the most data, and to where.",
      "lookFor": ["A source sending far more than it receives.", "Large transfers to a new or rare destination.", "Transfers outside working hours."],
      "falsePositives": ["Backups, software updates, and cloud sync.", "Video calls."],
      "params": [
        {"id": "ips", "type": "ip", "label": "Source IP addresses", "list": true},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "externalOnly", "type": "toggle", "label": "Only to public addresses", "platforms": ["sentinel", "splunk"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:CommonSecurityLog}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where SourceIP in ({{ips}})", "when": "ips"},
            {"t": "| where isnotempty(DestinationIP) and not(ipv4_is_private(DestinationIP))", "when": "externalOnly"},
            {"t": "| summarize SentBytes = sum(SentBytes), ReceivedBytes = sum(ReceivedBytes), Connections = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceIP, DestinationIP, DestinationHostName"},
            {"t": "| top 100 by SentBytes"}
          ],
          "limits": [
            "Needs your firewall or proxy to send CEF with byte counts.",
            "A firewall that logs both session start and end counts connections twice.",
            "\"Only to public addresses\" reads IPv4 only, and also drops IPv6.",
            "Table and field names are the vendor defaults. A managed or customised environment may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog",
            "https://learn.microsoft.com/en-us/kusto/query/ipv4-is-private-function"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:network_story}}"},
            {"t": "| filter action_local_ip in ({{ips}})", "when": "ips"},
            {"t": "| comp sum(action_total_upload) as uploaded, sum(action_total_download) as downloaded, count() as events by agent_hostname, action_local_ip, action_remote_ip, action_external_hostname"},
            {"t": "| sort desc uploaded"},
            {"t": "| limit 100"}
          ],
          "limits": [
            "action_total_upload is a running total in each record, so a sum over several records of one connection can overstate it.",
            "That the preset exposes every field listed has not been confirmed in a tenant."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/presets",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/stages-list"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:network_index}} tag=network tag=communicate {{time}}"},
            {"t": "src IN ({{ips}})", "when": "ips"},
            {"t": "NOT (dest=\"10.0.0.0/8\" OR dest=\"172.16.0.0/12\" OR dest=\"192.168.0.0/16\")", "when": "externalOnly"},
            {"t": "| fillnull value=\"-\" src, dest"},
            {"t": "| stats sum(bytes_out) as sent, sum(bytes_in) as received, count as connections, min(_time) as first_seen, max(_time) as last_seen by src, dest"},
            {"t": "| sort 0 - sent"},
            {"t": "| head 100"},
            {"t": "| convert ctime(first_seen) ctime(last_seen)"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Network Traffic data model (its tags and field names) by your firewall add-on. Field names that your add-ons do not map stay empty or match nothing.",
            "\"Only to public addresses\" leaves out the three private IPv4 ranges only.",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/network-traffic",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["network.traffic.by-indicator", "endpoint.network.by-indicator"],
      "gaps": {"defender": "DeviceNetworkEvents has no byte counts. Use firewall logs."}
    }
  ]
});
