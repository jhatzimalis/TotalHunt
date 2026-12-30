// Endpoint recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-endpoint', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "endpoint.process.tree",
      "title": "A process, its parents, and its children",
      "keywords": ["process", "parent", "child", "tree", "pid", "execution", "lineage", "device"],
      "attack": ["T1059"],
      "shows": "Process starts where the named process or ID is the process itself, its parent, or its grandparent.",
      "lookFor": [
        "Office, browsers, or mail clients starting a shell or script host.",
        "Encoded or hidden command lines.",
        "System tools run from unusual folders or by unusual accounts."
      ],
      "falsePositives": ["Management agents and installers that start shells.", "Developer tools."],
      "params": [
        {"id": "hosts", "type": "host", "label": "Hosts", "list": true, "hint": "Device names. A short name is enough in KQL. Cortex needs the name as the agent reports it."},
        {"id": "names", "type": "file", "label": "Process file names", "list": true, "hint": "One per line, such as powershell.exe. Matches the process, its parent, or its grandparent."},
        {"id": "pids", "type": "text", "label": "Process IDs", "list": true, "hint": "Numbers, one per line. IDs are reused, so add a host and a short time range."},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "winEvents", "type": "toggle", "label": "Use Windows Security events instead", "hint": "SecurityEvent table, for hosts without Defender for Endpoint.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:DeviceProcessEvents}}", "unless": "winEvents"},
            {"t": "| where {{time:TimeGenerated}}", "unless": "winEvents"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts", "unless": "winEvents"},
            {
              "t": "| where",
              "any": [
                {"t": "FileName in~ ({{names}})", "when": "names"},
                {"t": "InitiatingProcessFileName in~ ({{names}})", "when": "names"},
                {"t": "InitiatingProcessParentFileName in~ ({{names}})", "when": "names"}
              ],
              "unless": "winEvents"
            },
            {
              "t": "| where",
              "any": [
                {"t": "tostring(ProcessId) in ({{pids}})", "when": "pids"},
                {"t": "tostring(InitiatingProcessId) in ({{pids}})", "when": "pids"},
                {"t": "tostring(InitiatingProcessParentId) in ({{pids}})", "when": "pids"}
              ],
              "unless": "winEvents"
            },
            {"t": "| project TimeGenerated, DeviceName, AccountName, InitiatingProcessParentFileName, InitiatingProcessParentId, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine, FileName, ProcessId, ProcessCommandLine, SHA256", "unless": "winEvents"},
            {"t": "| order by DeviceName asc, TimeGenerated asc", "unless": "winEvents"},
            {"t": "{{table:SecurityEvent}}", "when": ["winEvents"]},
            {"t": "| where {{time:TimeGenerated}}", "when": ["winEvents"]},
            {"t": "| where EventID == 4688", "when": ["winEvents"]},
            {"t": "| where Computer has_any ({{hosts}})", "when": ["winEvents", "hosts"]},
            {
              "t": "| where",
              "any": [
                {"t": "NewProcessName has_any ({{names}})", "when": "names"},
                {"t": "ParentProcessName has_any ({{names}})", "when": "names"}
              ],
              "when": ["winEvents"]
            },
            {"t": "| project TimeGenerated, Computer, Account, ParentProcessName, ProcessId, NewProcessName, NewProcessId, CommandLine", "when": ["winEvents"]},
            {"t": "| order by Computer asc, TimeGenerated asc", "when": ["winEvents"]}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "Needs the Defender XDR connector to send device tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Windows events need process-creation auditing (4688), and command lines only if the policy that records them is on.",
            "In Windows events, process IDs are hexadecimal, so the Process IDs input is not searched there."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:DeviceProcessEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {
              "t": "| where",
              "any": [
                {"t": "FileName in~ ({{names}})", "when": "names"},
                {"t": "InitiatingProcessFileName in~ ({{names}})", "when": "names"},
                {"t": "InitiatingProcessParentFileName in~ ({{names}})", "when": "names"}
              ]
            },
            {
              "t": "| where",
              "any": [
                {"t": "tostring(ProcessId) in ({{pids}})", "when": "pids"},
                {"t": "tostring(InitiatingProcessId) in ({{pids}})", "when": "pids"},
                {"t": "tostring(InitiatingProcessParentId) in ({{pids}})", "when": "pids"}
              ]
            },
            {"t": "| project Timestamp, DeviceName, AccountName, InitiatingProcessParentFileName, InitiatingProcessParentId, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine, FileName, ProcessId, ProcessCommandLine, SHA256"},
            {"t": "| order by DeviceName asc, Timestamp asc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "How far back you can search depends on your retention.",
            "Shows one generation up and down from a match. Run it again with a child's ID to go further."
          ],
          "docs": ["https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table"],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {
              "t": "| filter",
              "any": [
                {"t": "action_process_image_name in ({{names}})", "when": "names"},
                {"t": "actor_process_image_name in ({{names}})", "when": "names"},
                {"t": "causality_actor_process_image_name in ({{names}})", "when": "names"}
              ]
            },
            {
              "t": "| filter",
              "any": [
                {"t": "to_string(action_process_os_pid) in ({{pids}})", "when": "pids"},
                {"t": "to_string(actor_process_os_pid) in ({{pids}})", "when": "pids"}
              ]
            },
            {"t": "| fields _time, agent_hostname, actor_effective_username, causality_actor_process_image_name, actor_process_image_name, actor_process_os_pid, actor_process_image_command_line, action_process_image_name, action_process_os_pid, action_process_image_command_line, action_process_image_sha256"},
            {"t": "| sort asc agent_hostname, asc _time"}
          ],
          "limits": [
            "Needs the Cortex agent on the host.",
            "Enum names are from queries Palo Alto publishes. Check the autocomplete if the editor rejects one.",
            "The causality process is the root of the chain, not always the grandparent."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://github.com/demisto/content/blob/master/Packs/CortexXDR/Playbooks/playbook-Cortex_XDR_-_Search_and_Compare_Process_Executions_-_XQL_Engine.yml",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/filter",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/to_string"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.process.commandline", "endpoint.network.by-indicator", "endpoint.file.by-hash"]
    },
    {
      "id": "endpoint.process.commandline",
      "title": "Command lines that match",
      "keywords": ["command line", "powershell", "encoded", "lolbin", "script", "search", "keyword", "regex"],
      "attack": ["T1059", "T1059.001"],
      "shows": "Process starts whose command line holds the terms or matches the pattern.",
      "lookFor": [
        "Download cradles, encoded commands, credential dumping tools.",
        "The same command on several hosts.",
        "What started it: the parent tells you more than the command."
      ],
      "falsePositives": ["Admin scripts and software deployment.", "Security tools that quote attack strings."],
      "params": [
        {"id": "terms", "type": "process", "label": "Command line has", "list": true, "hint": "One term per line. Any one matches unless you turn on \"All terms\". * is matched as written in KQL."},
        {"id": "pattern", "type": "regex", "label": "Regular expression", "hint": "Matched as a regular expression, not as text."},
        {"id": "hosts", "type": "host", "label": "Hosts", "list": true, "hint": "Device names. A short name is enough in KQL. Cortex needs the name as the agent reports it."},
        {"id": "accounts", "type": "user", "label": "Account names", "list": true, "hint": "The account name without the domain."},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "allTerms", "type": "toggle", "label": "All terms must match"},
        {"id": "partial", "type": "toggle", "label": "Match parts of words", "hint": "Slower. Off: whole words only, so \"enc\" does not find \"encoded\".", "platforms": ["sentinel", "defender"]},
        {"id": "winEvents", "type": "toggle", "label": "Use Windows Security events instead", "hint": "SecurityEvent table, for hosts without Defender for Endpoint.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:DeviceProcessEvents}}", "unless": "winEvents"},
            {"t": "| where {{time:TimeGenerated}}", "unless": "winEvents"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts", "unless": "winEvents"},
            {"t": "| where AccountName in~ ({{accounts}})", "when": "accounts", "unless": "winEvents"},
            {"t": "| where ProcessCommandLine has_any ({{terms}})", "when": "terms", "unless": ["allTerms", "partial", "winEvents"]},
            {"t": "| where ProcessCommandLine has_all ({{terms}})", "when": ["terms", "allTerms"], "unless": ["partial", "winEvents"]},
            {
              "t": "| where",
              "any": [
                {"t": "ProcessCommandLine contains {{terms}}", "each": "terms"}
              ],
              "when": ["terms", "partial"],
              "unless": ["allTerms", "winEvents"]
            },
            {
              "t": "| where",
              "when": ["terms", "partial", "allTerms"],
              "all": [
                {"t": "ProcessCommandLine contains {{terms}}", "each": "terms"}
              ],
              "unless": "winEvents"
            },
            {"t": "| where ProcessCommandLine matches regex {{pattern}}", "when": "pattern", "unless": "winEvents"},
            {"t": "| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, FolderPath, SHA256", "unless": "winEvents"},
            {"t": "| order by TimeGenerated desc", "unless": "winEvents"},
            {"t": "{{table:SecurityEvent}}", "when": ["winEvents"]},
            {"t": "| where {{time:TimeGenerated}}", "when": ["winEvents"]},
            {"t": "| where EventID == 4688", "when": ["winEvents"]},
            {"t": "| where Computer has_any ({{hosts}})", "when": ["winEvents", "hosts"]},
            {"t": "| where Account has_any ({{accounts}})", "when": ["winEvents", "accounts"]},
            {"t": "| where CommandLine has_any ({{terms}})", "when": ["winEvents", "terms"], "unless": ["allTerms", "partial"]},
            {"t": "| where CommandLine has_all ({{terms}})", "when": ["winEvents", "terms", "allTerms"], "unless": "partial"},
            {
              "t": "| where",
              "any": [
                {"t": "CommandLine contains {{terms}}", "each": "terms"}
              ],
              "when": ["winEvents", "terms", "partial"],
              "unless": "allTerms"
            },
            {
              "t": "| where",
              "when": ["winEvents", "terms", "partial", "allTerms"],
              "all": [
                {"t": "CommandLine contains {{terms}}", "each": "terms"}
              ]
            },
            {"t": "| where CommandLine matches regex {{pattern}}", "when": ["winEvents", "pattern"]},
            {"t": "| project TimeGenerated, Computer, Account, ParentProcessName, NewProcessName, CommandLine", "when": ["winEvents"]},
            {"t": "| order by TimeGenerated desc", "when": ["winEvents"]}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "Needs the Defender XDR connector to send device tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Windows events need process-creation auditing (4688), and command lines only if the policy that records them is on."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator",
            "https://learn.microsoft.com/en-us/kusto/query/has-all-operator",
            "https://learn.microsoft.com/en-us/kusto/query/matches-regex-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:DeviceProcessEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {"t": "| where AccountName in~ ({{accounts}})", "when": "accounts"},
            {"t": "| where ProcessCommandLine has_any ({{terms}})", "when": "terms", "unless": ["allTerms", "partial"]},
            {"t": "| where ProcessCommandLine has_all ({{terms}})", "when": ["terms", "allTerms"], "unless": "partial"},
            {
              "t": "| where",
              "any": [
                {"t": "ProcessCommandLine contains {{terms}}", "each": "terms"}
              ],
              "when": ["terms", "partial"],
              "unless": "allTerms"
            },
            {
              "t": "| where",
              "when": ["terms", "partial", "allTerms"],
              "all": [
                {"t": "ProcessCommandLine contains {{terms}}", "each": "terms"}
              ]
            },
            {"t": "| where ProcessCommandLine matches regex {{pattern}}", "when": "pattern"},
            {"t": "| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, FolderPath, SHA256"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": ["Needs Defender for Endpoint on the device.", "How far back you can search depends on your retention."],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator",
            "https://learn.microsoft.com/en-us/kusto/query/has-all-operator",
            "https://learn.microsoft.com/en-us/kusto/query/matches-regex-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {
              "t": "| filter",
              "any": [
                {"t": "actor_effective_username contains {{accounts}}", "each": "accounts"}
              ]
            },
            {
              "t": "| filter",
              "any": [
                {"t": "action_process_image_command_line contains {{terms}}", "each": "terms"}
              ],
              "unless": "allTerms"
            },
            {
              "t": "| filter",
              "when": "allTerms",
              "all": [
                {"t": "action_process_image_command_line contains {{terms}}", "each": "terms"}
              ]
            },
            {"t": "| filter action_process_image_command_line ~= {{pattern}}", "when": "pattern"},
            {"t": "| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_name, action_process_image_command_line, action_process_image_path, action_process_image_sha256"},
            {"t": "| sort desc _time"}
          ],
          "limits": [
            "Needs the Cortex agent on the host.",
            "Enum names are from queries Palo Alto publishes. Check the autocomplete if the editor rejects one.",
            "\"contains\" matches parts of words. A term with * is left out unless you mark it as a pattern."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://github.com/demisto/content/blob/master/Packs/CortexXDR/Playbooks/playbook-Cortex_XDR_-_Search_and_Compare_Process_Executions_-_XQL_Engine.yml",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/filter",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.process.tree", "endpoint.file.by-hash", "endpoint.persistence.changes"]
    },
    {
      "id": "endpoint.file.by-hash",
      "title": "Where a file hash has been seen",
      "keywords": ["hash", "sha256", "sha1", "md5", "file", "malware", "ioc", "blast radius", "which devices"],
      "attack": ["T1204.002"],
      "shows": "Every device where a file with these hashes was written, run, or loaded, or where it started other processes.",
      "lookFor": [
        "The first device and time: that is where to look for how it arrived.",
        "Whether it ran, not only whether it exists.",
        "Paths under Downloads, Temp, or AppData."
      ],
      "falsePositives": ["Common signed files whose hash was added to a blocklist by mistake.", "Security tools handling a quarantined sample."],
      "params": [
        {"id": "hashes", "type": "hash", "label": "File hashes", "list": true, "hint": "MD5, SHA-1 or SHA-256, mixed is fine."},
        {"id": "hosts", "type": "host", "label": "Hosts", "list": true, "hint": "Device names. A short name is enough in KQL. Cortex needs the name as the agent reports it."},
        {"id": "time", "type": "timerange", "default": "30d"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "union withsource=SourceTable {{table:DeviceFileEvents}}, {{table:DeviceProcessEvents}}, {{table:DeviceImageLoadEvents}}, {{table:DeviceEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {
              "t": "| where",
              "any": [
                {"t": "SHA256 in~ ({{hashes:sha256}})"},
                {"t": "SHA1 in~ ({{hashes:sha1}})"},
                {"t": "MD5 in~ ({{hashes:md5}})"},
                {"t": "InitiatingProcessSHA256 in~ ({{hashes:sha256}})"},
                {"t": "InitiatingProcessSHA1 in~ ({{hashes:sha1}})"},
                {"t": "InitiatingProcessMD5 in~ ({{hashes:md5}})"}
              ]
            },
            {"t": "| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Actions = make_set(ActionType, 10), Paths = make_set(FolderPath, 10), RunBy = make_set(InitiatingProcessFileName, 10) by DeviceName, FileName, SHA1, SHA256, SourceTable"},
            {"t": "| order by FirstSeen asc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "Needs the Defender XDR connector to send device tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Fill in a hash: without one this summarises every file event, which is very large.",
            "Microsoft notes that SHA256 is usually not filled in for some events. Search the SHA-1 as well when you have it."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceimageloadevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceevents",
            "https://learn.microsoft.com/en-us/kusto/query/union-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "union withsource=SourceTable {{table:DeviceFileEvents}}, {{table:DeviceProcessEvents}}, {{table:DeviceImageLoadEvents}}, {{table:DeviceEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {
              "t": "| where",
              "any": [
                {"t": "SHA256 in~ ({{hashes:sha256}})"},
                {"t": "SHA1 in~ ({{hashes:sha1}})"},
                {"t": "MD5 in~ ({{hashes:md5}})"},
                {"t": "InitiatingProcessSHA256 in~ ({{hashes:sha256}})"},
                {"t": "InitiatingProcessSHA1 in~ ({{hashes:sha1}})"},
                {"t": "InitiatingProcessMD5 in~ ({{hashes:md5}})"}
              ]
            },
            {"t": "| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 10), Paths = make_set(FolderPath, 10), RunBy = make_set(InitiatingProcessFileName, 10) by DeviceName, FileName, SHA1, SHA256, SourceTable"},
            {"t": "| order by FirstSeen asc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "How far back you can search depends on your retention.",
            "Fill in a hash: without one this summarises every file event, which is very large.",
            "Microsoft notes that SHA256 is usually not filled in for some events. Search the SHA-1 as well when you have it."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table",
            "https://learn.microsoft.com/en-us/kusto/query/union-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {
              "t": "| filter",
              "any": [
                {"t": "action_file_sha256 in ({{hashes:sha256}})"},
                {"t": "action_process_image_sha256 in ({{hashes:sha256}})"},
                {"t": "action_module_sha256 in ({{hashes:sha256}})"},
                {"t": "actor_process_image_sha256 in ({{hashes:sha256}})"},
                {"t": "action_file_md5 in ({{hashes:md5}})"},
                {"t": "action_process_image_md5 in ({{hashes:md5}})"},
                {"t": "action_module_md5 in ({{hashes:md5}})"},
                {"t": "actor_process_image_md5 in ({{hashes:md5}})"}
              ]
            },
            {"t": "| comp count() as events, min(_time) as first_seen, max(_time) as last_seen, values(action_file_path) as file_paths, values(action_process_image_path) as process_paths, values(actor_process_image_name) as run_by by agent_hostname"},
            {"t": "| sort asc first_seen"}
          ],
          "limits": [
            "Needs the Cortex agent on the host.",
            "xdr_data has no plain SHA-1 field, so SHA-1 values are not searched.",
            "Fill in a hash: without one this counts every event."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://github.com/demisto/content/blob/master/Packs/CortexXDR/Playbooks/playbook-Cortex_XDR_-_Search_and_Compare_Process_Executions_-_XQL_Engine.yml",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/filter",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.process.tree", "endpoint.network.by-indicator", "email.message.recipients"]
    },
    {
      "id": "endpoint.network.by-indicator",
      "title": "Devices that contacted an IP, domain, or URL",
      "keywords": ["connection", "c2", "beacon", "network", "ip", "domain", "url", "ioc", "who connected", "blast radius"],
      "attack": ["T1071.001"],
      "shows": "Devices and processes that connected, or tried to connect, to the indicators.",
      "lookFor": ["A process that has no reason to use the network.", "Regular intervals, which can mean a beacon.", "The first device to connect."],
      "falsePositives": ["Browsers loading content from shared hosting and CDNs.", "Security tools checking the indicator."],
      "params": [
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "domains", "type": "domain", "label": "Domains", "list": true, "hint": "Subdomains match too."},
        {"id": "urls", "type": "url", "label": "URLs", "list": true},
        {"id": "hosts", "type": "host", "label": "Hosts", "list": true, "hint": "Device names. A short name is enough in KQL. Cortex needs the name as the agent reports it."},
        {"id": "time", "type": "timerange", "default": "7d"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:DeviceNetworkEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {
              "t": "| where",
              "any": [
                {"t": "RemoteIP in ({{ips}})", "when": "ips"},
                {"t": "RemoteUrl has_any ({{domains}})", "when": "domains"},
                {"t": "RemoteUrl has_any ({{urls}})", "when": "urls"}
              ]
            },
            {"t": "| summarize Connections = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Actions = make_set(ActionType, 10), Ports = make_set(RemotePort, 20), CommandLines = make_set(InitiatingProcessCommandLine, 5) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, RemoteIP, RemoteUrl"},
            {"t": "| order by FirstSeen asc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "Needs the Defender XDR connector to send device tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "RemoteUrl often holds only a host name, so a full URL may not match. Add its domain."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:DeviceNetworkEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {
              "t": "| where",
              "any": [
                {"t": "RemoteIP in ({{ips}})", "when": "ips"},
                {"t": "RemoteUrl has_any ({{domains}})", "when": "domains"},
                {"t": "RemoteUrl has_any ({{urls}})", "when": "urls"}
              ]
            },
            {"t": "| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 10), Ports = make_set(RemotePort, 20), CommandLines = make_set(InitiatingProcessCommandLine, 5) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, RemoteIP, RemoteUrl"},
            {"t": "| order by FirstSeen asc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "How far back you can search depends on your retention.",
            "RemoteUrl often holds only a host name, so a full URL may not match. Add its domain."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {"t": "| filter action_remote_ip != null or action_external_hostname != null or dns_query_name != null"},
            {
              "t": "| filter",
              "any": [
                {"t": "action_remote_ip in ({{ips}})", "when": "ips"},
                {"t": "action_external_hostname contains {{domains}}", "each": "domains"},
                {"t": "dns_query_name contains {{domains}}", "each": "domains"}
              ]
            },
            {"t": "| comp count() as events, min(_time) as first_seen, max(_time) as last_seen, values(action_remote_port) as ports by agent_hostname, actor_process_image_name, actor_effective_username, action_remote_ip, action_external_hostname, dns_query_name"},
            {"t": "| sort asc first_seen"}
          ],
          "limits": [
            "Needs the Cortex agent on the host.",
            "xdr_data has no URL field, so URLs are not searched. Add the domain.",
            "A domain is matched anywhere in the name, so evil.com also matches notevil.com."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://github.com/demisto/content/blob/master/Packs/CortexXDR/Playbooks/playbook-Cortex_XDR_-_Search_and_Compare_Process_Executions_-_XQL_Engine.yml",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/filter",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.process.tree", "network.traffic.by-indicator", "endpoint.file.by-hash"]
    },
    {
      "id": "endpoint.persistence.changes",
      "title": "New services, scheduled tasks, and run keys",
      "keywords": ["persistence", "autorun", "run key", "service", "scheduled task", "registry", "startup"],
      "attack": ["T1543.003", "T1053.005", "T1547.001"],
      "shows": "New or changed services, scheduled tasks, and Run keys.",
      "lookFor": [
        "A program in a user-writable folder, or a script host with an encoded command.",
        "Names that imitate Windows components.",
        "A change soon after a suspicious process or sign-in."
      ],
      "falsePositives": ["Software installs and updates.", "Management and security agents."],
      "params": [
        {"id": "hosts", "type": "host", "label": "Hosts", "list": true, "hint": "Device names. A short name is enough in KQL. Cortex needs the name as the agent reports it."},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "winEvents", "type": "toggle", "label": "Use Windows Security events instead", "hint": "SecurityEvent table, for hosts without Defender for Endpoint.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "union", "unless": "winEvents"},
            {"t": "({{table:DeviceEvents}} | where {{time:TimeGenerated}} | where ActionType == \"ScheduledTaskCreated\"),", "unless": "winEvents"},
            {"t": "({{table:DeviceRegistryEvents}} | where {{time:TimeGenerated}} | where ActionType == \"RegistryValueSet\" | where RegistryKey has_any (@\"\\CurrentVersion\\Run\", @\"\\CurrentVersion\\RunOnce\", @\"\\CurrentControlSet\\Services\"))", "unless": "winEvents"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts", "unless": "winEvents"},
            {"t": "| project TimeGenerated, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, FileName, AdditionalFields, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine", "unless": "winEvents"},
            {"t": "| order by TimeGenerated desc", "unless": "winEvents"},
            {"t": "{{table:SecurityEvent}}", "when": ["winEvents"]},
            {"t": "| where {{time:TimeGenerated}}", "when": ["winEvents"]},
            {"t": "| where EventID in (4697, 4698, 4702)", "when": ["winEvents"]},
            {"t": "| where Computer has_any ({{hosts}})", "when": ["winEvents", "hosts"]},
            {"t": "| project TimeGenerated, Computer, EventID, Activity, SubjectAccount, ServiceName, ServiceFileName, EventData", "when": ["winEvents"]},
            {"t": "| order by TimeGenerated desc", "when": ["winEvents"]}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "Needs the Defender XDR connector to send device tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Services are seen through their registry keys. Scheduled task changes after creation are not included.",
            "Windows events 4697, 4698, and 4702 appear only if the matching audit policy is on."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceregistryevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4702",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/scheduled%20task%20creation.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "union"},
            {"t": "({{table:DeviceEvents}} | where {{time:Timestamp}} | where ActionType == \"ScheduledTaskCreated\"),"},
            {"t": "({{table:DeviceRegistryEvents}} | where {{time:Timestamp}} | where ActionType == \"RegistryValueSet\" | where RegistryKey has_any (@\"\\CurrentVersion\\Run\", @\"\\CurrentVersion\\RunOnce\", @\"\\CurrentControlSet\\Services\"))"},
            {"t": "| where DeviceName has_any ({{hosts}})", "when": "hosts"},
            {"t": "| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, FileName, AdditionalFields, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Endpoint on the device.",
            "How far back you can search depends on your retention.",
            "Services are seen through their registry keys. Scheduled task changes after creation are not included.",
            "Defender does not record every registry change."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/scheduled%20task%20creation.yaml",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/qakbot-campaign-registry-edit.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| dataset = {{table:xdr_data}}"},
            {"t": "| filter agent_hostname in ({{hosts}})", "when": "hosts"},
            {"t": "| filter action_registry_key_name contains \"\\CurrentVersion\\Run\" or action_registry_key_name contains \"\\CurrentControlSet\\Services\" or action_evtlog_event_id in (4697, 4698, 4702) or (action_process_image_name in (\"schtasks.exe\", \"sc.exe\") and action_process_image_command_line contains \"create\")"},
            {"t": "| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, actor_process_image_command_line, action_registry_key_name, action_registry_value_name, action_registry_data, action_evtlog_event_id, action_evtlog_message, action_process_image_command_line"},
            {"t": "| sort desc _time"}
          ],
          "limits": [
            "Needs the Cortex agent on the host.",
            "Registry rows are not limited to writes. Check what the process did.",
            "Event IDs need Windows event collection and the matching audit policy.",
            "Tasks made without schtasks.exe or an event show up only if their registry or event data is collected."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://github.com/demisto/content/blob/master/Packs/CortexXDR/Playbooks/playbook-Cortex_XDR_-_Search_and_Compare_Process_Executions_-_XQL_Engine.yml",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/filter",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["endpoint.process.tree", "endpoint.process.commandline", "endpoint.file.by-hash"]
    }
  ]
});
