// Identity recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-identity', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "identity.signin.overview",
      "title": "Sign-ins for a user",
      "keywords": [
        "sign in",
        "logged in",
        "signin",
        "sign-in",
        "login",
        "logon",
        "log in",
        "aad",
        "entra",
        "azure ad",
        "authentication",
        "where",
        "location"
      ],
      "attack": ["T1078.004"],
      "shows": "A user's sign-ins: when, from where, to which application, and the result. Works with nothing filled in; each value narrows it.",
      "lookFor": [
        "A country, IP address, or user agent the user does not normally use.",
        "Failures followed by a success from the same IP address.",
        "Success with single-factor authentication where you expect MFA.",
        "The same session ID seen from different IP addresses, which can mean a stolen token."
      ],
      "falsePositives": [
        "VPN, proxy, or mobile carrier addresses that place the user in another country.",
        "Travel, or a new device.",
        "Applications that retry with an expired password."
      ],
      "params": [
        {"id": "users", "type": "user", "list": true, "label": "Users", "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "ips", "type": "ip", "list": true, "label": "IP addresses"},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "okOnly", "type": "toggle", "label": "Only successful"},
        {"id": "nonInteractive", "type": "toggle", "label": "Include non-interactive sign-ins", "hint": "Token use and token replay show up here. Much more data.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:SigninLogs}}", "unless": "nonInteractive"},
            {"t": "union {{table:SigninLogs}}, {{table:AADNonInteractiveUserSignInLogs}}", "when": "nonInteractive"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where UserPrincipalName in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| where ResultType == \"0\"", "when": "okOnly"},
            {"t": "| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ResultDescription, ConditionalAccessStatus, AuthenticationRequirement, RiskLevelDuringSignIn, UserAgent, SessionId, CorrelationId, Type"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "SigninLogs holds interactive sign-ins only. Include non-interactive sign-ins to see token use.",
            "Needs the Microsoft Entra ID data connector to send these tables to your workspace.",
            "Risk columns show \"hidden\" without Entra ID P2.",
            "In the non-interactive table, Microsoft describes ResultType and Location differently. Check a few rows before you trust \"Only successful\" or the location there."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EntraIdSignInEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| where ErrorCode == 0", "when": "okOnly"},
            {"t": "| project Timestamp, AccountUpn, IPAddress, Country, City, Application, ErrorCode, ConditionalAccessStatus, AuthenticationRequirement, RiskLevelDuringSignIn, LogonType, DeviceName, OSPlatform, Browser, UserAgent, SessionId, CorrelationId"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Holds interactive and non-interactive sign-ins together.",
            "Needs a Microsoft Entra ID P2 licence.",
            "How far back you can search depends on your retention.",
            "This table replaced AADSignInEventsBeta. Old saved queries may still use that name.",
            "ConditionalAccessStatus is a number: 0 applied, 1 failed to apply, 2 not applied."
          ],
          "docs": ["https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table"],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:authentication_story}}"},
            {"t": "| filter auth_identity in ({{users}})", "when": "users"},
            {"t": "| filter action_local_ip in ({{ips}}) or action_remote_ip in ({{ips}})", "when": "ips"},
            {"t": "| filter auth_outcome in (\"SUCCESS\", \"sucess\")", "when": "okOnly"},
            {"t": "| fields _time, auth_identity, action_local_ip, action_remote_ip, action_country, auth_outcome, auth_outcome_reason, auth_service, auth_method, auth_server, auth_client, auth_is_interactive, auth_mfa_needed, _vendor, _product"},
            {"t": "| sort desc _time"}
          ],
          "limits": [
            "Shows only the sign-in sources your tenant sends to Cortex. It can include more than Entra ID, and interactive and non-interactive sign-ins.",
            "auth_identity can be a UPN or domain\\user, depending on the source. If nothing matches, try the other form, or mark a pattern such as *name*.",
            "Which of action_local_ip and action_remote_ip holds the client address depends on the source, so both are searched.",
            "The vendor spells the success value two ways (\"SUCCESS\" in an example, \"sucess\" in the field list), so both are searched.",
            "The field names are from the xdr_data schema. That every one is exposed by this preset has not been confirmed in a tenant."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/cortex-xdr/reference-and-developer-docs/cortex-xdr-xql/get-started-with-xql/datasets-and-presets",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/config",
            "https://www.paloaltonetworks.com/blog/security-operations/demystifying-impossible-traveler-detection/"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.baseline", "identity.signin.by-ip", "identity.account.changes"]
    },
    {
      "id": "identity.signin.by-ip",
      "title": "Accounts seen from these IPs",
      "keywords": ["ip", "sign in", "login", "who used", "shared ip", "attacker ip", "blast radius", "entra"],
      "attack": ["T1078.004"],
      "shows": "Every account that signed in, or tried to, from the IP addresses, with how often and when. With no IP filled in it lists every account and IP pair, so fill one in.",
      "lookFor": [
        "More than one account from the same address, especially accounts with nothing in common.",
        "An account with successes from an address that mostly produces failures.",
        "A first-seen time close to the alert."
      ],
      "falsePositives": ["Office, VPN, and proxy exit addresses that many users share.", "Mobile carrier addresses that change hands."],
      "params": [
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "okOnly", "type": "toggle", "label": "Only successful"},
        {"id": "nonInteractive", "type": "toggle", "label": "Include non-interactive sign-ins", "hint": "Token use and token replay show up here. Much more data.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:SigninLogs}}", "unless": "nonInteractive"},
            {"t": "union {{table:SigninLogs}}, {{table:AADNonInteractiveUserSignInLogs}}", "when": "nonInteractive"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where UserPrincipalName in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| where ResultType == \"0\"", "when": "okOnly"},
            {"t": "| summarize Attempts = count(), Successes = countif(ResultType == \"0\"), Failures = countif(ResultType != \"0\"), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Apps = make_set(AppDisplayName, 20), ResultCodes = make_set(ResultType, 20) by UserPrincipalName, IPAddress"},
            {"t": "| order by Successes desc, Attempts desc"}
          ],
          "limits": [
            "SigninLogs holds interactive sign-ins only. Include non-interactive sign-ins to see token use.",
            "Needs the Microsoft Entra ID data connector to send these tables to your workspace.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "In the non-interactive table, Microsoft describes ResultType differently. Check a few rows before you trust success counts there."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EntraIdSignInEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| where ErrorCode == 0", "when": "okOnly"},
            {"t": "| summarize Attempts = count(), Successes = countif(ErrorCode == 0), Failures = countif(ErrorCode != 0), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Apps = make_set(Application, 20), ResultCodes = make_set(ErrorCode, 20) by AccountUpn, IPAddress"},
            {"t": "| order by Successes desc, Attempts desc"}
          ],
          "limits": ["Needs a Microsoft Entra ID P2 licence.", "How far back you can search depends on your retention."],
          "docs": ["https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table"],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:authentication_story}}"},
            {"t": "| filter auth_identity in ({{users}})", "when": "users"},
            {"t": "| filter action_local_ip in ({{ips}}) or action_remote_ip in ({{ips}})", "when": "ips"},
            {"t": "| filter auth_outcome in (\"SUCCESS\", \"sucess\")", "when": "okOnly"},
            {"t": "| comp count() as attempts, min(_time) as first_seen, max(_time) as last_seen, values(auth_outcome) as outcomes, values(auth_service) as services by auth_identity, action_local_ip, action_remote_ip"},
            {"t": "| sort desc attempts"}
          ],
          "limits": [
            "Shows only the sign-in sources your tenant sends to Cortex.",
            "auth_identity can be a UPN or domain\\user, depending on the source. If nothing matches, try the other form, or mark a pattern such as *name*.",
            "The field names are from the xdr_data schema. That every one is exposed by this preset has not been confirmed in a tenant."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/presets",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/config"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.overview", "identity.signin.failures", "endpoint.network.by-indicator"]
    },
    {
      "id": "identity.signin.failures",
      "title": "Failed sign-ins (spray, brute force)",
      "keywords": ["password spray", "brute force", "failed login", "lockout", "credential stuffing", "sign in failure"],
      "attack": ["T1110.001", "T1110.003", "T1110.004"],
      "shows": "Failed sign-ins grouped by IP address and user, with the successes beside them.",
      "lookFor": [
        "One address with failures across many accounts (spray).",
        "Many failures for one account (brute force).",
        "Any success from an address or account that was failing."
      ],
      "falsePositives": [
        "A stored old password on a phone or service that keeps retrying.",
        "MFA prompts and Conditional Access blocks, which count as non-zero result codes.",
        "A shared office address where several people mistype."
      ],
      "params": [
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "time", "type": "timerange", "default": "24h"},
        {"id": "spray", "type": "toggle", "label": "One row per IP (spray view)", "hint": "Counts how many accounts each address tried."},
        {"id": "passwordOnly", "type": "toggle", "label": "Only count wrong password and lockout", "hint": "Error codes 50126 and 50053. Leaves out MFA prompts and other interruptions.", "platforms": ["sentinel", "defender"]},
        {"id": "nonInteractive", "type": "toggle", "label": "Include non-interactive sign-ins", "hint": "Token use and token replay show up here. Much more data.", "platforms": ["sentinel"]}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:SigninLogs}}", "unless": "nonInteractive"},
            {"t": "union {{table:SigninLogs}}, {{table:AADNonInteractiveUserSignInLogs}}", "when": "nonInteractive"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where UserPrincipalName in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| extend Failed = ResultType != \"0\"", "unless": "passwordOnly"},
            {"t": "| extend Failed = ResultType in (\"50126\", \"50053\")", "when": "passwordOnly"},
            {"t": "| summarize Failures = countif(Failed), Successes = countif(ResultType == \"0\"), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), ResultCodes = make_set(ResultType, 20) by IPAddress, UserPrincipalName", "unless": "spray"},
            {"t": "| summarize Failures = countif(Failed), Successes = countif(ResultType == \"0\"), Users = dcount(UserPrincipalName), FailedUsers = dcountif(UserPrincipalName, Failed), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by IPAddress", "when": "spray"},
            {"t": "| where Failures > 0"},
            {"t": "| order by Failures desc", "unless": "spray"},
            {"t": "| order by FailedUsers desc, Failures desc", "when": "spray"}
          ],
          "limits": [
            "SigninLogs holds interactive sign-ins only. Include non-interactive sign-ins to see token use.",
            "Needs the Microsoft Entra ID data connector to send these tables to your workspace.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "In the non-interactive table, Microsoft describes ResultType differently. Check a few rows before you trust success counts there.",
            "Smart lockout can answer with 50053 for a blocked address as well as a locked account."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs",
            "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EntraIdSignInEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| extend Failed = ErrorCode != 0", "unless": "passwordOnly"},
            {"t": "| extend Failed = ErrorCode in (50126, 50053)", "when": "passwordOnly"},
            {"t": "| summarize Failures = countif(Failed), Successes = countif(ErrorCode == 0), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), ResultCodes = make_set(ErrorCode, 20) by IPAddress, AccountUpn", "unless": "spray"},
            {"t": "| summarize Failures = countif(Failed), Successes = countif(ErrorCode == 0), Users = dcount(AccountUpn), FailedUsers = dcountif(AccountUpn, Failed), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by IPAddress", "when": "spray"},
            {"t": "| where Failures > 0"},
            {"t": "| order by Failures desc", "unless": "spray"},
            {"t": "| order by FailedUsers desc, Failures desc", "when": "spray"}
          ],
          "limits": ["Needs a Microsoft Entra ID P2 licence.", "How far back you can search depends on your retention."],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table",
            "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:authentication_story}}"},
            {"t": "| filter auth_identity in ({{users}})", "when": "users"},
            {"t": "| filter action_local_ip in ({{ips}}) or action_remote_ip in ({{ips}})", "when": "ips"},
            {"t": "| alter is_failure = if(auth_outcome = \"fail\", 1, 0), is_success = if(auth_outcome in (\"SUCCESS\", \"sucess\"), 1, 0)"},
            {"t": "| comp sum(is_failure) as failures, sum(is_success) as successes, min(_time) as first_seen, max(_time) as last_seen by action_local_ip, action_remote_ip, auth_identity", "unless": "spray"},
            {"t": "| comp sum(is_failure) as failures, sum(is_success) as successes, count_distinct(auth_identity) as users, min(_time) as first_seen, max(_time) as last_seen by action_local_ip, action_remote_ip", "when": "spray"},
            {"t": "| filter failures > 0"},
            {"t": "| sort desc failures", "unless": "spray"},
            {"t": "| sort desc users, desc failures", "when": "spray"}
          ],
          "limits": [
            "Shows only the sign-in sources your tenant sends to Cortex.",
            "auth_identity can be a UPN or domain\\user, depending on the source. If nothing matches, try the other form, or mark a pattern such as *name*.",
            "The field names are from the xdr_data schema. That every one is exposed by this preset has not been confirmed in a tenant.",
            "The vendor documents the failure value as \"fail\". Sources that report another value are not counted.",
            "In the spray view, users counts every account the address tried, not only the failed ones."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/presets",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/config",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/if",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/sum"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.by-ip", "identity.signin.overview", "identity.account.changes"]
    },
    {
      "id": "identity.signin.baseline",
      "title": "A user's usual sign-ins against the alert window",
      "keywords": ["baseline", "normal", "usual", "new location", "new device", "impossible travel", "anomaly", "compare"],
      "attack": ["T1078.004"],
      "shows": "Counts a user's sign-ins by IP, country, app, and device, before the alert window and inside it, and marks what is new.",
      "lookFor": [
        "Rows marked new: an address, country, application, or client not seen before the window.",
        "A new client together with a new country is stronger than either alone."
      ],
      "falsePositives": [
        "A new laptop, browser update, or phone changes the user agent.",
        "Travel, VPN changes, and mobile networks.",
        "A short history makes everything look new."
      ],
      "params": [
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "time", "type": "timerange", "default": "30d"},
        {"id": "window", "type": "timerange", "label": "Alert window", "hint": "The part of the time range to compare with everything before it.", "default": "24h"},
        {"id": "newOnly", "type": "toggle", "label": "Only what is new in the alert window"},
        {"id": "nonInteractive", "type": "toggle", "label": "Include non-interactive sign-ins", "hint": "Token use and token replay show up here. Much more data.", "platforms": ["sentinel"]},
        {"id": "okOnly", "type": "toggle", "label": "Only successful"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:SigninLogs}}", "unless": "nonInteractive"},
            {"t": "union {{table:SigninLogs}}, {{table:AADNonInteractiveUserSignInLogs}}", "when": "nonInteractive"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where UserPrincipalName in~ ({{users}})", "when": "users"},
            {"t": "| where ResultType == \"0\"", "when": "okOnly"},
            {"t": "| extend InWindow = {{window:TimeGenerated}}"},
            {"t": "| summarize Before = countif(not(InWindow)), InAlertWindow = countif(InWindow), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName, IPAddress, Location, AppDisplayName, UserAgent"},
            {"t": "| extend NewInWindow = Before == 0 and InAlertWindow > 0"},
            {"t": "| where NewInWindow", "when": "newOnly"},
            {"t": "| order by NewInWindow desc, InAlertWindow desc, Before desc"}
          ],
          "limits": [
            "SigninLogs holds interactive sign-ins only. Include non-interactive sign-ins to see token use.",
            "Needs the Microsoft Entra ID data connector to send these tables to your workspace.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "In the non-interactive table, Microsoft describes ResultType differently. Check a few rows before you trust success counts there.",
            "The alert window must lie inside the time range."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EntraIdSignInEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {"t": "| where ErrorCode == 0", "when": "okOnly"},
            {"t": "| extend InWindow = {{window:Timestamp}}"},
            {"t": "| summarize Before = countif(not(InWindow)), InAlertWindow = countif(InWindow), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by AccountUpn, IPAddress, Country, Application, OSPlatform, Browser"},
            {"t": "| extend NewInWindow = Before == 0 and InAlertWindow > 0"},
            {"t": "| where NewInWindow", "when": "newOnly"},
            {"t": "| order by NewInWindow desc, InAlertWindow desc, Before desc"}
          ],
          "limits": [
            "Needs a Microsoft Entra ID P2 licence.",
            "How far back you can search depends on your retention.",
            "The alert window must lie inside the time range."
          ],
          "docs": ["https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table"],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "cortex": {
          "lines": [
            {"t": "config {{time}}"},
            {"t": "| preset = {{table:authentication_story}}"},
            {"t": "| filter auth_identity in ({{users}})", "when": "users"},
            {"t": "| filter auth_outcome in (\"SUCCESS\", \"sucess\")", "when": "okOnly"},
            {"t": "| alter in_window = if({{window:_time}}, 1, 0)"},
            {"t": "| comp sum(in_window) as in_alert_window, count() as total, min(_time) as first_seen, max(_time) as last_seen by auth_identity, action_local_ip, action_remote_ip, action_country, auth_client"},
            {"t": "| alter before_window = subtract(total, in_alert_window)"},
            {"t": "| filter before_window = 0", "when": "newOnly"},
            {"t": "| sort desc in_alert_window"}
          ],
          "limits": [
            "Shows only the sign-in sources your tenant sends to Cortex.",
            "auth_identity can be a UPN or domain\\user, depending on the source. If nothing matches, try the other form, or mark a pattern such as *name*.",
            "The field names are from the xdr_data schema. That every one is exposed by this preset has not been confirmed in a tenant.",
            "The alert window must lie inside the time range."
          ],
          "docs": [
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields",
            "https://cortex-docs.paloaltonetworks.com/xql-schema-reference/xdr-data-fields-by-actor/action-actor",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/presets",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/comp",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/config",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/timestamp_diff",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/parse_timestamp",
            "https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/subtract"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.overview", "identity.account.changes", "identity.app.consent"]
    },
    {
      "id": "identity.account.changes",
      "title": "MFA, password, and role changes",
      "keywords": ["mfa", "authentication method", "security info", "password reset", "role", "privilege", "admin", "persistence", "audit"],
      "attack": ["T1098", "T1098.003", "T1098.005", "T1556.006"],
      "shows": "Changes to how accounts sign in and what they can do: MFA methods, passwords, and directory roles.",
      "lookFor": [
        "A new MFA method or phone number soon after a risky sign-in.",
        "A password reset followed by a sign-in from a new address.",
        "A role added outside your change process, or by an account that does not normally grant roles."
      ],
      "falsePositives": ["New starters registering MFA.", "Help desk resets.", "Privileged Identity Management activations, which add and remove roles every day."],
      "params": [
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "time", "type": "timerange", "default": "7d"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:AuditLogs}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where OperationName has_any (\"security info\", \"Reset password\", \"Reset user password\", \"Change user password\", \"Change password\", \"Strong Authentication\", \"Add member to role\", \"Add eligible member to role\", \"Remove member from role\", \"StsRefreshTokenValidFrom\")"},
            {"t": "| where tostring(InitiatedBy.user.userPrincipalName) in~ ({{users}}) or tostring(TargetResources) has_any ({{users}})", "when": "users"},
            {"t": "| where tostring(InitiatedBy.user.ipAddress) in ({{ips}})", "when": "ips"},
            {"t": "| project TimeGenerated, OperationName, Result, ResultReason, Actor = tostring(InitiatedBy.user.userPrincipalName), ActorApp = tostring(InitiatedBy.app.displayName), ActorIP = tostring(InitiatedBy.user.ipAddress), Target = tostring(TargetResources[0].userPrincipalName), TargetName = tostring(TargetResources[0].displayName), Changes = TargetResources[0].modifiedProperties, CorrelationId"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs Entra ID audit logs in the workspace.",
            "On-premises Active Directory changes are not here.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs",
            "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/AccountMFAModifications.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:CloudAppEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where ActionType has_any (\"password\", \"member to role\", \"member from role\", \"StsRefreshTokenValidFrom\", \"Strong Authentication\") or (ActionType == \"Update user.\" and RawEventData has \"StrongAuthenticationPhoneAppDetail\")"},
            {"t": "| where RawEventData has_any ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| project Timestamp, ActionType, Application, AccountDisplayName, IPAddress, CountryCode, ObjectName, RawEventData"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Cloud Apps with the Microsoft 365 or Azure connector.",
            "Action names in this table come from the source and vary. MFA method changes often appear only as \"Update user.\" with details in RawEventData.",
            "The Sentinel query is the more complete one when AuditLogs is available."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table",
            "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/riskySignInToNewMFAMethod.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.overview", "identity.app.consent", "email.mailbox.rules"],
      "gaps": {
        "cortex": "Entra audit events need their own integration, and its field names are not verified. Use the Entra audit log."
      }
    },
    {
      "id": "identity.app.consent",
      "title": "App consent grants and new app credentials",
      "keywords": ["oauth", "consent", "application", "service principal", "client secret", "certificate", "app registration", "illicit consent"],
      "attack": ["T1098.001", "T1528"],
      "shows": "Consent and permission grants, new service principals, and new secrets, certificates, or owners on applications.",
      "lookFor": [
        "Consent to an unknown application, especially with mail, files, or offline_access permissions.",
        "A credential added to an application that already has high permissions.",
        "Consent right after a phishing click or a risky sign-in."
      ],
      "falsePositives": [
        "Deploying a new business application.",
        "Planned secret and certificate rotation.",
        "First-party Microsoft service principals being created."
      ],
      "params": [
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "apps", "type": "text", "label": "Application names or IDs", "list": true, "hint": "One per line."},
        {"id": "time", "type": "timerange", "default": "30d"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:AuditLogs}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where OperationName has_any (\"Consent to application\", \"Add delegated permission grant\", \"Add app role assignment grant to user\", \"Add app role assignment to service principal\", \"Add service principal\", \"Certificates and secrets management\", \"Add owner to application\", \"Add owner to service principal\")"},
            {"t": "| where tostring(InitiatedBy.user.userPrincipalName) in~ ({{users}}) or tostring(TargetResources) has_any ({{users}})", "when": "users"},
            {"t": "| where tostring(TargetResources) has_any ({{apps}})", "when": "apps"},
            {"t": "| project TimeGenerated, OperationName, Result, Actor = tostring(InitiatedBy.user.userPrincipalName), ActorApp = tostring(InitiatedBy.app.displayName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName), Changes = TargetResources[0].modifiedProperties, CorrelationId"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs Entra ID audit logs in the workspace.",
            "One consent writes several rows with the same CorrelationId.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs",
            "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities",
            "https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-app-consent",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/ConsentToApplicationDiscovery.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:CloudAppEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where ActionType has_any (\"Consent to application\", \"Add delegated permission grant\", \"Add app role assignment grant to user\", \"Add app role assignment to service principal\", \"Add service principal\", \"Certificates and secrets management\", \"Add owner to application\", \"Add owner to service principal\")"},
            {"t": "| where RawEventData has_any ({{users}})", "when": "users"},
            {"t": "| where RawEventData has_any ({{apps}}) or ObjectName has_any ({{apps}})", "when": "apps"},
            {"t": "| project Timestamp, ActionType, AccountDisplayName, IPAddress, CountryCode, UserAgent, ObjectName, ActivityObjects, RawEventData"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Cloud Apps with the Microsoft 365 or Azure connector.",
            "Action names in this table come from the source and can carry extra punctuation."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table",
            "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/NewAppOrServicePrincipalCredential%5BNobelium%5D.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.overview", "email.url.clicks", "identity.account.changes"],
      "gaps": {
        "cortex": "Entra audit events need their own integration, and its field names are not verified. Use the Entra audit log."
      }
    }
  ]
});
