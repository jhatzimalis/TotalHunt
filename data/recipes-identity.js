// Identity recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-identity', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "identity.signin.overview",
      "title": "Sign-ins for a user",
      "keywords": ["sign in", "logged in", "signin", "sign-in", "login", "logon", "log in", "aad", "entra", "azure ad", "authentication", "where", "location"],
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
        { "id": "users", "type": "user", "list": true, "label": "Users", "hint": "User principal names. Paste a list as it is, defanged or not." },
        { "id": "ips", "type": "ip", "list": true, "label": "IP addresses" },
        { "id": "time", "type": "timerange", "default": "7d" },
        { "id": "okOnly", "type": "toggle", "label": "Only successful" },
        { "id": "nonInteractive", "type": "toggle", "label": "Include non-interactive sign-ins", "hint": "Token use and token replay show up here. Much more data.", "platforms": ["sentinel"] }
      ],
      "variants": {
        "sentinel": {
          "lines": [
            { "t": "{{table:SigninLogs}}", "unless": "nonInteractive" },
            { "t": "union {{table:SigninLogs}}, {{table:AADNonInteractiveUserSignInLogs}}", "when": "nonInteractive" },
            { "t": "| where {{time:TimeGenerated}}" },
            { "t": "| where UserPrincipalName in~ ({{users}})", "when": "users" },
            { "t": "| where IPAddress in ({{ips}})", "when": "ips" },
            { "t": "| where ResultType == \"0\"", "when": "okOnly" },
            { "t": "| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ResultDescription, ConditionalAccessStatus, AuthenticationRequirement, RiskLevelDuringSignIn, UserAgent, SessionId, CorrelationId, Type" },
            { "t": "| order by TimeGenerated desc" }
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
            { "t": "{{table:EntraIdSignInEvents}}" },
            { "t": "| where {{time:Timestamp}}" },
            { "t": "| where AccountUpn in~ ({{users}})", "when": "users" },
            { "t": "| where IPAddress in ({{ips}})", "when": "ips" },
            { "t": "| where ErrorCode == 0", "when": "okOnly" },
            { "t": "| project Timestamp, AccountUpn, IPAddress, Country, City, Application, ErrorCode, ConditionalAccessStatus, AuthenticationRequirement, RiskLevelDuringSignIn, LogonType, DeviceName, OSPlatform, Browser, UserAgent, SessionId, CorrelationId" },
            { "t": "| order by Timestamp desc" }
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
            { "t": "config {{time}}" },
            { "t": "| preset = {{table:authentication_story}}" },
            { "t": "| filter auth_identity in ({{users}})", "when": "users" },
            { "t": "| filter action_local_ip in ({{ips}}) or action_remote_ip in ({{ips}})", "when": "ips" },
            { "t": "| filter auth_outcome in (\"SUCCESS\", \"sucess\")", "when": "okOnly" },
            { "t": "| fields _time, auth_identity, action_local_ip, action_remote_ip, action_country, auth_outcome, auth_outcome_reason, auth_service, auth_method, auth_server, auth_client, auth_is_interactive, auth_mfa_needed, _vendor, _product" },
            { "t": "| sort desc _time" }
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
      "next": ["identity.signin.by-ip", "identity.account.changes"]
    }
  ]
});
