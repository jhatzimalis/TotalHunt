// Email recipes. Between the parentheses is strict JSON in the backup format (ECOSYSTEM.md section 9).
// Table and field names are from the vendor pages in "docs", checked on the "checked" date.
totalhuntData('recipes-email', {
  "schemaVersion": 1,
  "recipes": [
    {
      "id": "email.message.trace",
      "title": "Trace messages",
      "keywords": ["mail", "phishing", "sender", "subject", "delivered", "message trace", "url in email"],
      "attack": ["T1566"],
      "shows": "Messages by sender, recipient, subject, or a URL inside them, with the verdict and where each one ended up.",
      "lookFor": [
        "Delivered or junked messages with a phish or malware verdict.",
        "A sender domain that looks like yours or a partner's.",
        "Failed SPF, DKIM, or DMARC in AuthenticationDetails."
      ],
      "falsePositives": ["Newsletters and bulk mail with similar subjects.", "Security-training simulations."],
      "params": [
        {"id": "senders", "type": "email", "label": "Senders", "list": true, "hint": "Matches the From address and the envelope sender."},
        {"id": "recipients", "type": "email", "label": "Recipients", "list": true},
        {"id": "subjects", "type": "text", "label": "Subject contains", "list": true, "hint": "One phrase per line."},
        {"id": "urls", "type": "url", "label": "URLs", "list": true, "hint": "The full URL, exactly. A URL domain matches more."},
        {"id": "domains", "type": "domain", "label": "URL domains", "list": true},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "delivered", "type": "toggle", "label": "Only delivered or junked"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:EmailEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {
              "t": "| where",
              "any": [
                {"t": "SenderFromAddress in~ ({{senders}})", "when": "senders"},
                {"t": "SenderMailFromAddress in~ ({{senders}})", "when": "senders"}
              ]
            },
            {"t": "| where RecipientEmailAddress in~ ({{recipients}})", "when": "recipients"},
            {
              "t": "| where",
              "any": [
                {"t": "Subject contains {{subjects}}", "each": "subjects"}
              ]
            },
            {
              "t": "| where NetworkMessageId in (({{table:EmailUrlInfo}} | where {{time:TimeGenerated}} | where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "UrlDomain in~ ({{domains}})", "when": "domains"}
              ],
              "end": "| project NetworkMessageId))"
            },
            {"t": "| where DeliveryAction in (\"Delivered\", \"Junked\")", "when": "delivered"},
            {"t": "| project TimeGenerated, SenderFromAddress, SenderMailFromAddress, SenderIPv4, RecipientEmailAddress, Subject, EmailDirection, DeliveryAction, DeliveryLocation, LatestDeliveryLocation, ThreatTypes, DetectionMethods, AuthenticationDetails, UrlCount, AttachmentCount, NetworkMessageId"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs the Defender XDR connector to send the email tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "DeliveryLocation is where the message first landed. LatestDeliveryLocation shows later moves."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailurlinfo"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EmailEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {
              "t": "| where",
              "any": [
                {"t": "SenderFromAddress in~ ({{senders}})", "when": "senders"},
                {"t": "SenderMailFromAddress in~ ({{senders}})", "when": "senders"}
              ]
            },
            {"t": "| where RecipientEmailAddress in~ ({{recipients}})", "when": "recipients"},
            {
              "t": "| where",
              "any": [
                {"t": "Subject contains {{subjects}}", "each": "subjects"}
              ]
            },
            {
              "t": "| where NetworkMessageId in (({{table:EmailUrlInfo}} | where {{time:Timestamp}} | where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "UrlDomain in~ ({{domains}})", "when": "domains"}
              ],
              "end": "| project NetworkMessageId))"
            },
            {"t": "| where DeliveryAction in (\"Delivered\", \"Junked\")", "when": "delivered"},
            {"t": "| project Timestamp, SenderFromAddress, SenderMailFromAddress, SenderIPv4, RecipientEmailAddress, Subject, EmailDirection, DeliveryAction, DeliveryLocation, LatestDeliveryLocation, ThreatTypes, DetectionMethods, AuthenticationDetails, UrlCount, AttachmentCount, NetworkMessageId"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Office 365.",
            "How far back you can search depends on your retention.",
            "DeliveryLocation is where the message first landed. LatestDeliveryLocation shows later moves."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailurlinfo-table"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:email_index}} tag=email {{time}}"},
            {"t": "src_user IN ({{senders}})", "when": "senders"},
            {"t": "recipient IN ({{recipients}})", "when": "recipients"},
            {"t": "(", "any": [{"t": "subject={{subjects:contains}}", "each": "subjects"}], "end": ")"},
            {"t": "(", "any": [{"t": "url IN ({{urls}})", "when": "urls"}, {"t": "url={{domains:contains}}", "each": "domains"}], "end": ")"},
            {"t": "action=\"delivered\"", "when": "delivered"},
            {"t": "| table _time, src_user, recipient, subject, action, message_id, file_name, url"},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Email data model (its tags and field names) by your mail gateway or Office 365 add-on. Field names that your add-ons do not map stay empty or match nothing.",
            "Which of url and subject are filled depends on the mail product.",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/email",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["email.message.recipients", "email.url.clicks", "email.mailbox.rules"],
      "gaps": {
        "cortex": "No standard email fields. What is there depends on the mail integration you onboarded."
      }
    },
    {
      "id": "email.message.recipients",
      "title": "Who else got this message or campaign",
      "keywords": ["campaign", "recipients", "purge", "who received", "phishing", "attachment", "blast radius"],
      "attack": ["T1566.001", "T1566.002"],
      "shows": "Everyone who received the same message, sender, subject, URL, or attachment. Each value you add narrows it, so start with one.",
      "lookFor": [
        "Recipients whose copy is still in the inbox.",
        "Variants of the subject or sender in the same campaign.",
        "Privileged or finance users among the recipients."
      ],
      "falsePositives": ["A legitimate bulk sender.", "A common subject such as \"Invoice\" matching unrelated mail."],
      "params": [
        {"id": "messageIds", "type": "text", "label": "Message IDs", "list": true, "hint": "NetworkMessageId values, one per line."},
        {"id": "cluster", "type": "toggle", "label": "Include similar messages (same cluster)", "hint": "Uses the Message IDs and EmailClusterId.", "platforms": ["sentinel", "defender"]},
        {"id": "senders", "type": "email", "label": "Senders", "list": true, "hint": "Matches the From address and the envelope sender."},
        {"id": "subjects", "type": "text", "label": "Subject contains", "list": true, "hint": "One phrase per line."},
        {"id": "urls", "type": "url", "label": "URLs", "list": true, "hint": "The full URL, exactly. A URL domain matches more."},
        {"id": "domains", "type": "domain", "label": "URL domains", "list": true},
        {"id": "hashes", "type": "hash", "label": "Attachment SHA-256", "list": true},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "perRecipient", "type": "toggle", "label": "One row per recipient"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:EmailEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where NetworkMessageId in ({{messageIds}})", "when": "messageIds", "unless": "cluster"},
            {"t": "| where EmailClusterId in (({{table:EmailEvents}} | where {{time:TimeGenerated}} | where NetworkMessageId in ({{messageIds}}) | project EmailClusterId))", "when": ["messageIds", "cluster"]},
            {
              "t": "| where",
              "any": [
                {"t": "SenderFromAddress in~ ({{senders}})", "when": "senders"},
                {"t": "SenderMailFromAddress in~ ({{senders}})", "when": "senders"}
              ]
            },
            {
              "t": "| where",
              "any": [
                {"t": "Subject contains {{subjects}}", "each": "subjects"}
              ]
            },
            {
              "t": "| where NetworkMessageId in (({{table:EmailUrlInfo}} | where {{time:TimeGenerated}} | where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "UrlDomain in~ ({{domains}})", "when": "domains"}
              ],
              "end": "| project NetworkMessageId))"
            },
            {"t": "| where NetworkMessageId in (({{table:EmailAttachmentInfo}} | where {{time:TimeGenerated}} | where SHA256 in~ ({{hashes:sha256}}) | project NetworkMessageId))", "when": "hashes"},
            {"t": "| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress), RecipientList = make_set(RecipientEmailAddress, 500), Delivery = make_set(DeliveryAction), Locations = make_set(LatestDeliveryLocation), FirstSeen = min(TimeGenerated) by SenderFromAddress, Subject", "unless": "perRecipient"},
            {"t": "| order by Recipients desc", "unless": "perRecipient"},
            {"t": "| project TimeGenerated, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction, DeliveryLocation, LatestDeliveryLocation, ThreatTypes, NetworkMessageId", "when": "perRecipient"},
            {"t": "| order by RecipientEmailAddress asc, TimeGenerated asc", "when": "perRecipient"}
          ],
          "limits": [
            "Needs the Defender XDR connector to send the email tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Attachments are matched by SHA-256 only."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailurlinfo",
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailattachmentinfo"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:EmailEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where NetworkMessageId in ({{messageIds}})", "when": "messageIds", "unless": "cluster"},
            {"t": "| where EmailClusterId in (({{table:EmailEvents}} | where {{time:Timestamp}} | where NetworkMessageId in ({{messageIds}}) | project EmailClusterId))", "when": ["messageIds", "cluster"]},
            {
              "t": "| where",
              "any": [
                {"t": "SenderFromAddress in~ ({{senders}})", "when": "senders"},
                {"t": "SenderMailFromAddress in~ ({{senders}})", "when": "senders"}
              ]
            },
            {
              "t": "| where",
              "any": [
                {"t": "Subject contains {{subjects}}", "each": "subjects"}
              ]
            },
            {
              "t": "| where NetworkMessageId in (({{table:EmailUrlInfo}} | where {{time:Timestamp}} | where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "UrlDomain in~ ({{domains}})", "when": "domains"}
              ],
              "end": "| project NetworkMessageId))"
            },
            {"t": "| where NetworkMessageId in (({{table:EmailAttachmentInfo}} | where {{time:Timestamp}} | where SHA256 in~ ({{hashes:sha256}}) | project NetworkMessageId))", "when": "hashes"},
            {"t": "| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress), RecipientList = make_set(RecipientEmailAddress, 500), Delivery = make_set(DeliveryAction), Locations = make_set(LatestDeliveryLocation), FirstSeen = min(Timestamp) by SenderFromAddress, Subject", "unless": "perRecipient"},
            {"t": "| order by Recipients desc", "unless": "perRecipient"},
            {"t": "| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction, DeliveryLocation, LatestDeliveryLocation, ThreatTypes, NetworkMessageId", "when": "perRecipient"},
            {"t": "| order by RecipientEmailAddress asc, Timestamp asc", "when": "perRecipient"}
          ],
          "limits": ["Needs Defender for Office 365.", "How far back you can search depends on your retention.", "Attachments are matched by SHA-256 only."],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailurlinfo-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailattachmentinfo-table"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:email_index}} tag=email {{time}}"},
            {"t": "message_id IN ({{messageIds}})", "when": "messageIds"},
            {"t": "src_user IN ({{senders}})", "when": "senders"},
            {"t": "(", "any": [{"t": "subject={{subjects:contains}}", "each": "subjects"}], "end": ")"},
            {"t": "(", "any": [{"t": "url IN ({{urls}})", "when": "urls"}, {"t": "url={{domains:contains}}", "each": "domains"}], "end": ")"},
            {"t": "file_hash IN ({{hashes}})", "when": "hashes"},
            {"t": "| fillnull value=\"-\" src_user, subject", "unless": "perRecipient"},
            {"t": "| stats count as messages, dc(recipient) as recipients, values(recipient) as recipient_list, values(action) as delivery, min(_time) as first_seen by src_user, subject", "unless": "perRecipient"},
            {"t": "| sort 0 - recipients", "unless": "perRecipient"},
            {"t": "| table _time, recipient, src_user, subject, action, message_id", "when": "perRecipient"},
            {"t": "| sort 0 recipient, _time", "when": "perRecipient"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Email data model (its tags and field names) by your mail gateway or Office 365 add-on. Field names that your add-ons do not map stay empty or match nothing.",
            "CIM has no campaign or cluster ID. Find the campaign by sender, subject, link, or attachment hash.",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/email",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["email.url.clicks", "email.message.trace", "endpoint.file.by-hash"],
      "gaps": {
        "cortex": "No standard email fields. What is there depends on the mail integration you onboarded."
      }
    },
    {
      "id": "email.url.clicks",
      "title": "Who clicked a URL",
      "keywords": ["click", "safe links", "link", "url", "who clicked", "blocked", "phishing"],
      "attack": ["T1566.002", "T1204.001"],
      "shows": "Clicks on a URL or domain from mail, Teams, and Office apps, and whether Safe Links allowed it.",
      "lookFor": [
        "Allowed clicks, and users who clicked through a warning.",
        "A sign-in from a new address shortly after a click.",
        "Several users clicking the same URL."
      ],
      "falsePositives": ["Security tools and sandboxes that open links.", "Users previewing a link that was later judged clean."],
      "params": [
        {"id": "urls", "type": "url", "label": "URLs", "list": true, "hint": "The full URL, exactly. A URL domain matches more."},
        {"id": "domains", "type": "domain", "label": "URL domains", "list": true},
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "allowed", "type": "toggle", "label": "Only allowed or clicked through"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:UrlClickEvents}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {
              "t": "| where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "Url has_any ({{domains}})", "when": "domains"}
              ]
            },
            {"t": "| where ActionType == \"ClickAllowed\" or tobool(IsClickedThrough) == true", "when": "allowed"},
            {"t": "| project TimeGenerated, AccountUpn, ActionType, IsClickedThrough, Url, IPAddress, Workload, ThreatTypes, NetworkMessageId"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs the Defender XDR connector to send the email tables to Sentinel.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ.",
            "Only clicks that Safe Links handled are recorded. A link opened another way is not here: check the network logs too."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:UrlClickEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where AccountUpn in~ ({{users}})", "when": "users"},
            {
              "t": "| where",
              "any": [
                {"t": "Url in~ ({{urls}})", "when": "urls"},
                {"t": "Url has_any ({{domains}})", "when": "domains"}
              ]
            },
            {"t": "| where ActionType == \"ClickAllowed\" or tobool(IsClickedThrough) == true", "when": "allowed"},
            {"t": "| project Timestamp, AccountUpn, ActionType, IsClickedThrough, Url, IPAddress, Workload, ThreatTypes, NetworkMessageId"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Office 365.",
            "How far back you can search depends on your retention.",
            "Only clicks that Safe Links handled are recorded. A link opened another way is not here: check the network logs too."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table",
            "https://learn.microsoft.com/en-us/kusto/query/has-any-operator"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:web_index}} tag=web {{time}}"},
            {"t": "user IN ({{users}})", "when": "users"},
            {"t": "(", "any": [{"t": "url IN ({{urls}})", "when": "urls"}, {"t": "url={{domains:contains}}", "each": "domains"}], "end": ")"},
            {"t": "action=\"allowed\"", "when": "allowed"},
            {"t": "| table _time, user, src, url, action, http_method, status, http_user_agent"},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs your data mapped to the CIM Web data model (its tags and field names) by your proxy add-on. Field names that your add-ons do not map stay empty or match nothing.",
            "This reads proxy and web logs, not Safe Links click events, so clicks from unmanaged devices are not seen.",
            "Proxies write action in their own words. Check yours before you trust \"Only allowed\".",
            "Searches every index until you set one in Settings, My environment. That is slow on a large deployment."
          ],
          "docs": [
            "https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/web",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.baseline", "endpoint.network.by-indicator", "email.message.recipients"],
      "gaps": {
        "cortex": "No standard email fields. What is there depends on the mail integration you onboarded."
      }
    },
    {
      "id": "email.mailbox.rules",
      "title": "Inbox rules and forwarding changes",
      "keywords": ["inbox rule", "forwarding", "redirect", "bec", "mailbox", "hide emails", "auto forward"],
      "attack": ["T1114.003", "T1564.008"],
      "shows": "Inbox rules and mailbox forwarding that were created or changed.",
      "lookFor": [
        "Forwarding or redirect to an outside address.",
        "Rules that delete, mark read, or move mail to RSS Feeds or Archive.",
        "Rules with blank or one-character names, or keyword filters such as invoice or password."
      ],
      "falsePositives": ["Users organising their own mail.", "Forwarding set up by IT for a leaver or shared mailbox."],
      "params": [
        {"id": "users", "type": "user", "label": "Users", "list": true, "hint": "User principal names. Paste a list as it is, defanged or not."},
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "time", "type": "timerange", "default": "30d"},
        {"id": "forwardOnly", "type": "toggle", "label": "Only forwarding and redirect"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:OfficeActivity}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where OfficeWorkload =~ \"Exchange\""},
            {"t": "| where Operation in~ (\"New-InboxRule\", \"Set-InboxRule\", \"Set-Mailbox\", \"UpdateInboxRules\")"},
            {
              "t": "| where",
              "any": [
                {"t": "UserId in~ ({{users}})", "when": "users"},
                {"t": "MailboxOwnerUPN in~ ({{users}})", "when": "users"},
                {"t": "OfficeObjectId has_any ({{users}})", "when": "users"}
              ]
            },
            {"t": "| where ClientIP has_any ({{ips}})", "when": "ips"},
            {"t": "| where Parameters has_any (\"ForwardTo\", \"RedirectTo\", \"ForwardAsAttachmentTo\", \"ForwardingSmtpAddress\", \"ForwardingAddress\")", "when": "forwardOnly"},
            {"t": "| project TimeGenerated, UserId, Operation, OfficeObjectId, Parameters, OperationProperties, ClientIP, ResultStatus"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs the Microsoft 365 data connector with Exchange.",
            "UpdateInboxRules (rules made in Outlook) keeps its details in OperationProperties, so \"Only forwarding\" leaves those out.",
            "Rules that existed before the time range are not shown. Check the mailbox itself.",
            "Table and field names are the vendor defaults. A managed or customised workspace may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity",
            "https://learn.microsoft.com/en-us/purview/audit-log-activities",
            "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20365/Hunting%20Queries/OfficeMailForwarding_hunting.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:CloudAppEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where ActionType in~ (\"New-InboxRule\", \"Set-InboxRule\", \"Set-Mailbox\", \"UpdateInboxRules\")"},
            {"t": "| where RawEventData has_any ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| where tostring(RawEventData.Parameters) has_any (\"ForwardTo\", \"RedirectTo\", \"ForwardAsAttachmentTo\", \"ForwardingSmtpAddress\", \"ForwardingAddress\")", "when": "forwardOnly"},
            {"t": "| project Timestamp, AccountDisplayName, ActionType, IPAddress, CountryCode, ObjectName, Parameters = RawEventData.Parameters, RawEventData"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Cloud Apps with the Microsoft 365 connector.",
            "UpdateInboxRules does not use Parameters, so \"Only forwarding\" leaves those rows out.",
            "Rules that existed before the time range are not shown. Check the mailbox itself."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table",
            "https://learn.microsoft.com/en-us/purview/audit-log-activities",
            "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account",
            "https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Email%20and%20Collaboration%20Queries/Hunting/Inbox%20rule%20change%20which%20forward-redirect%20email.yaml"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:o365_index}} sourcetype={{table:o365_sourcetype}} Workload=Exchange {{time}}"},
            {"t": "Operation IN (\"New-InboxRule\", \"Set-InboxRule\", \"Set-Mailbox\", \"UpdateInboxRules\")"},
            {"t": "(", "any": [{"t": "UserId IN ({{users}})", "when": "users"}, {"t": "MailboxOwnerUPN IN ({{users}})", "when": "users"}, {"t": "ObjectId={{users:contains}}", "each": "users"}], "end": ")"},
            {"t": "(", "any": [{"t": "ClientIP={{ips:contains}}", "each": "ips"}], "end": ")"},
            {"t": "(\"ForwardTo\" OR \"RedirectTo\" OR \"ForwardAsAttachmentTo\" OR \"ForwardingSmtpAddress\" OR \"ForwardingAddress\")", "when": "forwardOnly"},
            {"t": "| table _time, UserId, Operation, ObjectId, ClientIP, \"Parameters{}.Name\", \"Parameters{}.Value\""},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs the Splunk Add-on for Microsoft Office 365 collecting Management Activity events (source type o365:management:activity).",
            "ClientIP can hold a port, so it is matched as part of the field.",
            "Rules changed in Outlook desktop may show only as UpdateInboxRules, with less detail."
          ],
          "docs": [
            "https://splunk.github.io/splunk-add-on-for-microsoft-office-365/Sourcetypes/",
            "https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["identity.signin.baseline", "email.message.trace", "identity.account.changes"],
      "gaps": {
        "cortex": "Exchange audit events need their own integration, and its field names are not verified. Use the Microsoft audit log."
      }
    },
    {
      "id": "email.mailbox.access",
      "title": "Mailbox items accessed or sent",
      "keywords": ["mail items accessed", "mailbox", "sent mail", "send as", "read email", "bec", "exfiltration"],
      "attack": ["T1114.002"],
      "shows": "Who read or sent mail from a mailbox, from where, and with which client.",
      "lookFor": ["Access from an IP address or client the owner does not use.", "Sync operations, which can copy a whole folder.", "Mail sent as or on behalf of someone else."],
      "falsePositives": ["Mobile and desktop clients syncing in the background.", "Delegates and shared mailboxes."],
      "params": [
        {"id": "users", "type": "user", "label": "Mailboxes or users", "list": true},
        {"id": "ips", "type": "ip", "label": "IP addresses", "list": true},
        {"id": "time", "type": "timerange", "default": "7d"},
        {"id": "sentOnly", "type": "toggle", "label": "Only sent mail"}
      ],
      "variants": {
        "sentinel": {
          "lines": [
            {"t": "{{table:OfficeActivity}}"},
            {"t": "| where {{time:TimeGenerated}}"},
            {"t": "| where OfficeWorkload =~ \"Exchange\""},
            {"t": "| where Operation in~ (\"MailItemsAccessed\", \"Send\", \"SendAs\", \"SendOnBehalf\")", "unless": "sentOnly"},
            {"t": "| where Operation in~ (\"Send\", \"SendAs\", \"SendOnBehalf\")", "when": "sentOnly"},
            {"t": "| where", "any": [{"t": "UserId in~ ({{users}})", "when": "users"}, {"t": "MailboxOwnerUPN in~ ({{users}})", "when": "users"}]},
            {"t": "| where", "any": [{"t": "ClientIP has_any ({{ips}})", "when": "ips"}, {"t": "Client_IPAddress has_any ({{ips}})", "when": "ips"}]},
            {"t": "| project TimeGenerated, UserId, MailboxOwnerUPN, Operation, ClientIP, Client_IPAddress, ClientInfoString, Folders, AffectedItems, Item"},
            {"t": "| order by TimeGenerated desc"}
          ],
          "limits": [
            "Needs the Office 365 data connector for Exchange.",
            "MailItemsAccessed depends on mailbox auditing and licences, and can be throttled, so gaps are possible.",
            "Table and field names are the vendor defaults. A managed or customised environment may differ."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity",
            "https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "defender": {
          "lines": [
            {"t": "{{table:CloudAppEvents}}"},
            {"t": "| where {{time:Timestamp}}"},
            {"t": "| where ActionType in~ (\"MailItemsAccessed\", \"Send\", \"SendAs\", \"SendOnBehalf\")", "unless": "sentOnly"},
            {"t": "| where ActionType in~ (\"Send\", \"SendAs\", \"SendOnBehalf\")", "when": "sentOnly"},
            {"t": "| where RawEventData has_any ({{users}})", "when": "users"},
            {"t": "| where IPAddress in ({{ips}})", "when": "ips"},
            {"t": "| project Timestamp, ActionType, AccountDisplayName, IPAddress, CountryCode, UserAgent, RawEventData"},
            {"t": "| order by Timestamp desc"}
          ],
          "limits": [
            "Needs Defender for Cloud Apps with the Microsoft 365 connector.",
            "ActionType values are the audit operation names. Check them against your own events."
          ],
          "docs": [
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table",
            "https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        },
        "splunk": {
          "lines": [
            {"t": "index={{table:o365_index}} sourcetype={{table:o365_sourcetype}} Workload=Exchange {{time}}"},
            {"t": "Operation IN (\"MailItemsAccessed\", \"Send\", \"SendAs\", \"SendOnBehalf\")", "unless": "sentOnly"},
            {"t": "Operation IN (\"Send\", \"SendAs\", \"SendOnBehalf\")", "when": "sentOnly"},
            {"t": "(", "any": [{"t": "UserId IN ({{users}})", "when": "users"}, {"t": "MailboxOwnerUPN IN ({{users}})", "when": "users"}], "end": ")"},
            {"t": "(", "any": [{"t": "ClientIP={{ips:contains}}", "each": "ips"}, {"t": "ClientIPAddress={{ips:contains}}", "each": "ips"}], "end": ")"},
            {"t": "| table _time, UserId, MailboxOwnerUPN, Operation, ClientIP, ClientIPAddress, ClientInfoString"},
            {"t": "| sort 0 - _time"}
          ],
          "limits": [
            "Needs the Splunk Add-on for Microsoft Office 365 collecting Management Activity events (source type o365:management:activity).",
            "MailItemsAccessed depends on mailbox auditing and licences, and can be throttled."
          ],
          "docs": [
            "https://splunk.github.io/splunk-add-on-for-microsoft-office-365/Sourcetypes/",
            "https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema",
            "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search",
            "https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts"
          ],
          "checked": "2026-12-30",
          "ranInTenant": false
        }
      },
      "next": ["email.mailbox.rules", "identity.session.activity", "identity.signin.by-ip"],
      "gaps": {"cortex": "No standard mailbox audit fields in XQL."}
    }
  ]
});
