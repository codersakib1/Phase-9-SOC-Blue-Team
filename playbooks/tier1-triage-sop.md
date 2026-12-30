# Tier-1 Alert Triage SOP

| | |
|---|---|
| **Applies to** | All SIEM, EDR, identity and user-reported alerts |
| **Used by** | Tier-1 analysts |
| **Goal** | A documented decision on every alert: close, tune, contain or escalate |
| **Review** | Every 6 months, and after every SEV-1 or SEV-2 incident |

> **Rule zero:** if you suspect an active compromise, escalate first and finish the paperwork later. Nobody is blamed for a good-faith escalation.

## 1. Severity and response targets

| Severity | Meaning | Acknowledge | Triage decision |
|---|---|---|---|
| **SEV-1** | Active, spreading or business-stopping: ransomware, domain admin compromise, confirmed large data theft | 5 min | 15 min |
| **SEV-2** | Confirmed compromise of an account or host, or probable data exposure | 15 min | 30 min |
| **SEV-3** | Suspicious activity, compromise not confirmed | 60 min | 2 h |
| **SEV-4** | Attempted or blocked activity with no impact | 4 h | 8 h |

Before triage, map the alert level: critical = SEV-1, high = SEV-2, medium = SEV-3, low = SEV-4. Then **move up one level** if either is true:

- The asset is critical, or the user is in finance, IT administration or leadership.
- Another alert involves the same user, host or source IP in the last 24 hours.

## 2. Decision tree

```mermaid
flowchart TD
    A[New alert] --> B[Acknowledge and assign to yourself]
    B --> C{Evidence complete<br/>and parsed correctly?}
    C -- No --> C1[Find the raw log.<br/>Report the data problem]
    C1 --> D
    C -- Yes --> D{Did the activity<br/>really happen as described?}
    D -- No --> FP[False positive:<br/>close and request tuning]
    D -- Yes --> E{Authorised?<br/>Change, test or known job}
    E -- "Yes, confirmed" --> BTP[Benign true positive:<br/>close with reference]
    E -- "No or unsure" --> F{Did it succeed?<br/>Login, execution, data returned}
    F -- No --> G[Block source, record,<br/>close as SEV-4]
    F -- Unsure --> H[Escalate to Tier 2<br/>as SEV-3 or higher]
    F -- Yes --> I[Contain within<br/>your authority]
    I --> J[Escalate to Tier 2<br/>as SEV-2 or higher]
```

## 3. Triage steps

### Step 1. Acknowledge

- Assign the alert to yourself and note the time.
- Search open tickets for the same user, host, source IP or hash. Link related alerts instead of working on them separately.

### Step 2. Validate

- Open the **raw event**. Do not rely on the alert title.
- Compare event time with alert time. A large gap means the attacker has had a head start.
- Read the rule's false-positive and tuning notes in [`detections/`](../detections/).

### Step 3. Add context

| Question | Where to look |
|---|---|
| Who is the user, and is this normal for them? | Directory, 30-day sign-in history |
| What is the asset, and how critical is it? | Asset inventory |
| Is the IP, domain or hash known? | Threat intelligence, internal history |
| Is there a change or test that explains it? | Change calendar, penetration test register |
| How many other hosts or users show it? | SIEM search, last 7 days |

Do not upload company files or full internal URLs to public analysis sites. Look up the hash instead.

### Step 4. Decide

Answer the questions in the decision tree, then record one disposition:

| Disposition | Use when | Follow-up |
|---|---|---|
| **True positive** | Malicious activity took place, even if it failed | Block, contain or escalate |
| **Benign true positive** | The rule was right, but the activity was authorised | Link the approval |
| **False positive** | The rule matched something it should not have | Tuning request |
| **Undetermined** | Evidence is missing or unclear | Escalate. Never close |

### Step 5. Document

Use the template in section 7. Another analyst should be able to reach the same decision from your notes alone.

## 4. Runbooks by detection

### 4.1 SSH brute force

1. **Check for success first.** Search 24 hours before and after the alert for a login from the same source:

   ```bash
   # The unit is "ssh" on Debian/Ubuntu and "sshd" on RHEL
   journalctl -u ssh --since "24 hours ago" | grep "Accepted" | grep -F "203.0.113.45"
   ```

2. Is the source internal? If so, treat it as possible lateral movement and raise it one level.
3. One account at a fixed interval suggests a broken job. Many accounts suggests spraying.

| Finding | Action |
|---|---|
| External source, no success | Block IP, close as SEV-4 |
| Known job with an old password, owner confirms | False positive, ticket to the owner |
| Internal source, no explanation | Escalate as SEV-2 |
| **Any success from the source** | Isolate host, disable account, escalate as SEV-2 |

### 4.2 Suspicious encoded PowerShell

1. **Decode the command. Do not run it.**

   ```bash
   echo '<base64>' | base64 -d | iconv -f UTF-16LE -t UTF-8
   ```

2. Check the parent process. Office, browser, `wscript.exe`, `mshta.exe` or a web server is a strong sign of compromise.
3. Look for downloads, new files, network connections and child processes in the next 10 minutes.
4. Check how many hosts ran the same command. One host is more suspicious than two hundred.

| Finding | Action |
|---|---|
| Approved tool, harmless content, seen on many hosts | False positive, tuning request |
| Authorised test, confirmed with the test lead | Benign true positive |
| Content unclear or multi-layered | Escalate as SEV-3 |
| **Downloads or runs remote content, or has an Office parent** | Isolate host, escalate as SEV-2 |

### 4.3 Web directory enumeration

1. **List what the client received successfully**, not only the errors. Look for 200 responses on backup, `.git`, `.env`, admin and configuration paths.
2. Check response size. A large response on a backup file means data has left.
3. Look for follow-up activity: login attempts, POST requests, injection strings.
4. If it claims to be a search crawler, verify by reverse and forward DNS.

| Finding | Action |
|---|---|
| Only errors | Block or rate-limit, close as SEV-4 |
| Verified crawler or broken links | False positive, ticket to the web team |
| Exploit attempts after the scan | Escalate as SEV-3 |
| **Sensitive file returned, or a login succeeded** | Restrict the path, block IP, escalate as SEV-2 |

### 4.4 Suspected account compromise

1. Check sign-ins for a new network, a new device or one session used from two places.
2. Check for new inbox rules, mail forwarding, MFA methods and app consents.
3. Check sent mail for messages the user does not recognise.
4. Call the user on a **known phone number**. Do not use email or chat, because the attacker may be reading them.

Any two of these together: disable the account, revoke sessions and escalate as SEV-2.

## 5. Escalation

**Escalate to Tier 2 immediately when any of these is true:**

- An attacker logged in, ran code or received data.
- A privileged, finance or leadership account is involved.
- The same indicator appears on two or more hosts or users.
- Security tools or logs were disabled or cleared.
- You have used the full triage time and still cannot decide.

**Call the Incident Commander directly for SEV-1.** Do not wait for a ticket reply.

| Severity | Contact | Method | No answer |
|---|---|---|---|
| SEV-1 | Incident Commander and Tier 2 | Phone | SOC Manager after 5 min |
| SEV-2 | Tier 2 on call | Phone and ticket | Incident Commander after 15 min |
| SEV-3 | Tier 2 queue | Ticket | Tier 2 on call after 2 h |
| SEV-4 | None | Ticket | None |

**A good handover answers five questions:** What happened? Who and what is affected? When did it start? What have you already done? What do you need?

## 6. Containment authority

Save evidence before you change anything, unless waiting would let the damage spread.

| Action | Tier 1 may act alone | Approval needed |
|---|---|---|
| Block an external IP, domain or hash | Yes, up to 7 days | Tier 2 for longer |
| Isolate a workstation through EDR | Yes, for SEV-1 and SEV-2 | None |
| Isolate a non-production server | Yes, for SEV-1 and SEV-2 | None |
| Isolate a **production** server | No | Incident Commander and service owner |
| Disable a standard user and revoke sessions | Yes, for SEV-1 and SEV-2 | None |
| Disable a service or privileged account | No, unless it is actively being used by an attacker | Tier 2 |
| Remove a phishing email from mailboxes | Yes | None |
| Reimage a host | No | Tier 2, after evidence is collected |

**Common mistakes**

- **Powering off a host.** Memory evidence is lost. Isolate it instead.
- **Resetting a password without revoking sessions.** A stolen session token can keep working.
- **Deleting a malicious inbox rule before exporting it.** Evidence is lost.
- **Closing an alert because the tool says "blocked".** Check what happened just before the block.

## 7. Ticket template

```text
Alert ID / rule:
Alert time / event time (UTC):
User / host / source IP:
Summary (one sentence):
Evidence checked:
Did it succeed? (yes / no / unknown, and how you know):
Disposition:
Final severity:
Actions taken (with time):
Escalated to / time:
Tuning request (if any):
```

## 8. Shift handover

- Open SEV-1, SEV-2 and SEV-3 tickets, each with its next action and owner
- Temporary blocks that expire in the next 24 hours
- Log sources that are down or delayed
- Rules producing unusual noise
- Planned changes and tests in the next shift
