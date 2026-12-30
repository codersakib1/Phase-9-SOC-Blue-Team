# Post-Incident Report: Phishing to Credential Compromise

> **Simulated incident.** Written for a portfolio. Meridian Freight, its staff and all indicators are fictional.

| | |
|---|---|
| **Incident ID** | INC-2026-1117 |
| **Severity** | SEV-2 |
| **Date** | Tuesday 17 November 2026 |
| **Status** | Closed. Corrective actions shown as of 4 December 2026 |
| **Review meeting** | Thursday 19 November 2026, blameless format |
| **Affected** | 1 mailbox (Accounts Payable) |
| **Related alerts** | ALR-1010, ALR-1011, ALR-1012 in [`sample_alerts.json`](../data/sample_alerts.json) |

All times are UTC.

## 1. Executive summary

An Accounts Payable employee signed in to a fake login page reached from a phishing email. The page passed the login through to the real service and stole the resulting session, so multi-factor authentication (MFA) did not stop the attacker.

The attacker had access to one mailbox for **91 minutes**. They opened 37 messages, hid replies with an inbox rule, and sent phishing emails to 9 colleagues. No payment was changed, no other account was compromised, and no malware was found.

The first alert was raised 14 minutes after the compromise, but it was rated medium and waited in the queue. The incident was recognised only when a colleague reported a strange email. **The biggest improvement available is to prioritise identity alerts correctly, not to add more alerts.**

## 2. Key measurements

| Measure | Value | Calculation |
|---|---|---|
| Compromise to first alert | 14 min | 09:33 to 09:47 |
| Compromise to human recognition | 58 min | 09:33 to 10:31 |
| First alert to acknowledgement | 51 min | 09:47 to 10:38 |
| Acknowledgement to escalation | 14 min | 10:38 to 10:52 |
| Recognition to containment | 33 min | 10:31 to 11:04 |
| **Total attacker access** | **91 min** | 09:33 to 11:04 |

The 51-minute acknowledgement was **inside** the 60-minute target for a medium alert. The process was followed and still failed, so the fault is in the scoring, not the analyst.

## 3. Timeline

| Time | Event | Source |
|---|---|---|
| 09:12 | Phishing email "Shared: Q4 carrier rate sheet" delivered to 14 mailboxes | Email gateway |
| 09:31 | j.rahman opens the link. Two other recipients also click but enter nothing | Web proxy |
| 09:33 | j.rahman enters a password and approves the MFA prompt. The fake site signs in from 203.0.113.77 and captures the session | Identity logs |
| 09:41 | The stolen session is used from 198.51.100.23 | Identity logs |
| 09:47 | **ALR-1010** atypical sign-in, rated medium, enters the queue | SIEM |
| 09:52 | Attacker creates an inbox rule named "." that hides messages containing invoice, payment, phish or hacked | Mail audit |
| 09:58 | Attacker starts searching the mailbox and opens 37 messages over 21 minutes | Mail audit |
| 10:26 | Attacker sends the same lure to 9 colleagues from the real mailbox | Mail trace |
| 10:31 | **ALR-1011** s.haque phones j.rahman, confirms he did not send it, and reports it | Report button |
| 10:34 | **ALR-1012** inbox rule alert arrives 42 minutes after the event | SIEM |
| 10:38 | Tier 1 acknowledges and links all three alerts | Ticket |
| 10:52 | Escalated to Tier 2 as SEV-2 | Ticket |
| 10:58 | Incident declared, Incident Commander assigned | Ticket |
| 11:04 | **Contained.** Account disabled and all sessions revoked | Identity logs |
| 11:12 | Inbox rule exported as evidence, then removed | Mail audit |
| 11:20 | Phishing domain and both IPs blocked | Proxy, firewall |
| 11:47 | All 23 phishing messages removed (14 external, 9 internal) | Mail trace |
| 12:30 | Sign-ins checked for all 23 recipients. No other compromise found | Identity logs |
| 14:10 | j.rahman verified in person, password reset, MFA registered again on a security key | Service desk |
| 16:00 | Account restored with 14 days of extra monitoring | Ticket |

## 4. Attack path

```mermaid
flowchart LR
    A[Phishing link<br/>T1566.002] --> B[Fake login page<br/>relays MFA<br/>T1557]
    B --> C[Session stolen<br/>T1539]
    C --> D[Mailbox access<br/>T1078.004]
    D --> E[Inbox rule<br/>hides replies<br/>T1564.008]
    D --> F[Mail collected<br/>T1114.002]
    D --> G[Internal phishing<br/>T1534]
```

| Technique | Name | Evidence |
|---|---|---|
| T1566.002 | Spearphishing Link | Link in the 09:12 email |
| T1557 | Adversary-in-the-Middle | Sign-in came from the phishing server |
| T1539 | Steal Web Session Cookie | One session seen from two IPs with no new MFA prompt |
| T1078.004 | Valid Accounts: Cloud Accounts | Mailbox access as j.rahman |
| T1564.008 | Email Hiding Rules | Rule named "." |
| T1114.002 | Remote Email Collection | 37 messages opened |
| T1534 | Internal Spearphishing | 9 messages from the real mailbox |

## 5. Impact

| Area | Finding |
|---|---|
| **Accounts** | 1 compromised, confirmed by sign-in review of all 23 recipients |
| **Data** | 37 messages opened, including 4 supplier invoices. No regulated personal data was found |
| **Financial** | None. Finance phoned the 4 suppliers and confirmed that no bank details had changed |
| **Devices** | No malware found on the user's workstation |
| **Operations** | 1 employee without email for 4 h 56 min (11:04 to 16:00) |
| **Legal** | Legal reviewed the 37 messages and recorded that no external notification was required |

**Limits of the investigation:** mail audit logs show which messages were opened, not whether they were copied. We assume that all 37 were.

## 6. Root cause analysis

**Root cause:** MFA based on push approval can be relayed by a fake login page, and access rules allowed the stolen session to be used from an unmanaged device.

**Contributing factors**

| # | Factor | Effect |
|---|---|---|
| 1 | The gateway did not hold mail linking to a domain registered 3 days earlier | Email was delivered |
| 2 | Identity alerts ignored user role, so a finance account scored medium | 51 minutes in the queue |
| 3 | Mail audit logs were collected in slow batches | Inbox rule alert was 42 minutes late |
| 4 | No rule linked an atypical sign-in with a new inbox rule | Two weak signals were never combined |
| 5 | Tier 1 was not clearly authorised to disable the account | 26 minutes from acknowledgement to containment |

**Five whys: why did the attacker have 91 minutes?**

1. Why? The account stayed active until 11:04.
2. Why? Nobody recognised the compromise until 10:31.
3. Why? The 09:47 alert was waiting in the medium queue.
4. Why? Its score did not consider that the user works in finance.
5. Why? Asset and user criticality were never connected to alert scoring.

## 7. What went well

- s.haque checked by phone before reporting. This was the turning point.
- Tier 1 linked three separate alerts within minutes of picking them up.
- Sessions were revoked together with the account being disabled.
- The inbox rule was exported before it was removed.
- Finance checked payments with suppliers by phone, not by email.

## 8. Lessons learned

1. **MFA is not one thing.** Push approval stops password reuse but not a relayed login. Security keys and passkeys are tied to the real site.
2. **Meeting a target is not the same as managing risk.** The queue time was compliant and still too long.
3. **Context beats volume.** The right alert existed at 09:47. It lacked priority.
4. **Log delay is a detection gap.** A rule cannot be faster than its data.
5. **Staff are a detection source.** Make reporting easy, and thank people who do it.

## 9. Corrective actions

| # | Action | Type | Owner | Due | Status |
|---|---|---|---|---|---|
| 1 | Security keys or passkeys for finance, IT and leadership | Prevent | Identity team | 18 Dec 2026 | In progress |
| 2 | Require a managed device for mailbox access | Prevent | Identity team | 15 Jan 2027 | Planned |
| 3 | Hold email that links to domains under 30 days old | Prevent | Messaging team | 27 Nov 2026 | Done |
| 4 | Add user and asset criticality to alert scoring | Detect | Detection engineering | 4 Dec 2026 | Done |
| 5 | New rule: atypical sign-in plus new inbox rule within 60 min = critical | Detect | Detection engineering | 4 Dec 2026 | Done |
| 6 | Reduce mail audit log delay to under 10 min and alert when it is exceeded | Detect | SIEM team | 18 Dec 2026 | In progress |
| 7 | Authorise Tier 1 to disable standard users for SEV-1 and SEV-2 ([SOP section 6](../playbooks/tier1-triage-sop.md#6-containment-authority)) | Respond | SOC Manager | 20 Nov 2026 | Done |
| 8 | Phishing exercise using a fake login page, repeated every quarter | Prepare | Security awareness | 29 Jan 2027 | Planned |

**How we will know it worked:** repeat this scenario in a purple-team exercise in Q1 2027. Target: containment within 20 minutes of the first alert.

## 10. Indicators of compromise

Defanged. All values are fictional and use reserved ranges.

| Type | Value | Note |
|---|---|---|
| Domain | `docs-view-portal[.]example` | Fake login page |
| IP | `203[.]0[.]113[.]77` | Phishing server and first sign-in |
| IP | `198[.]51[.]100[.]23` | Stolen session used from here |
| Subject | `Shared: Q4 carrier rate sheet` | Same in both waves |
| Inbox rule | `.` | Moves mail to RSS Feeds |
