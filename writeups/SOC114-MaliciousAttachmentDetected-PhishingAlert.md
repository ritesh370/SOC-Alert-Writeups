# SOC114 - Malicious Attachment Detected - Phishing Alert

**Author:** Ritesh Sharma
**Platform:** LetsDefend
**Category:** Phishing Investigation
**Severity:** High
**Result:** True Positive (100% playbook score)
**Tools:** LetsDefend, Email Security, VirusTotal, Log Management, Endpoint Security

## Alert Overview

This is my investigation of LetsDefend alert **45 - SOC114 - Malicious Attachment Detected - Phishing Alert**. It was a High severity Exchange alert. Unlike my SOC140 case, this time the **Device Action was Allowed**, which means the email reached the user's mailbox. I checked the email, scanned the attachment, followed its network connection in the logs, contained the user's machine, deleted the email, and closed the case as **True Positive**.

> This was a training lab investigation on LetsDefend. All steps below are the steps I actually performed.

| Field | Value |
| --- | --- |
| Event ID | 45 |
| Rule | SOC114 - Malicious Attachment Detected - Phishing Alert |
| Severity | High |
| Type | Exchange |
| Difficulty | Beginner |
| Event Time | 2021-01-31T15:48:30+03:00 |
| Source Address | accounting@cmail.carleton.ca |
| Destination Address | richard@letsdefend.io |
| SMTP Address | 49[.]234[.]43[.]39 |
| Email Subject | Invoice |
| Device Action | Allowed |
| MITRE ATT&CK (shown in alert) | T1598.001 |

## Step 1: Collect the alert details

First, I opened the alert and collected the basic details: source address, destination address, SMTP address, email subject and device action.

The most important point here is **Device Action: Allowed**. This means the email was delivered to Richard's mailbox. So this case is more serious than a blocked email — the user could open the attachment.

![SOC114 alert details with Allowed device action](../images/soc114/step-01.png)

## Step 2: Search the email in Email Security

Next, I went to **Email Security** and searched for the email. The search returned **1 email**: from accounting@cmail.carleton.ca to richard@letsdefend.io, subject "Invoice", dated 2021-01-31 07:48:30, with Final Action **Unknown**.

![Email Security search returning one Invoice email](../images/soc114/step-02.png)

## Step 3: Open the email and check the attachment

I opened the email to verify it myself. Sender, recipient, subject and Sender IP 49[.]234[.]43[.]39 all matched the alert. The body was short: "Dear customer, Your invoice for the shopping you have done is attached. Regards."

The email had a password-protected attachment (`c9ad9506bcccf...91698d`). A password-protected ZIP in an unexpected "invoice" email is a common phishing trick, because it helps the file avoid simple email scanning.

![Invoice phishing email with password-protected attachment](../images/soc114/step-03.png)

## Step 4: Extract the attachment in the lab

I downloaded the attachment in the lab environment and extracted it with the password given in the email. Inside there was an Excel file (`.xlsx`) with a long hash-like name ending in `...795.xlsx`. I did not open it directly — I scanned it first.

![Extracted xlsx file from the ZIP attachment](../images/soc114/step-04.png)

## Step 5: Scan the file on VirusTotal

I scanned the file hash on **VirusTotal**. The result was clear: **32 out of 56 security vendors flagged this file as malicious**. The popular threat label was **trojan.mathtype/abphisher**, with threat categories trojan, phishing and downloader. The tags also showed **cve-2017-11882** and **exploit** — this file uses an old Microsoft Equation Editor vulnerability.

- **File:** `44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795.xlsx`
- **SHA-256:** `44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795`
- **Size:** 2.12 MB
- **VirusTotal verdict:** Malicious (32/56)

![VirusTotal result: 32 of 56 vendors flagged the xlsx file as malicious](../images/soc114/step-05.png)

## Step 6: Check Relations — contacted URLs

Then I checked the **Relations** tab on VirusTotal to see where this file connects. It showed **2 contacted URLs** on the domain **andaluciabeach[.]net**:

- `http://andaluciabeach[.]net/image/network.exe` — 8/93 detections
- `http://www[.]andaluciabeach[.]net/` — 0/93 detections

The first URL downloads an `.exe` file, which is a strong malicious sign.

![VirusTotal Relations tab showing two contacted URLs](../images/soc114/step-06.png)

## Step 7: Scan the malicious URL on VirusTotal

I scanned the `network.exe` URL separately. **8 out of 93 vendors flagged it as malicious** (Malware/Malicious), and VirusTotal tagged it **downloads-pe**, meaning it downloads a Windows executable. The domain resolved to 70[.]38[.]21[.]234 in this report.

![VirusTotal URL report: 8 of 93 vendors flagged network.exe](../images/soc114/step-07.png)

## Step 8: Search the domain in Log Management

Now the important question: did anyone in our network actually connect to this domain? I searched **andaluciabeach[.]net** in **Log Management** and found **1 proxy log**:

- **Date:** 2021-01-31 08:15:45
- **Source:** 172[.]16[.]17[.]45 (internal host)
- **Destination:** 5[.]135[.]143[.]133 on port 443

So yes — a real connection was made from an internal machine. This is not just a delivered email; the file was opened and it connected out.

![Log Management showing one proxy log for the malicious domain](../images/soc114/step-08.png)

## Step 9: Open the raw log

I opened the raw log to confirm the details:

- **Process:** EQNEDT32.EXE (Equation Editor — matches CVE-2017-11882)
- **Request URL:** `http://andaluciabeach[.]net/image/network.exe`
- **Parent Process:** excel.exe
- **Request Method:** GET
- **Device Action:** Allowed

This is the full attack chain in one log: Excel opened the malicious file, Equation Editor exploited, and it downloaded `network.exe` from the malicious domain.

![Raw log: EQNEDT32.EXE downloading network.exe, parent excel.exe](../images/soc114/step-09.png)

## Step 10: Find Richard's endpoint

From the log source IP 172[.]16[.]17[.]45, I searched **Endpoint Security** and found the host **RichardPRD** (Windows 10, primary user: richard, domain letsdefend.local). This is the affected machine.

![Endpoint information for RichardPRD](../images/soc114/step-10.png)

## Step 11: Check running processes

I checked the processes on RichardPRD. Along with EXCEL.EXE, outlook.exe and EQNEDT32.EXE, there were also suspicious-looking processes like **ccsvchst.exe** and **JuicyPotato.EXE**. This confirmed the machine needed containment.

![Processes on RichardPRD including EQNEDT32.EXE and JuicyPotato.EXE](../images/soc114/step-11.png)

## Step 12: Contain the host

Because the malicious file executed and connected out, I turned on **Containment** for RichardPRD. The confirmation showed **"Host contained"**, so the machine was isolated from the network.

![Host contained confirmation for RichardPRD](../images/soc114/step-12.png)

## Step 13: Delete the email from the user's inbox

Next, I deleted the malicious email from Richard's mailbox in Email Security, so it cannot be opened again.

![Delete confirmation for the malicious email](../images/soc114/step-13.png)

## Step 14: Open the case playbook

After collecting all evidence and containing the host, I opened the case and started the playbook.

![Incident details for SOC114](../images/soc114/step-14.png)

## Step 15: Parse Email

The first playbook step was **Parse Email**. I had already collected the sender, recipient, SMTP address, subject and attachment details in Steps 1–3, so I moved to the next step.

![Parse Email playbook step](../images/soc114/step-15.png)

## Step 16: Attachment or URL? Yes

The playbook asked if the email contains an attachment or URL. The email had a password-protected attachment, so I selected **Yes**.

![Attachment or URL question answered Yes](../images/soc114/step-16.png)

## Step 17: Analyze attachment — Malicious

I had already scanned the attachment on VirusTotal and it was confirmed malicious (32/56), so I selected **Malicious**.

![Analyze attachment step answered Malicious](../images/soc114/step-17.png)

## Step 18: Was the mail delivered? Yes

The playbook asked if the mail was delivered to the user. From the alert, the **Device Action was Allowed**, so the mail was delivered. I selected **Delivered**.

![Mail delivery question answered Delivered](../images/soc114/step-18.png)

## Step 19: Delete email from recipient

The playbook asked to delete the malicious email from the user's mailbox, which I had already done in Step 13.

![Delete email playbook step](../images/soc114/step-19.png)

## Step 20: Did someone open the malicious file? Yes

The playbook asked if someone opened the malicious file/URL. From Log Management, the connection to andaluciabeach[.]net was made by EQNEDT32.EXE with parent excel.exe, so the file was opened and executed. I selected **Opened**.

![Opened question answered based on log evidence](../images/soc114/step-20.png)

## Step 21: Containment

The playbook asked to contain the user machine in Endpoint Security, which I had already done in Step 12.

![Containment playbook step](../images/soc114/step-21.png)

## Step 22: Add artifacts

Then I added the artifacts to the case:

| Artifact | Type | Comment |
| --- | --- | --- |
| `44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795` | SHA-256 Hash | Malicious file hash |
| accounting@cmail.carleton.ca | Email Sender | Source email fraud |
| andaluciabeach[.]net | Domain | Malicious connection |

Note: in the screenshot the hash artifact is labelled "MD5 Hash", but the value is 64 characters long, which is a SHA-256 hash. I corrected the type in this table.

![Adding artifacts to the case](../images/soc114/step-22.png)

## Step 23: Analyst note

I wrote my analyst note in simple words: this is a True Positive alert, this phishing email contains malware, the user opened the mail and it executed, we contained the user machine and deleted the mail from the user's inbox.

![My analyst note](../images/soc114/step-23.png)

## Step 24: Review and submit — True Positive

I selected **True Positive** as the final result and submitted the case.

![Review and submit with True Positive selected](../images/soc114/step-24.png)

## Step 25: Case closed — True Positive

Finally, the case was closed with result **True Positive**, a **100% playbook score (20/20)** and SLA 32.82. The playbook answers confirm: mail **Delivered**, malicious file **Opened**.

![Closed alert marked True Positive with 100 percent playbook score](../images/soc114/step-25.png)

## IOC Summary

| Indicator | Type | Verdict |
| --- | --- | --- |
| accounting@cmail.carleton.ca | Sender Email | Phishing |
| 49[.]234[.]43[.]39 | SMTP IP | Suspicious |
| `44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795` | SHA-256 | Malicious (32/56) |
| andaluciabeach[.]net | Domain | Malicious |
| `http://andaluciabeach[.]net/image/network.exe` | URL | Malicious (8/93) |
| 70[.]38[.]21[.]234 | IP (VirusTotal URL report) | Malicious |
| 5[.]135[.]143[.]133 | Destination IP (proxy log) | Malicious connection |
| RichardPRD / 172[.]16[.]17[.]45 | Affected Host | Contained |

## MITRE ATT&CK Mapping

The alert itself shows **T1598.001** (Phishing for Information: Spearphishing Attachment). The same activity also matches the Initial Access technique below, because the attachment was delivered and executed:

| Tactic | Technique | ID |
| --- | --- | --- |
| Reconnaissance | Phishing for Information: Spearphishing Attachment | T1598.001 (shown in alert) |
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Execution | Exploitation for Client Execution (CVE-2017-11882) | T1203 |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 |

## Final Conclusion

This was a **True Positive** phishing alert, and more serious than a blocked email. The "Invoice" email was **delivered** to Richard, the malicious Excel attachment was **opened**, it exploited CVE-2017-11882 through EQNEDT32.EXE, and it connected to andaluciabeach[.]net to download `network.exe`. I contained the host RichardPRD, deleted the email from the inbox, and closed the case as True Positive with a 100% playbook score.

## Containment Actions Taken

- Contained the affected host **RichardPRD** (172[.]16[.]17[.]45) in Endpoint Security.
- Deleted the malicious email from the user's mailbox.
- Added the file hash, sender email and malicious domain as case artifacts.
- Recommended next steps in a real SOC: block andaluciabeach[.]net and its IPs at the proxy/firewall, hunt for the same hash and sender across other mailboxes and endpoints, and reimage or fully scan the contained host before releasing it.

## Lessons Learned

- **Device Action decides urgency.** "Allowed" means the user was exposed — check execution and contain fast.
- Never open an unknown attachment directly. Scan it first, and check the Relations tab for contacted URLs.
- The raw log told the full story: parent process excel.exe → EQNEDT32.EXE → download. Always open the raw log, not just the log list.
- An old CVE (CVE-2017-11882) is still used in phishing. Patching Office matters.
- Raw email headers were not available to check in this lab, so I could not verify SPF/DKIM/DMARC for this message. In a real case, I would check the Authentication-Results header before closing.
- Check the artifact type before saving — a 64-character hash is SHA-256, not MD5.

## References

- LetsDefend SOC114 alert and playbook
- VirusTotal file report (32/56) and URL report (8/93)
- CVE-2017-11882 — Microsoft Office Equation Editor vulnerability
