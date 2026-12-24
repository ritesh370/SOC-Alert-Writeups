# SOC140 - Phishing Mail Detected - Suspicious Task Scheduler

**Author:** Ritesh Sharma
**Platform:** LetsDefend
**Category:** Phishing Investigation
**Severity:** Medium
**Result:** True Positive (100% playbook score)
**Tools:** LetsDefend, Email Security, VirusTotal, FileScan.io, Log Management

## Alert Overview

This is my investigation of LetsDefend alert **82 - SOC140 - Phishing Mail Detected - Suspicious Task Scheduler**. It was a Medium severity Exchange alert. I investigated the email, scanned the attachment, found the C2 domain and IP, checked the logs, and closed the case as **True Positive**.

> This was a training lab investigation on LetsDefend. All steps below are the steps I actually performed.

## Step 1: Collect the alert details

First, I opened the alert and collected the basic details: source address, destination address, SMTP server address, email subject and device action.

- **Event ID:** 82
- **Rule:** SOC140 - Phishing Mail Detected - Suspicious Task Scheduler
- **Severity:** Medium
- **Source Address:** aaronluo@cmail.carleton.ca
- **Destination Address:** mark@letsdefend.io
- **SMTP Address:** 189.162.189.159
- **Email Subject:** COVID19 Vaccine
- **Device Action:** Blocked

The most important point here is **Device Action: Blocked**. This means the email was blocked before delivery. It did not reach the user's mailbox, so it could not execute on the user's side.

![SOC140 alert details with Blocked device action highlighted](../images/soc140/step-01.png)

## Step 2: Check the email in Email Security

Next, I went to **Email Security** and opened the same email to verify it myself. The sender, recipient, subject and sender IP matched the alert. The email body was short and suspicious: "Hey, did you read breaking news about Covid-19. Open it now!"

The email also had a password-protected attachment. A password-protected ZIP in an unexpected email is a common phishing trick, because it helps the file avoid simple email scanning.

![Phishing email in LetsDefend Email Security with attachment](../images/soc140/step-02.png)

## Step 3: Extract the attachment in the lab

I downloaded the attachment in the lab environment and extracted it with the password given in the email.

![Extracting the password-protected ZIP attachment](../images/soc140/step-03.png)

## Step 4: Material.pdf found — do not open it directly

Inside the ZIP there was one file: **Material.pdf**. I did **not** open this PDF directly. Opening an unknown attachment is unsafe. The safe way is to scan it first with security tools.

![Extracted Material.pdf file](../images/soc140/step-04.png)

## Step 5: Scan the file on VirusTotal

I scanned Material.pdf on **VirusTotal**. The result was clear: **33 out of 63 security vendors flagged this file as malicious**. The popular threat label was **trojan.fraud/abdownloader**, with threat categories trojan, downloader and phishing.

I copied the file hash and saved it in my notes for the case artifacts.

- **File:** Material.pdf
- **SHA-256:** `39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4`
- **VirusTotal verdict:** Malicious (33/63)

![VirusTotal result: 33 of 63 vendors flagged Material.pdf as malicious](../images/soc140/step-05.png)

## Step 6: Deep scan with FileScan.io

To go deeper, I scanned the same file on **FileScan.io**. It marked Material.pdf as a **Confirmed Threat** with phishing tags, and extracted its Indicators of Compromise (IOCs).

![FileScan.io IOC page for Material.pdf](../images/soc140/step-06.png)

From the IOC list, I found the important indicators:

- **C2 Domain:** a[.]pomf[.]cat
- **C2 IP:** 69[.]39[.]225[.]3
- **URL:** https://a[.]pomf[.]cat/hgfetb.R11

This means the malicious PDF was connected to this domain and IP for command and control (C2) communication.

![Top IOCs: C2 domain, IP and hashes](../images/soc140/step-07.png)

## Step 7: Scan the C2 domain on VirusTotal

Next, I scanned the domain **a[.]pomf[.]cat** on VirusTotal. It was also flagged as **malicious and phishing** by multiple vendors, which confirmed my finding from FileScan.io.

![VirusTotal URL report for the C2 domain](../images/soc140/step-08.png)

## Step 8: Verify in Log Management

Now I cross-verified in **Log Management**. I searched for the C2 IP **69[.]39[.]225[.]3** to check if any traffic went to this IP.

There was **no log traffic** for this IP or domain. This matches the alert: the device action was already Blocked, so no connection was made and no infection happened.

![Log Management search with no traffic for the C2 IP](../images/soc140/step-09.png)

## Step 9: Open the case playbook

After collecting all evidence, I opened the case and started the playbook.

![Incident details for SOC140](../images/soc140/step-10.png)

## Step 10: Parse Email

The first playbook step was **Parse Email**. I had already collected the sender, recipient, SMTP address, subject and attachment details in Step 1 and Step 2, so I moved to the next step.

![Parse Email playbook step](../images/soc140/step-11.png)

## Step 11: Attachment or URL? Yes

The playbook asked if the email contains an attachment or URL. The email had a password-protected attachment, so I selected **Yes**.

![Attachment or URL question answered Yes](../images/soc140/step-12.png)

## Step 12: Analyze attachment — Malicious

I had already scanned the attachment on VirusTotal and FileScan.io, and both confirmed it was malicious. So I selected **Malicious**.

![Analyze attachment step answered Malicious](../images/soc140/step-13.png)

## Step 13: Was the mail delivered? No

The playbook asked if the mail was delivered to the user. From the alert, the **Device Action was Blocked**, so the mail was not delivered. I selected **Not Delivered**.

![Mail delivery question answered Not Delivered](../images/soc140/step-14.png)

## Step 14: Add artifacts

Then I added all artifacts to the case:

| Artifact | Type | Comment |
| --- | --- | --- |
| aaronluo@cmail.carleton.ca | Email Sender | Phishing email |
| Material.pdf hash | MD5 Hash | Trojan Material.pdf |
| 69[.]39[.]225[.]3 | IP Address | Abuse C2 IP |
| a[.]pomf[.]cat | URL Address | Abuse C2 Domain |

![Adding all artifacts to the case](../images/soc140/step-15.png)

## Step 15: Analyst note

I wrote my analyst note in simple words: the file was a malicious trojan, I found the C2 domain and IP after analysis, there was no log traffic for the suspicious domain and IP because the device was already blocked, so this alert is **True Positive**, successfully blocked, with no execution or infection found.

![My analyst note](../images/soc140/step-16.png)

## Step 16: Case closed — True Positive

Finally, the case was closed with result **True Positive** and a **100% playbook score (15/15)**.

![Closed alert marked True Positive with 100 percent playbook score](../images/soc140/step-17.png)

## IOC Summary

| Indicator | Type | Verdict |
| --- | --- | --- |
| aaronluo@cmail.carleton.ca | Sender Email | Phishing |
| 189.162.189.159 | SMTP IP | Suspicious |
| Material.pdf | File | Malicious Trojan |
| `39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4` | SHA-256 | Malicious |
| a[.]pomf[.]cat | Domain | C2 / Malicious |
| 69[.]39[.]225[.]3 | IP | C2 / Malicious |

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
| --- | --- | --- |
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Command and Control | Application Layer Protocol | T1071 |

## Final Conclusion

This was a **True Positive** phishing alert. The email carried a malicious trojan PDF connected to a C2 domain and IP. The good part: the device action was **Blocked**, the mail was never delivered, no log traffic went to the C2, and no execution or infection was found.

## Lessons Learned

- Never open an unknown attachment directly. Scan it first.
- A password-protected ZIP in an unexpected email is a red flag.
- One tool is not enough. VirusTotal confirmed the file, FileScan.io gave the C2 IOCs.
- Always cross-verify IOCs in logs before closing the case.
- Device Action tells you if the user was actually exposed.

## References

- LetsDefend SOC140 alert and playbook
- VirusTotal file and URL reports
- FileScan.io Material.pdf analysis report
