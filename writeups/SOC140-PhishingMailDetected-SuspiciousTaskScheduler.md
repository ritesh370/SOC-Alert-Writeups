# SOC140 - Phishing Mail Detected - Suspicious Task Scheduler

This was a LetsDefend lab investigation, Event ID 82, a medium severity phishing alert. I am writing the steps in the same order I actually did them, and also why I did each step, because only screenshots do not explain the thinking behind the investigation.

## Alert Details

First I opened the alert and collected the basic details before touching anything else. The mail came from aaronluo@cmail.carleton.ca to mark@letsdefend.io, subject was COVID19 Vaccine, and SMTP address was 189[.]162[.]189[.]159.

The most important thing I noticed here was Device Action: Blocked. This one field decides the urgency of the case. Blocked means the mail did not reach Mark's mailbox, so it could not execute on the user side. Still, I did not close the case only on this, because I had to confirm myself that the attachment was really malicious and that no traffic went to its C2. If the attachment was clean, this could have been a false positive, so verification was necessary.

![Alert details](../images/soc140/step-01.png)

What I found in the alert:

- Event ID: 82, SOC140 - Phishing Mail Detected - Suspicious Task Scheduler
- Severity: Medium
- Sender: aaronluo@cmail.carleton.ca
- Receiver: mark@letsdefend.io
- Subject: COVID19 Vaccine
- SMTP address: 189[.]162[.]189[.]159
- Device Action: Blocked, means mail was not delivered to user

## Checking the Email

Next I went to Email Security and opened the same mail. I did this to confirm the alert details myself instead of trusting only the alert. Sender, receiver, subject and sender IP were all matching with the alert, so I was looking at the correct mail.

The mail body was very short, it was written like hey did you read breaking news about Covid-19, open it now. This type of urgent line is a common phishing trick to make the user open the attachment quickly without thinking. There was one password protected attachment also. Attackers put password on the attachment so that email security scanning becomes difficult, and they give the password in the mail itself so the user can open it easily. A genuine mail normally does not come like this.

![Phishing mail in Email Security](../images/soc140/step-02.png)

What I found in the email:

- Sender, receiver, subject and sender IP matched the alert
- Mail body was pushing to open the attachment quickly
- Attachment was password protected
- Password was given in the mail itself

## Attachment Analysis

I downloaded the attachment inside the lab and extracted it with the password given in the mail.

![Extracting the attachment](../images/soc140/step-03.png)

Inside I got one file, Material.pdf. I did not open this PDF directly, because opening an unknown file is exactly what the attacker wants. First checking its reputation is the safe way.

![Material.pdf file](../images/soc140/step-04.png)

I scanned Material.pdf on VirusTotal. 33 out of 63 vendors flagged this file as malicious, threat label was trojan.fraud/abdownloader, and categories were trojan, downloader and phishing. From this result it was confirmed that the file is not just suspicious, it is actually malicious. The SHA-256 hash of the file was 39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4, I copied it and saved it in my notes for artifacts and for searching later.

![VirusTotal result of Material.pdf](../images/soc140/step-05.png)

After that I did a deep scan of the same file on FileScan.io. I did this because only knowing the file is malicious is not enough, I wanted to know where this file connects after execution. That gives me the C2 indicators which I can search in our logs. FileScan.io marked the file as confirmed threat with phishing tags and gave me the IOCs of this file.

![FileScan.io result](../images/soc140/step-06.png)

From the IOC list I got the main indicators. The C2 domain was a[.]pomf[.]cat, C2 IP was 69[.]39[.]225[.]3, and one URL was also there, https://a[.]pomf[.]cat/hgfetb.R11. This means the malicious PDF was made to connect to this domain and IP for C2 communication after opening.

![C2 domain and IP in IOC list](../images/soc140/step-07.png)

Then I scanned the domain a[.]pomf[.]cat on VirusTotal to cross check my FileScan finding, because one tool's result should be verified before I put it in the case. 7 out of 93 vendors flagged it as malicious and phishing. So the C2 domain was confirmed malicious from both tools.

![VirusTotal result of the domain](../images/soc140/step-08.png)

What I found in attachment analysis:

- Extracted file name: Material.pdf
- VirusTotal result: 33 out of 63 vendors flagged it malicious
- Threat label: trojan.fraud/abdownloader
- Categories: trojan, downloader, phishing
- SHA-256 hash: 39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4
- FileScan.io result: confirmed threat with phishing tags
- C2 domain: a[.]pomf[.]cat
- C2 IP: 69[.]39[.]225[.]3
- C2 URL: https://a[.]pomf[.]cat/hgfetb.R11
- Domain VirusTotal result: 7 out of 93 vendors flagged it malicious

## Checking Logs

Now the main question was, did any system in our network actually connect to this C2? For this I searched the C2 IP 69[.]39[.]225[.]3 in Log Management. If a log came, it would mean some machine connected out and the case would become much more serious. But I got no log for it.

This result was matching with the alert, because device action was already Blocked, so the mail never reached the user, the file never executed, and no connection was made. This log check was my proof that there was no infection in this case, not just my assumption from the alert.

![Log search with no traffic](../images/soc140/step-09.png)

What I found in logs:

- Searched C2 IP: 69[.]39[.]225[.]3
- Result: no log found
- Meaning: no traffic went to the C2 domain or IP
- This matched the Blocked device action in the alert
- No execution and no infection found

## Playbook and Closing

Now all evidence was collected, so I opened the case and started the playbook. I prefer doing investigation first and playbook later, because then every answer is based on evidence, not on guess.

![Incident details](../images/soc140/step-10.png)

First step was Parse Email. I had already collected sender, receiver, SMTP address, subject and attachment details in the starting, so I moved to the next step.

![Parse Email step](../images/soc140/step-11.png)

Playbook asked if there is any attachment or URL in the mail. Attachment was there, so I selected Yes.

![Attachment question](../images/soc140/step-12.png)

Next it asked to analyse the attachment. I had already checked it on VirusTotal and FileScan.io, and both confirmed it malicious, so I selected Malicious.

![Attachment analysis result](../images/soc140/step-13.png)

Then it asked if the mail was delivered to the user. From the alert, device action was Blocked, so the mail was not delivered. I selected Not Delivered. This answer I gave from the alert and log evidence together, because no C2 traffic also proved the file never ran.

![Mail delivery question](../images/soc140/step-14.png)

After that I added artifacts in the case, so that the next analyst can search these indicators quickly. I added the sender email, Material.pdf hash, C2 IP 69[.]39[.]225[.]3 and C2 domain a[.]pomf[.]cat.

![Adding artifacts](../images/soc140/step-15.png)

Then I wrote the analyst note in my own words. I wrote that the file was a malicious trojan, I found C2 domain and IP after analysis, there was no log traffic for the suspicious domain and IP because the device was already blocked, so this alert is True Positive and successfully blocked, no execution or infection found. Analyst note should be short but it should cover what happened and why I am closing the case.

![Analyst note](../images/soc140/step-16.png)

Finally the case closed as True Positive with 100 percent playbook score. This verdict was correct because the attachment and C2 were confirmed malicious, even though the mail was blocked before reaching the user. True Positive here means the alert was real, not that the user got infected.

![Case closed](../images/soc140/step-17.png)

Final result of the case:

- Attachment or URL in mail: Yes
- Attachment result: Malicious
- Mail delivered to user: No, device action was Blocked
- C2 traffic in logs: No
- Artifacts added: sender email, file hash, C2 IP, C2 domain
- Final verdict: True Positive
- Playbook score: 100 percent

## What I Learned

From this case I learned that Device Action decides the urgency of a phishing alert. Blocked means the user was not exposed, but still we have to verify the attachment and check logs before closing, because closing only on the alert is not proper investigation.

I also learned that one tool is not enough. VirusTotal confirmed the file is malicious, and FileScan.io gave me the C2 domain and IP to search. And before closing any case, IOCs should be checked in logs also, because from there only we confirm if any connection was actually made or not.

One thing I could not check in this lab was email headers, so SPF, DKIM and DMARC I could not verify. In a real case I will check the Authentication-Results header also before closing, because that tells if the sender was spoofed or not.
