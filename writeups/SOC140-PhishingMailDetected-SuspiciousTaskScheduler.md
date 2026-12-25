# SOC140 - Phishing Mail Detected - Suspicious Task Scheduler

This is a LetsDefend lab investigation which I did myself. The alert was SOC140, Phishing Mail Detected - Suspicious Task Scheduler, and the Event ID was 82. It was a medium severity phishing alert.

First I opened the alert and noted the details. The mail came from aaronluo@cmail.carleton.ca and it was sent to mark@letsdefend.io. The subject was COVID19 Vaccine and the SMTP address was 189[.]162[.]189[.]159. One thing I noticed in starting only, the device action was Blocked. That means this mail did not reach the user mailbox, so it could not execute on user side. Still I checked everything properly to confirm.

![Alert details](../images/soc140/step-01.png)

Then I went to Email Security and opened the same mail. Sender, receiver, subject and sender IP were matching with the alert. Mail body was very short, it was written like hey did you read breaking news about Covid-19, open it now. There was one password protected attachment also. This type of attachment in a fake mail is a common phishing trick, because scanning becomes difficult.

![Phishing mail in Email Security](../images/soc140/step-02.png)

I downloaded the attachment in the lab and extracted it with the password given in the mail.

![Extracting the attachment](../images/soc140/step-03.png)

Inside I got one file, Material.pdf. I did not open this PDF directly because opening unknown attachment is not safe. First scanning is the right way.

![Material.pdf file](../images/soc140/step-04.png)

I scanned Material.pdf on VirusTotal. 33 out of 63 vendors flagged this file as malicious. It was showing trojan.fraud/abdownloader and categories were trojan, downloader and phishing. So from here it was clear that file is really malicious. I copied the hash and saved it in my notes. The SHA-256 hash was 39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4.

![VirusTotal result of Material.pdf](../images/soc140/step-05.png)

After that I did deep scan of the same file on FileScan.io to get more details. It marked the file as confirmed threat with phishing tags and gave me the IOCs of this file.

![FileScan.io result](../images/soc140/step-06.png)

From the IOC list I got the main indicators. The C2 domain was a[.]pomf[.]cat and C2 IP was 69[.]39[.]225[.]3. One URL was also there, https://a[.]pomf[.]cat/hgfetb.R11. Means this malicious PDF was connected to this domain and IP for C2 communication.

![C2 domain and IP in IOC list](../images/soc140/step-07.png)

Then I scanned the domain a[.]pomf[.]cat on VirusTotal to cross check. 7 out of 93 vendors flagged it as malicious and phishing. So my FileScan finding was also confirmed from VirusTotal.

![VirusTotal result of the domain](../images/soc140/step-08.png)

Now I searched the C2 IP 69[.]39[.]225[.]3 in Log Management to check if any traffic went to this IP or domain. I got no log for it. This was matching with the alert because device action was already Blocked, so no connection was made and no infection happened.

![Log search with no traffic](../images/soc140/step-09.png)

Now I had all evidence with me, so I opened the case and started the playbook.

![Incident details](../images/soc140/step-10.png)

First step was Parse Email. I had already collected sender, receiver, SMTP, subject and attachment details, so I went to next step.

![Parse Email step](../images/soc140/step-11.png)

Playbook asked if there is any attachment or URL in the mail. Attachment was there, so I selected Yes.

![Attachment question](../images/soc140/step-12.png)

Next it asked to analyse the attachment. I had already checked it on VirusTotal and FileScan.io and both confirmed it malicious, so I selected Malicious.

![Attachment analysis result](../images/soc140/step-13.png)

Then it asked if mail was delivered to user or not. Device action was Blocked, so mail was not delivered. I selected Not Delivered.

![Mail delivery question](../images/soc140/step-14.png)

After that I added artifacts in the case. I added the sender email, Material.pdf hash, C2 IP 69[.]39[.]225[.]3 and C2 domain a[.]pomf[.]cat.

![Adding artifacts](../images/soc140/step-15.png)

Then I wrote the analyst note in my own words. I wrote that file was a malicious trojan, I found C2 domain and IP after analysis, there was no log traffic for suspicious domain and IP because device was already blocked, so this alert is True Positive and successfully blocked, no execution or infection found.

![Analyst note](../images/soc140/step-16.png)

Finally case closed as True Positive with 100 percent playbook score.

![Case closed](../images/soc140/step-17.png)

From this case I learned that unknown attachment should never be opened directly, first scan it. One tool is also not enough, VirusTotal confirmed the file and FileScan.io gave me the C2 domain and IP. And before closing any case, IOCs should be checked in logs also, because from there only we confirm if any connection was made or not.

One thing I could not check in this lab was email headers, so SPF, DKIM and DMARC I could not verify. In a real case I will check headers also before closing the case.
