# SOC114 - Malicious Attachment Detected - Phishing Alert

This is a LetsDefend lab investigation which I did myself. The alert was SOC114, Malicious Attachment Detected, and the Event ID was 45. It was a high severity phishing alert.

First I opened the alert and noted the details. The mail came from accounting@cmail.carleton.ca and it was sent to richard@letsdefend.io. The subject was Invoice and the SMTP address was 49[.]234[.]43[.]39. One thing I noticed in starting only, the device action was Allowed. That means this mail was not blocked, it went to the user mailbox. So I had to check it properly because user can open it.

![Alert details](../images/soc114/step-01.png)

Then I went to Email Security and searched this mail. I got only 1 email with the same sender, receiver and Invoice subject.

![Email search result](../images/soc114/step-02.png)

I opened the mail. Inside it was written that your invoice for shopping is attached. There was one attachment with a password. This type of password protected attachment in a fake invoice mail is a common phishing trick, because scanning becomes difficult.

![Invoice mail with attachment](../images/soc114/step-03.png)

I downloaded the attachment in the lab and extracted it with the password given in the mail. Inside I got one Excel file. I did not open the file directly.

![Extracted Excel file](../images/soc114/step-04.png)

I checked the file hash on VirusTotal. 32 out of 56 vendors flagged this file as malicious. It was showing trojan.mathtype/abphisher and also CVE-2017-11882 exploit. So from here it was clear that attachment is really malicious. The SHA-256 hash of the file was 44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795.

![VirusTotal result of the file](../images/soc114/step-05.png)

After that I checked the Relations tab on VirusTotal to see where this file is connecting. I got 2 contacted URLs from andaluciabeach[.]net domain. One URL was downloading network.exe file, so that was looking more suspicious.

![Contacted URLs in Relations tab](../images/soc114/step-06.png)

I scanned that network.exe URL separately on VirusTotal. 8 out of 93 vendors flagged it as malicious and it was also tagged as downloads-pe. Means this URL was downloading an exe file.

![VirusTotal result of the URL](../images/soc114/step-07.png)

Then I searched andaluciabeach[.]net in Log Management to check if any system from our network connected to this domain or not. I found 1 proxy log. The source IP was 172[.]16[.]17[.]45 and destination was 5[.]135[.]143[.]133 on port 443. So connection was made, this was not only a delivered mail case.

![Log for the malicious domain](../images/soc114/step-08.png)

I opened the raw log to see full detail. In raw log the process was EQNEDT32.EXE and parent process was excel.exe. Request method was GET and device action was Allowed. From this I understood the full chain, Excel file opened, Equation Editor process ran because of the exploit, and then it tried to download network.exe from the malicious domain.

![Raw log details](../images/soc114/step-09.png)

From the source IP I searched the endpoint. I got RichardPRD machine, IP 172[.]16[.]17[.]45, Windows 10 and primary user was richard. This was the affected system.

![Richard endpoint details](../images/soc114/step-10.png)

Then I checked processes running on that machine. There I saw EXCEL.EXE, outlook.exe, EQNEDT32.EXE and also some suspicious processes like ccsvchst.exe and JuicyPotato.EXE. After seeing this I decided to contain the machine.

![Processes on Richard machine](../images/soc114/step-11.png)

I turned on containment for RichardPRD and got the confirmation that host is contained. Now this machine was isolated from the network.

![Host contained](../images/soc114/step-12.png)

After containment I deleted that malicious mail from the user inbox in Email Security, so user cannot open it again.

![Deleting the malicious mail](../images/soc114/step-13.png)

Now I had all evidence with me, so I started the playbook of the case.

![Incident details](../images/soc114/step-14.png)

First step was Parse Email. I had already collected sender, receiver, SMTP, subject and attachment details, so I went to next step.

![Parse Email step](../images/soc114/step-15.png)

Playbook asked if there is any attachment or URL in the mail. Attachment was there, so I selected Yes.

![Attachment question](../images/soc114/step-16.png)

Next it asked to analyse the attachment. I had already checked it on VirusTotal and it was malicious, so I selected Malicious.

![Attachment analysis result](../images/soc114/step-17.png)

Then it asked if mail was delivered to user or not. Device action was Allowed, so mail was delivered. I selected Delivered.

![Mail delivered question](../images/soc114/step-18.png)

Next step was to delete the mail from recipient mailbox. I had already deleted it, so I completed this step.

![Delete mail step](../images/soc114/step-19.png)

Then playbook asked if someone opened the malicious file or URL. From logs I had already seen the connection to andaluciabeach[.]net from excel.exe and EQNEDT32.EXE, so file was opened and executed. I selected Opened.

![File opened question](../images/soc114/step-20.png)

Next was containment step. I had already contained RichardPRD machine from Endpoint Security.

![Containment step](../images/soc114/step-21.png)

After that I added artifacts in the case. I added the malicious file hash, source email accounting@cmail.carleton.ca and malicious domain andaluciabeach[.]net. In screenshot hash type was selected as MD5, but actually that hash is SHA-256 because it is 64 characters long.

![Adding artifacts](../images/soc114/step-22.png)

Then I wrote the analyst note in my own words. I wrote that this is a true positive alert, phishing mail contained malware, user opened the mail and it executed, we contained the user machine and deleted the mail from user inbox.

![Analyst note](../images/soc114/step-23.png)

In final review I selected True Positive and submitted the case.

![True Positive selected](../images/soc114/step-24.png)

Case closed as True Positive with 100 percent playbook score. Playbook answers also confirmed that mail was delivered and malicious file was opened.

![Case closed](../images/soc114/step-25.png)

From this case I learned one important thing. If device action is Allowed, then we should not treat it like a normal phishing mail. We have to check logs, check endpoint and contain the machine fast if file is executed. Also raw log is very helpful, because from raw log only I got the full story of excel.exe to EQNEDT32.EXE to network.exe download.

One thing I could not check in this lab was email headers, so SPF, DKIM and DMARC I could not verify. In a real case I will check headers also before closing the case.
