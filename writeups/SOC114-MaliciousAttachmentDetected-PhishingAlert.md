# SOC114 - Malicious Attachment Detected - Phishing Alert

This was a LetsDefend lab investigation, Event ID 45, a high severity phishing alert. I am writing the steps in the same order I actually did them, and also why I did each step, because only screenshots do not explain the thinking behind the investigation.

## Alert Details

First I opened the alert and collected the basic details before touching anything else. The mail came from accounting@cmail.carleton.ca to richard@letsdefend.io, subject was Invoice, and SMTP address was 49[.]234[.]43[.]39.

The most important thing I noticed here was Device Action: Allowed. This one field changes the whole case. If it was Blocked, the mail never reached the user and my work was mostly verification. But Allowed means the mail went to Richard's mailbox, so there was a real chance that he opened it. Because of this, I knew I have to check not only the mail, but also the endpoint and logs.

![Alert details](../images/soc114/step-01.png)

What I found in the alert:

- Event ID: 45, SOC114 - Malicious Attachment Detected
- Severity: High
- Sender: accounting@cmail.carleton.ca
- Receiver: richard@letsdefend.io
- Subject: Invoice
- SMTP address: 49[.]234[.]43[.]39
- Device Action: Allowed, means mail was delivered to user

## Checking the Email

Next I went to Email Security and searched for this mail. I did this to confirm the alert details myself instead of trusting only the alert, and also to see if the same mail went to other users. I found only 1 email, same sender, same receiver, same Invoice subject. So the scope was looking limited to Richard only.

![Email search result](../images/soc114/step-02.png)

Then I opened the mail. The body was very short, it said your invoice for the shopping you have done is attached. There was a password protected attachment. This is a common phishing trick, attackers put password on the zip so that email security scanning becomes difficult, and they give the password in the mail itself so user can open it easily. A genuine invoice mail normally does not come like this.

![Invoice mail with attachment](../images/soc114/step-03.png)

What I found in the email:

- Only 1 email found for this sender and subject
- Mail body was asking to open the attached invoice
- Attachment was password protected
- Password was given in the mail itself

## Attachment Analysis

I downloaded the attachment inside the lab and extracted it with the password given in the mail. Inside I got an Excel file. I did not open it directly, because opening an unknown file is exactly what the attacker wants. First checking its reputation is the safe way.

![Extracted Excel file](../images/soc114/step-04.png)

I checked the file hash on VirusTotal. 32 out of 56 vendors flagged it as malicious, threat label was trojan.mathtype/abphisher, and it was also showing CVE-2017-11882 exploit. This CVE is an old Microsoft Equation Editor vulnerability which is still used in phishing documents. From this result it was confirmed that the attachment is not just suspicious, it is actually malicious. The SHA-256 hash of the file was 44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795, I noted it for artifacts and for searching later.

![VirusTotal result of the file](../images/soc114/step-05.png)

After that I checked the Relations tab on VirusTotal. I did this because only knowing the file is malicious is not enough, I wanted to know where this file connects after execution. That gives me the C2 indicators which I can search in our logs. In Relations I got 2 contacted URLs from andaluciabeach[.]net domain, and one URL was downloading network.exe. A document downloading an exe file is a very strong malicious sign.

![Contacted URLs in Relations tab](../images/soc114/step-06.png)

I scanned that network.exe URL separately on VirusTotal to verify it independently, because sometimes contacted URLs can be normal also. Here 8 out of 93 vendors flagged it as malicious and it was tagged downloads-pe, which means it downloads a Windows executable. So both the file and its download URL were malicious.

![VirusTotal result of the URL](../images/soc114/step-07.png)

What I found in attachment analysis:

- Extracted file was an Excel file
- VirusTotal result: 32 out of 56 vendors flagged it malicious
- Threat label: trojan.mathtype/abphisher
- Exploit: CVE-2017-11882
- SHA-256 hash: 44e65a641fb970031c5efed324676b5018803e0a768608d3e186152102615795
- Contacted domain: andaluciabeach[.]net
- Malicious URL: andaluciabeach[.]net/image/network.exe
- URL VirusTotal result: 8 out of 93 vendors flagged it malicious

## Checking Logs

Now the main question was, did any system in our network actually connect to this domain? For this I searched andaluciabeach[.]net in Log Management. If no log came, it would mean the file maybe did not execute. But I found 1 proxy log, source IP 172[.]16[.]17[.]45 and destination 5[.]135[.]143[.]133 on port 443. This changed the case from delivered mail to executed malware.

![Log for the malicious domain](../images/soc114/step-08.png)

I opened the raw log because the log list only shows IP and port, raw log shows the full story. In raw log, process was EQNEDT32.EXE and parent process was excel.exe, request method GET and device action Allowed. From this I understood the complete chain: Richard opened the Excel file, Equation Editor process started because of the CVE-2017-11882 exploit, and then it connected to the malicious domain to download network.exe. This one log was my strongest evidence.

![Raw log details](../images/soc114/step-09.png)

What I found in logs:

- 1 proxy log for andaluciabeach[.]net
- Source IP: 172[.]16[.]17[.]45
- Destination IP: 5[.]135[.]143[.]133, port 443
- Process: EQNEDT32.EXE
- Parent process: excel.exe
- Request method: GET
- Device Action in log: Allowed
- Meaning: file was opened and it connected to the malicious domain

## Containment

From the source IP in the log, I searched Endpoint Security to find which machine this is. I got RichardPRD, IP 172[.]16[.]17[.]45, Windows 10, primary user richard. This was the affected system, so now my focus shifted from mail analysis to this endpoint.

![Richard endpoint details](../images/soc114/step-10.png)

Before containing, I checked the running processes on that machine to see the current condition. There I saw EXCEL.EXE, outlook.exe, EQNEDT32.EXE, and also suspicious processes like ccsvchst.exe and JuicyPotato.EXE. JuicyPotato is known for privilege escalation, so this machine was not safe to leave on the network.

![Processes on Richard machine](../images/soc114/step-11.png)

That is why I contained RichardPRD first, before completing the playbook. In a real incident, stopping the machine from talking to the attacker is more urgent than filling the case form. I turned on containment and got the confirmation, host contained. Now the machine was isolated.

![Host contained](../images/soc114/step-12.png)

After containment, I deleted the malicious mail from Richard's inbox in Email Security. This step is important so that the user cannot open the same mail again, and also the same attachment does not remain in the mailbox.

![Deleting the malicious mail](../images/soc114/step-13.png)

What I found on the endpoint:

- Hostname: RichardPRD
- IP address: 172[.]16[.]17[.]45
- Operating system: Windows 10
- Primary user: richard
- Suspicious processes: EQNEDT32.EXE, ccsvchst.exe, JuicyPotato.EXE
- Action taken: host contained
- Malicious mail deleted from user inbox

## Playbook and Closing

Now all evidence was collected and the machine was already contained, so I started the playbook. I prefer doing investigation first and playbook later, because then every answer is based on evidence, not on guess.

![Incident details](../images/soc114/step-14.png)

First step was Parse Email. I had already collected sender, receiver, SMTP address, subject and attachment details in the starting, so I moved to the next step.

![Parse Email step](../images/soc114/step-15.png)

Playbook asked if there is any attachment or URL in the mail. Attachment was there, so I selected Yes.

![Attachment question](../images/soc114/step-16.png)

Next it asked to analyse the attachment. I had already checked it on VirusTotal, 32 out of 56 vendors said malicious, so I selected Malicious.

![Attachment analysis result](../images/soc114/step-17.png)

Then it asked if the mail was delivered to the user. From the alert, device action was Allowed, so yes, mail was delivered. I selected Delivered.

![Mail delivered question](../images/soc114/step-18.png)

Next step was deleting the mail from the recipient mailbox. I had already done this from Email Security, so I completed this step.

![Delete mail step](../images/soc114/step-19.png)

Then playbook asked if someone opened the malicious file or URL. This answer I gave from log evidence, not from assumption. The proxy log and raw log showed excel.exe and EQNEDT32.EXE connecting to andaluciabeach[.]net, which only happens when the file is opened and executed. So I selected Opened.

![File opened question](../images/soc114/step-20.png)

Next was the containment step. I had already contained RichardPRD from Endpoint Security before starting the playbook, so this step was already done from my side.

![Containment step](../images/soc114/step-21.png)

After that I added artifacts in the case, so that the next analyst can search these indicators quickly. I added the malicious file hash, source email accounting@cmail.carleton.ca, and malicious domain andaluciabeach[.]net. One small mistake in the screenshot, hash type was selected as MD5, but actually this hash is SHA-256 because it is 64 characters long. I will take care of artifact type from next time.

![Adding artifacts](../images/soc114/step-22.png)

Then I wrote the analyst note in my own words. I wrote that this is a true positive alert, the phishing mail contained malware, user opened the mail and it executed, we contained the user machine and deleted the mail from the user inbox. Analyst note should be short but it should cover what happened and what action was taken.

![Analyst note](../images/soc114/step-23.png)

In final review I selected True Positive, because every evidence was matching: malicious attachment, delivered mail, file opened, C2 connection in logs, and suspicious processes on the endpoint.

![True Positive selected](../images/soc114/step-24.png)

The case closed as True Positive with 100 percent playbook score. Playbook answers also confirmed my findings, mail was Delivered and malicious file was Opened.

![Case closed](../images/soc114/step-25.png)

Final result of the case:

- Attachment or URL in mail: Yes
- Attachment result: Malicious
- Mail delivered to user: Yes
- Malicious file opened: Yes
- Containment done: Yes
- Artifacts added: file hash, sender email, malicious domain
- Final verdict: True Positive
- Playbook score: 100 percent

## What I Learned

From this case I learned that Device Action decides the urgency of a phishing alert. Allowed means user was exposed, so checking logs and endpoint becomes compulsory, only scanning the attachment is not enough.

I also learned the value of the Relations tab and raw logs. Relations gave me the C2 domain to search, and raw log gave me the full execution chain from excel.exe to EQNEDT32.EXE to network.exe download. Without these two steps, I could not prove that the file actually executed.

One thing I could not check in this lab was email headers, so SPF, DKIM and DMARC I could not verify. In a real case I will check the Authentication-Results header also before closing, because that tells if the sender was spoofed or not.
