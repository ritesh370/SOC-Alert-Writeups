# SOC165 - Possible SQL Injection Payload Detected

This was a LetsDefend lab investigation, Event ID 115, a high severity web attack alert. This time it was not a phishing mail, it was an attack on our web server. I am writing the steps in the same order I actually did them, and also why I did each step.

## Alert Details

First I opened the alert and collected the basic details. The rule was SOC165 - Possible SQL Injection Payload Detected, type was Web Attack, difficulty Medium, and MITRE ATT&CK technique shown in the alert was T1190, which is Exploit Public-Facing Application.

The traffic came from source IP 167[.]99[.]169[.]17 to our web server WebServer1001. Device Action was Allowed and HTTP method was GET. The requested URL was the search page with an encoded payload, and the alert trigger reason was clear: Requested URL Contains OR 1 = 1. This is a classic SQL injection test payload, attackers use it to check if the database query can be manipulated. But only from the alert I could not say the attack was successful, for that I had to decode the URL and check logs.

![Alert details](../images/soc165/step-01.png)

What I found in the alert:

- Event ID: 115, SOC165 - Possible SQL Injection Payload Detected
- Severity: High
- Type: Web Attack, Difficulty: Medium
- MITRE ATT&CK shown in alert: T1190
- Hostname: WebServer1001
- Source IP: 167[.]99[.]169[.]17
- Destination: 172[.]16[.]17[.]18, port 443
- HTTP method: GET
- Device Action: Allowed
- Alert trigger reason: Requested URL Contains OR 1 = 1

## Decoding the URL

The URL in the alert was URL-encoded, like %22%20OR%201%20%3D%201%20--%20-. Reading encoded payload directly is confusing and I can miss something, so I put the full URL in a URL Decoder tool. This is a small step but very important in web attack cases, because the real payload is hidden inside encoding.

![Encoded URL in decoder](../images/soc165/step-02.png)

After decoding, the URL became clear: the search query was " OR 1 = 1 -- -. Now there was no doubt, this is a SQL injection payload. The attacker was trying to make the database condition always true with OR 1 = 1, and the double dash is used to comment out the rest of the query.

![Decoded SQL injection payload](../images/soc165/step-03.png)

What I found after decoding:

- Encoded payload: %22%20OR%201%20%3D%201%20--%20-
- Decoded payload: " OR 1 = 1 -- -
- Meaning: classic SQL injection attempt on the search page

## Checking the Attacker IP

Next I checked the source IP 167[.]99[.]169[.]17 on VirusTotal. I did this to understand who is behind this traffic, is it a normal user IP or a known bad IP. 2 out of 92 vendors flagged this IP as malicious, category Phishing, and it belongs to DigitalOcean in the US. A cloud server IP sending SQL injection payloads to our web server is not normal user behaviour, this looks like attacker infrastructure.

![VirusTotal result of source IP](../images/soc165/step-04.png)

What I found about the source IP:

- Source IP: 167[.]99[.]169[.]17
- VirusTotal: 2 out of 92 vendors flagged it malicious
- Category shown: Phishing
- Owner: DigitalOcean, LLC, US

## Checking Logs

Now the main question was, how many times did this attacker try, and what response did our server give. For this I searched the source IP in Log Management. I found multiple firewall logs on 2022-02-25 between 03:30 and 03:34, all from 167[.]99[.]169[.]17 to 172[.]16[.]17[.]18 on port 443. So this was not one single request, the attacker sent repeated requests in a few minutes.

![Firewall logs for attacker IP](../images/soc165/step-05.png)

Then I opened raw logs one by one, because the log list only shows IP and port, raw log shows the actual URL, response status and response size. This response size is very important in SQL injection cases to judge if the attack worked.

First raw log was the main page request. Response status was 200 and response size was 3547. This looks like normal reconnaissance, attacker first opened the website normally to see it is working.

![Raw log main page 200](../images/soc165/step-06.png)

Next raw log showed a payload with a single quote and OR 1, response status 500 and response size 948. Status 500 means server error. The application broke on this input instead of handling it safely.

![Raw log payload 500 error](../images/soc165/step-07.png)

Another raw log showed only a single quote in the search query, and again status 500 with same response size 948. A single quote breaking the page is a strong sign of error-based SQL injection vulnerability, because the quote is reaching the database query without proper handling.

![Raw log single quote 500](../images/soc165/step-08.png)

The last raw log I checked was the full payload " OR 1 = 1 -- -, and again status 500 and same response size 948. Response size same raha har payload par, 948 hi raha. If the attack was successful and data came out, response size should change or become bigger. Same size and same 500 error means the server gave the same error page every time, so attack successful nahi hua. But the vulnerability is there, because user input is breaking the database query. This is error-based SQL injection vulnerability and it should be fixed, otherwise a better payload can extract data later.

![Raw log full payload 500](../images/soc165/step-09.png)

What I found in logs:

- Multiple firewall logs from 167[.]99[.]169[.]17 on 2022-02-25, 03:30 to 03:34
- Destination: 172[.]16[.]17[.]18, port 443
- Main page request: status 200, response size 3547
- Payload requests: status 500, response size 948 every time
- Single quote alone also gave 500 error
- Meaning: attack was not successful, but error-based SQL injection vulnerability is present

## Playbook and Closing

Now I had all evidence, so I started the playbook. First step was to understand why the alert was triggered. I had already done that, the rule triggered because the URL contained OR 1 = 1 payload against our web server.

![Understand why alert triggered](../images/soc165/step-10.png)

Next step was Collect Data. I had already collected source IP ownership and reputation from VirusTotal, destination hostname WebServer1001, and traffic direction from logs.

![Collect data step](../images/soc165/step-11.png)

Then playbook asked, is traffic malicious. Based on decoded payload, bad IP reputation and repeated payload requests in logs, I selected Malicious. This was not a normal user searching something, this was a proper injection attempt.

![Traffic malicious question](../images/soc165/step-12.png)

The same question screen came again in my screenshots, my answer was same, Malicious.

![Traffic malicious question again](../images/soc165/step-13.png)

Next it asked the attack type. From the decoded payload and log behaviour, answer was SQL Injection.

![Attack type SQL Injection](../images/soc165/step-14.png)

Then it asked if this was a planned test, like a penetration test or attack simulation. There was no such indication, source was an external DigitalOcean IP with bad reputation, so I selected Not Planned.

![Planned test question](../images/soc165/step-15.png)

The same planned test screen came again in my screenshots, answer remained Not Planned.

![Planned test question again](../images/soc165/step-16.png)

Next was direction of traffic. Source was internet IP and destination was our company web server, so I selected Internet to Company Network.

![Direction of traffic](../images/soc165/step-17.png)

Then playbook explained how to check whether the attack was successful, including checking HTTP response size in SQL injection. I had already done exactly this in raw logs.

![Check attack successful guidance](../images/soc165/step-18.png)

Then it asked, was the attack successful. My answer was No, because every payload got 500 error with same response size 948, no data came out in response. Attack try hua, lekin successful nahi hua.

![Attack successful question](../images/soc165/step-19.png)

After that I added artifacts in the case, so next analyst can search quickly. I added source IP, destination IP and the SQL injection URLs.

![Adding artifacts](../images/soc165/step-20.png)

Next question was Tier 2 escalation. Escalation is needed when attack succeeds or internal device is compromised. Here attack from internet did not succeed, so I selected No.

![Tier 2 escalation question](../images/soc165/step-21.png)

Then I wrote the analyst note covering the timeline, source IP accessing the web server over HTTPS, main page 200 response as reconnaissance, and then multiple SQL injection payloads targeting the database. Analyst note should tell the full story in short, what happened and what I concluded.

![Analyst note](../images/soc165/step-22.png)

In final review I selected True Positive, because this was a real SQL injection attempt with real payloads, even though it did not succeed. True Positive does not always mean attack successful, it means the alert was correct.

![True Positive selected](../images/soc165/step-23.png)

The case closed as True Positive with 100 percent playbook score, 30 points, SLA 94.03. Playbook answers confirmed my findings, attack was not successful and Tier 2 escalation was not needed.

![Case closed](../images/soc165/step-24.png)

![Case closed details](../images/soc165/step-25.png)

Final result of the case:

- Traffic malicious: Yes
- Attack type: SQL Injection
- Planned test: No
- Direction: Internet to Company Network
- Attack successful: No, 500 error and same response size 948 on every payload
- Tier 2 escalation: No
- Final verdict: True Positive
- Playbook score: 100 percent

## What I Learned

From this case I learned that decoding the URL is the first real step in web attack analysis. Encoded payload looks like gibberish, but after decoding the intention becomes clear in one second.

I also learned how to judge SQL injection success from logs. Response status and response size tell the story. Here main page gave 200 with size 3547, but every payload gave 500 with same size 948. Same size means same error page, so no data leaked and attack failed. But a single quote breaking the application is still a vulnerability. Error-based SQL injection hai, isko theek karna chahiye, warna kal koi better payload se data nikaal sakta hai.

My recommendation for fixing this, which I did not do myself in the lab, is to use parameterized queries or prepared statements in the application code so user input never becomes part of the SQL query, validate and sanitize search input, hide detailed database errors from users, and block attacker IP 167[.]99[.]169[.]17 at the firewall or WAF. Blocking and fixing are recommendations from my side, in this lab I only investigated and closed the case.
