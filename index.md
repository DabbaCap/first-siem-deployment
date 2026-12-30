# 1.1 "Teaser" overview
For this project, I wanted to see how adding a new log source to my existing Wazuh SIEM could improve visibility into security activity on a Windows machine. While looking through my existing configuration, I noticed that Microsoft Defender logs were not being collected, so I decided to add them and see what kind of information I could get from them.

After configuring Wazuh to collect Defender events, I ran three experiments using a Quick Scan, a standalone EICAR test file, and a compressed EICAR test file. I compared the events generated on the Windows machine with what appeared in Wazuh.

Along the way, I ran into a few issues, especially when trying to find the right events among all the other logs. I'll go over how I worked through those issues, what my results looked like, and what I learned about using a SIEM to monitor endpoint security. 

# 1.2 Introducing yourself to the cyber community
Hi everyone! 

My name is Ahjay Bonilla, and I'm an IT major/graduate currently exploring the world of cybersecurity through TripleTen. My background is a little bit of everything. I used to stream on Twitch, work as a logistics manager, and have always been curious about technology and how things work behind the scenes.

Working in logistics taught me just how frustrating phishing can be for companies. Something as simple as a convincing email can potentially put an entire business at risk. It made me curious about what goes on behind the scenes to prevent these situations and how security professionals identify threats before they become bigger problems.

Going from managing logistics and streaming on Twitch to digging through security logs wasn't exactly the career path I had imagined, but here I am! One thing I've come to enjoy about cybersecurity is that there's always something new to figure out. Sometimes, finding the answer is more satisfying than getting everything right on the first try.

This is my first cybersecurity blog post, and deploying a SIEM is just one of many steps in my journey into infosec. I'm excited to keep learning, make a few mistakes along the way (hopefully not too many), and share my experiences with others who are figuring things out just like I am.

Hopefully, someone out there finds my experience useful. If nothing else, maybe I can save you some time staring at the wrong tab in Wazuh. :)

# 2.1 Implementing my modification

For my modification, I decided to add Microsoft Defender as an additional log source to my existing Wazuh SIEM environment. I wanted to see how antivirus activity could be monitored from a centralized location rather than having to access the endpoint directly every time I wanted to investigate something.

### Reviewing the existing configuration

I started by accessing ad01, a Windows Server 2019 endpoint, through my CloudShare environment. I opened the Wazuh dashboard and navigated to the endpoint's configuration settings to see which logs were already being collected.

Under the Windows Events section, I found four existing event channels:

- Application
    
- Security
    
- System
    
- Microsoft-Windows-Sysmon/Operational
    

Windows Defender was not listed, which gave me a starting point for my modification.

### Checking Microsoft Defender

Before changing anything, I wanted to make sure Microsoft Defender was actually running on ad01. I opened PowerShell as an administrator and checked the antivirus status using the following command:

```
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
```

The results showed that the antivirus service and real-time protection were enabled.

I also checked the Defender service using:

```
Get-Service WinDefend
```

The service was running, so I knew that Defender was active on the endpoint.

Next, I checked whether the Windows Defender Operational event channel was enabled:

```
Get-WinEvent -ListLog 'Microsoft-Windows-Windows Defender/Operational' |
Select-Object LogName, IsEnabled, RecordCount
```

The results showed that the event channel was enabled and already contained 3,280 records. This confirmed that Defender was generating logs locally, even though Wazuh was not yet configured to collect them through this channel.

### Modifying the Wazuh agent configuration

I located the Wazuh agent configuration file on ad01 at:

`C:\Program Files (x86)\ossec-agent\ossec.conf`

After opening the file and reviewing the existing log collection settings, I added the following configuration inside the existing ossec_config section:

```
<localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
</localfile>
```

The location specifies which Windows event channel I wanted Wazuh to monitor, while the log format tells Wazuh how to collect and process those events.

After saving the file, I checked the XML syntax using PowerShell to make sure I hadn't introduced any formatting errors. The validation returned a message confirming that the XML syntax was valid.

I then restarted the Wazuh agent using:

```
Restart-Service -Name wazuh
```

### Verifying the modification

Once the agent restarted, I returned to the Wazuh dashboard and navigated back to the Windows Events configuration for ad01.

This time, the Microsoft-Windows-Windows Defender/Operational channel appeared alongside the four original event channels.

Seeing the new channel in the dashboard was a good sign, but I didn't want to assume that everything was working just because the configuration appeared correctly. I still needed to generate actual Defender events and verify that they were reaching Wazuh.

To do this, I planned three experiments involving routine antivirus scans and EICAR antivirus test files. These experiments would allow me to see how Defender recorded different types of activity and whether Wazuh received the corresponding events.

# 2.2 A mistake I made during setup

One of the first mistakes I made was looking in the wrong section of the Wazuh dashboard.

When I initially checked the log collection settings, I was looking under the Logs tab instead of the Windows Events tab. I expected all the monitored log sources to appear in the same place, so I was confused when I couldn't find the Windows event channels I was looking for.

After taking a closer look at the available tabs, I realized that Wazuh separates regular log files from Windows event channels. I switched to the Windows Events tab and also checked the ossec.conf file directly to confirm which sources were configured.

Although this was a relatively small mistake, it taught me something useful about how Wazuh organizes and collects different types of logs. It also reminded me not to assume that something is missing or broken just because I can't find it where I originally expected it to be.

If I were to do this project again, I would start by identifying the type of log source I wanted to monitor and checking both the dashboard and the configuration file before making any changes.

# 3.1 Experiment #1 – Testing Malware Detection with the EICAR Test File
For my first experiment, I wanted to test whether Microsoft Defender could detect a suspicious file and whether the resulting security events would appear in Wazuh.

Instead of using actual malware, I used the EICAR test file. This is a harmless file designed to trigger antivirus software, making it a safe option for testing in my CloudShare environment.

When I first attempted to download the standalone EICAR file, my browser opened a new tab displaying the contents of the file as plain text. I initially thought clicking the download button would automatically save the file, but that wasn't what happened.

After trying again and getting the same result, I switched to PowerShell to complete the test. Microsoft Defender successfully detected and quarantined the file.

I checked the Windows Defender Operational event log using the following PowerShell command:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Windows Defender/Operational'
    StartTime = (Get-Date).AddMinutes(-10)
} -MaxEvents 20 |
Select-Object TimeCreated, Id, Message |
Format-List
```

The results showed two important event IDs:

- Event ID 1116 – Microsoft Defender detected a threat.
    
- Event ID 1117 – Microsoft Defender took remediation action.
    

Defender identified the file as Virus:DOS/EICAR_Test_File and classified its severity as Severe.

The detection event was recorded at 12:27:19 PM, followed by the remediation event at 12:27:35 PM. The file was successfully quarantined, and no additional action was required.

I then opened Wazuh Discover and searched for the corresponding Windows Defender events. My search returned two hits, and I expanded the remediation event to confirm that the threat name and event ID matched the information I had collected locally.

This experiment showed me that I could monitor antivirus detection and remediation activity through Wazuh without having to access the endpoint directly every time.

# 3.2 Experiment #2 – Validating Routine Antivirus Scan Logging
For my second experiment, I wanted to see whether Wazuh could collect routine antivirus activity rather than just events related to malware detection.

I ran a Microsoft Defender Quick Scan on ad01 using PowerShell:

```powershell
Start-MpScan -ScanType QuickScan
```

After the scan finished, I checked the Windows Defender Operational event log to see what events had been generated.

I found the following event IDs:

- Event ID 1000 – Antivirus scan started.
    
- Event ID 1001 – Antivirus scan completed.
    
- Event ID 2010 – Defender used cloud protection to obtain additional security intelligence.
    

The scan started at 2:36:09 PM and finished at 2:36:51 PM. According to the recorded timestamps, the scan took approximately 42 seconds.

### A mistake I made during this experiment

When I first searched for the results in Wazuh, I filtered by the endpoint name and selected the time range between approximately 2:30 PM and 3:00 PM.

My search returned 107 hits. At first, I thought I had found the events I was looking for, but after expanding one of the records, I noticed that it was actually a Sysmon file creation event related to Google Chrome.

This made me realize that my search was too broad. Since Wazuh was collecting multiple types of logs from ad01, filtering by the endpoint alone wasn't enough to isolate Defender activity.

I corrected my search by adding the Windows Defender Operational event channel:

```
agent.name:"ad01" AND data.win.system.channel:"Microsoft-Windows-Windows Defender/Operational"
```

After applying this filter, my results went from 107 hits to just three.

I was then able to review the relevant Defender events and compare the scan information in Wazuh with what I had collected locally through PowerShell.

This was one of the more useful learning experiences during the project. I realized that having a large amount of data in a SIEM doesn't necessarily make an investigation easier. Knowing how to narrow down the results and identify relevant information is just as important as collecting the logs in the first place.
# 3.3 Experiment #3 – Testing a Compressed EICAR File
For my third experiment, I wanted to see whether Defender would respond differently to a compressed version of the EICAR test file.

I downloaded the ZIP version of the EICAR file from the official EICAR website. Defender detected the file and successfully quarantined it.

I used PowerShell again to review the Windows Defender Operational event log and found Event IDs 1116 and 1117.

However, I noticed something interesting when comparing these results with the standalone EICAR test.

Instead of identifying the file as **Virus:DOS/EICAR_Test_File**, Defender identified the compressed version as **Tool:Win32/EICAR_Test_File.**

The detection source was also different. The standalone file was detected through Real-Time Protection, while the compressed file was associated with Downloads and attachments.

The detection event was recorded at 10:39:22 AM, followed by the remediation event at 10:39:26 AM. Defender successfully quarantined the file, and no additional action was required.

I returned to Wazuh Discover and verified that the remediation event was present. The event ID and threat name matched the information recorded locally on ad01.

Although both tests involved EICAR, the information recorded by Defender was not exactly the same. Since I also used different methods to introduce the files to the endpoint, I couldn't conclude that compression alone caused these differences.

What I found interesting was how much additional context was available within each event. Looking beyond the event ID and severity helped me understand how Defender encountered the file and what action it took.

This experiment gave me a better appreciation for why security analysts need to examine individual event details rather than relying entirely on alert titles or severity levels.

# 4.1 Summary of experimental findings
Overall, adding Microsoft Defender logs to Wazuh was successful. I was able to collect information about both routine antivirus activity and potential malware detections.

The standalone EICAR test showed that Defender could detect and quarantine the test file, while Wazuh collected the related events. The Quick Scan experiment showed that Wazuh could also collect information about normal antivirus activity, such as when a scan started and finished. The compressed EICAR test produced similar detection and quarantine results, but I noticed differences in the threat names, categories, and detection sources.

Before this project, I didn't realize how much useful information could come from adding a single log source. These experiments helped me understand how Defender and Wazuh work together and how collecting additional logs can give an analyst a better understanding of what is happening on an endpoint. 

# 4.2 Advice on avoiding mistakes
One piece of advice I would give to someone working on a similar project is to take the time to understand their existing configuration before making any changes. During my setup, I initially looked at the wrong tab in Wazuh, which caused some confusion about what logs were being collected.

I would also recommend being specific when searching for events. During my Quick Scan experiment, I initially received 107 hits, but the record I opened was unrelated to my test. Narrowing down my search to the Defender event channel made it much easier to find the information I needed.

Lastly, don't assume that a configuration is working just because it appears in the dashboard. Generate a test event and compare the local logs with what appears in the SIEM. This can save time when troubleshooting and help avoid drawing the wrong conclusions. 

# 5.1 The coolest thing I learned
One of the coolest things I learned during this project was how much information can be collected from a single security event. Before working on this project, I mostly thought of antivirus software as something that detects and removes threats in the background. I never really thought about what information was being recorded during that process.

Seeing Defender detect the EICAR test file and then finding the corresponding event in Wazuh was probably my favorite part of the project. I was also surprised that the standalone and compressed versions of the EICAR file were classified differently by Defender. It made me realize how important it is for a security analyst to look beyond the initial alert and pay attention to the individual event details.

Being able to generate these events myself and investigate them made the learning experience much more interesting than simply reading about how a SIEM works. 

# 5.2 One piece of advice
If I could give one piece of advice to someone starting their first SIEM project, it would be to take things one step at a time. I would recommend checking that each part of the configuration works before moving on to the next step.

Something I wish I had understood earlier was the importance of knowing what information I was actually looking for before searching through logs. It can be overwhelming when hundreds of events appear in the dashboard, especially when you're still learning how to navigate it.

Taking screenshots and keeping notes throughout the process also helped me go back and compare my results. Troubleshooting is part of the learning experience, and sometimes making a mistake helps you understand something better than getting it right on the first try. 

# 5.3 My favorite resource
My favorite resource during this project was the official Wazuh documentation, specifically the section on collecting Windows Defender logs. I came across this resource while looking for a way to add Defender as a new log source.

What I liked about the documentation was that it provided an example of the configuration I needed and helped me understand where to make the changes. Instead of having to figure everything out from scratch, I had something reliable to reference while working through the setup.

Another resource I found interesting was the official EICAR website. I wasn't familiar with the idea of using a harmless test file to trigger antivirus detections before this project. It gave me a safe and practical way to test my SIEM configuration without having to work with actual malware. 

# 5.4 Thank you (gratitude's)!

# Who I'm grateful for
> [!tip]- What did this person contribute that helped you?
> Try to be specific. A blog post? A GitHub repo? A talk? A tweet thread? How does their work show up in your project or thinking? 

I'd like to thank Paul Ducklin and Eddy Willems for their contributions to the EICAR antivirus test file. Their work gave me a safe way to test antivirus detections without introducing actual malware into my lab environment.

I'd also like to thank the Wazuh team and its documentation contributors, as well as the TripleTen team for providing the learning materials and lab environment that made this project possible.


# 🙏 Why I'm grateful for this
> [!tip]- What milestone or moment prompted this reflection? 
> Did you finally configure a noisy rule, get your first useful alert, or just survive parsing a gnarly log format? Even small wins count.

One of the most rewarding moments during this project was seeing the Defender detection events appear in Wazuh after testing the EICAR file. It was exciting to see that the modification I made was actually working. Having access to these resources made the process much less intimidating, especially as someone who is still learning about cybersecurity.

# 🌱 How something they created helped me grow
> [!tip]- What skill, habit, or piece of wisdom did you gain from this part of the journey? 
> Did it change how you think about something? Why are you glad this exists? This is your chance to not just name-drop, but name-appreciate. People *notice* when you really understand and value their work.


The EICAR test file helped me understand how antivirus software detects and responds to potential threats, while the Wazuh documentation helped me understand how those events are collected and monitored through a SIEM.

These resources also helped me develop better troubleshooting habits. Instead of immediately assuming something was broken, I learned to check the endpoint, review the configuration, and narrow down my search results. This is something I hope to carry into my future cybersecurity projects.

# 🧭 How I found this
> [!tip]- Share how you stumbled across this thing you are grateful for
> A community forum? X/Twitter? GitHub? DEFCON talk? Someone else's blog post? Somebody at TripleTen?

I came across the EICAR test file while looking for a safe way to generate antivirus detection events for my experiments. I also referred to the official Wazuh documentation while researching how to add Microsoft Defender as a new log source.

The TripleTen learning materials helped guide me throughout the project and gave me a starting point for exploring these resources on my own.

# 6.1 Reference
**Author:** Wazuh
**Title:** Threat Detection Ruleset
**Link:** [https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/threat-detection-ruleset.html](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/threat-detection-ruleset.html)

This resource helped me understand how Wazuh works with endpoint security tools such as Microsoft Defender. It was useful when researching how to add Defender logs to my existing SIEM configuration. 

# 6.2 Reference
**Author:** Wazuh
**Title:** Collecting Logs from Operating Systems
**Link:** [https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/configuration.html](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/configuration.html)

This documentation helped me understand how Wazuh collects Windows event logs through the agent configuration file. It was especially useful when working with the localfile configuration and the eventchannel log format. 

# 6.3 Reference
**Author:** Microsoft
**Title:** Review Event Logs and Error Codes to Troubleshoot Issues with Microsoft Defender Antivirus
**Link:** [https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

This resource helped me understand the different event IDs that appeared during my experiments. I was able to better understand which events were related to antivirus scans, malware detection, and remediation actions. 

# 6.4 Reference
**Author:** European Institute for Computer Antivirus Research (EICAR)
**Title:** Download Anti-Malware Testfile
**Link:** [https://www.eicar.org/download-anti-malware-testfile/](https://www.eicar.org/download-anti-malware-testfile/)

The EICAR website provided the standalone and compressed antivirus test files that I used in my experiments. This resource allowed me to safely test Microsoft's Defender detection and quarantine capabilities without using actual malware. 

# 6.5 Reference
**Author:** Microsoft
**Title:** Get-WinEvent
**Link:** [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)

This resource helped me understand how to retrieve and filter Windows event logs using PowerShell. The Get-WinEvent command was particularly useful when comparing the events recorded locally on ad01 with the events that appeared in Wazuh. 

1. PowerShell Quick Scan results
![1. PowerShell Quick Scan results](images/1.PowerShell-Quick-Scan-results.png)

2. Initial Wazuh search
![2. Initial Wazuh search](images/2.Initial-Wazuh-search.png)

3. Corrected Wazuh search
![3. Corrected Wazuh search](images/3.Corrected-Wazuh-search.png)

1. Baseline Wazuh endpoint--ad01
![1. Baseline Wazuh endpoint ad01](images/1.Baseline-Wazuh-endpoint-ad01.png)

2. Existing Windows event channels
![2. Existing Windows event channels](images/2.Existing-Windows-event-channels.png)

3. Missing Windows Defender configuration
![3. Missing Windows Defender configuration](images/3.Missing-Windows-Defender-configuration.png)

4. Microsoft Defender service and event channel status
![4. Microsoft Defender service and event channel status](images/4.Microsoft-Defender-service-and-event-channel-status.png)

1. PowerShell detection and remediation results
![1. PowerShell detection and remediation results](images/1.PowerShell-detection-and-remediation-results.png)

2. Verification in Wazuh
![2. Verification in Wazuh](images/2.Verification-in-Wazuh.png)

Verified that Wazuh received the Windows Defender remediation event. The event ID and threat name matched the information recorded locally on ad01, confirming that the new log source was working.