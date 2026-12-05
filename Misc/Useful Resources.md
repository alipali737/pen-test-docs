```table-of-contents
title: ## Table of Contents
style: nestedList # TOC style (nestedList|nestedOrderedList|inlineFirstLevel)
minLevel: 0 # Include headings from the specified level
maxLevel: 3 # Include headings up to the specified level
includeLinks: true # Make headings clickable
debugInConsole: false # Print debug info in Obsidian console
```
## Research
- [ippsec.rocks](https://ippsec.rocks/?#) : A website that finds sections of videos that explain or demonstrate concepts. (*Also shows HTB boxes that address the topics*)
- [MITRE ATT&CK](https://attack.mitre.org/) : Prominent knowledge base of tactics and techniques based on real-world observations.

## Payloads
- [Payload All The Things](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Reverse%20Shell%20Cheatsheet.md) : Payloads for many different exploits
- [Nishang](https://github.com/samratashok/nishang) : Offensive Powershell implants and scripts
- [Darkarmour](https://github.com/bats3c/darkarmour) : A tool for generating and utilising obfuscated binaries for windows hosts
- [Impacket](https://github.com/SecureAuthCorp/impacket) : Collection of python scripts to interact directly with network protocols
- [Laudanum Webshells](https://github.com/jbarcia/Web-Shells/tree/master/laudanum) : A collection of injectable webshells (pre-installed in parrot & kali `/usr/share/webshells/`)
- [Mimikatz](https://github.com/gentilkiwi/mimikatz) : A tool for extracting a variety of plaintext passes, hashes, PIN codes and kerberos tickets in Windows. (*Designed to be run on windows only*)
	- [pypykatz](https://github.com/skelsec/pypykatz) : A python implementation for Mimikatz (*so it can be run on linux-based system*)
	- [mimipenguin](https://github.com/huntergregal/mimipenguin) : A linux tool inspired by Mimikatz to dump user credentials on a linux system
- [revshells.com](https://www.revshells.com/) : A reverse shell command generator

## Cheat Sheets
- [DefaultCreds-Cheat-Sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet) : List of default credentials for many applications
- [Router Default Credentials](https://www.softwaretestinghelp.com/default-router-username-and-password-list/) : List of default credentials for many routers
- [FileInfo.com](https://fileinfo.com/filetypes/) : Descriptions of most file types
	- Example for creating a word list of all archive extensions: `curl -s https://fileinfo.com/filetypes/compressed | html2text | awk '{print tolower($1)}' | grep "\." | tee -a compressed_ext.txt`
- [statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames) : Username lists
- https://wadcoms.github.io/ : Interactive cheatsheet for commands

## PrivEsc
- [Privilege Escalation Awesome Scripts SUITE (PEASS)](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) : Suite of scripts relating to privilege escalation
### Linux Specific
 - [LinEnum](https://github.com/rebootuser/LinEnum.git) : Check for PE vectors
 - [linuxprivchecker](https://github.com/sleventyeleven/linuxprivchecker) : Check for PE vectors
 - [GTFOBins](https://gtfobins.github.io/) : Commands that exploit through sudo *(Living off the Land)*
### Windows Specific
- [Seatbelt](https://github.com/GhostPack/Seatbelt) : Check for PE vectors
- [JAWS](https://github.com/411Hall/JAWS) : Check for PE vectors
- [LOLBAS](https://lolbas-project.github.io/#) : Exploits for common applications *(Living off the Land)*

## Misc
- [Username Anarchy](https://github.com/urbanadventurer/username-anarchy) : Generate a list of potential usernames from a list of real names
- [Statistically likely usernames](https://github.com/insidetrust/statistically-likely-usernames) : A username list for enumeration
- [crackstation.net](https://crackstation.net/) : A useful website for cracking un-salted hashes (incl. NTLM) via a rainbow table
- [Draw.io](https://draw.io/) : Useful for network diagrams
- [linkedin2username](https://github.com/initstring/linkedin2username) : Create usernames from data pulled from linkedin
- [weakpass.com](https://weakpass.com/) : Great collection of modern password lists. s