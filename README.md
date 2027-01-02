<img src="assets/icon.svg" alt="SysNet Monitoring logo" width="96">

# SysNet Monitoring

**English** · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [Русский](README.ru.md)

**Who is your computer talking to, is that dangerous, what makes it hot, did something settle in without asking, and is the file you just downloaded clean?** SysNet Monitoring answers this from a small panel on your desktop. For Linux and Windows, free, without an account, and everything stays on your computer.

![Closed panel, open panel and menu](assets/screenshot.png)

**[Download for Windows](https://github.com/canyorg/sysnet-monitoring/releases/latest)** · [Install on Linux](#install) · [What can it do?](#everything-at-a-glance) · [Which window answers my question?](#which-window-answers-my-question)

## Contents

- [Everything at a glance](#everything-at-a-glance)
- [Install](#install)
- [The first five minutes](#the-first-five-minutes)
- [The panel](#the-panel)
- [The menu: find everything](#the-menu-find-everything)
- [Which window answers my question?](#which-window-answers-my-question)
- **Network**
  - [Connections: who talks to whom](#connections-who-talks-to-whom)
  - [History and most contacted](#history-and-most-contacted)
  - [Beaconing: who calls home regularly](#beaconing-who-calls-home-regularly)
  - [Open ports](#open-ports)
  - [Risk score](#risk-score)
  - [Full view with root rights](#full-view-with-root-rights)
  - [Block addresses, websites and programs](#block-addresses-websites-and-programs)
  - [VPN light and DNS test](#vpn-light-and-dns-test)
  - [Speed test, report and suggestions](#speed-test-report-and-suggestions)
  - [Speed up the internet](#speed-up-the-internet)
  - [Traffic report](#traffic-report)
  - [Browser log](#browser-log)
- **Security**
  - [Security score](#security-score)
  - [Kill switch](#kill-switch)
  - [New programs](#new-programs)
  - [Home network](#home-network)
  - [Security watch: autostarts, camera, USB, logins](#security-watch-autostarts-camera-usb-logins)
  - [Virus protection: downloads, scans, quarantine](#virus-protection-downloads-scans-quarantine)
  - [Sandbox: what does a program do when it runs?](#sandbox-what-does-a-program-do-when-it-runs)
  - [Alarms: signs of a break-in](#alarms-signs-of-a-break-in)
  - [Access: which program reached for what](#access-which-program-reached-for-what)
  - [Event log](#event-log)
  - [My own alarm rules](#my-own-alarm-rules)
  - [Updates](#updates)
  - [Hardening](#hardening)
  - [Backup: system image, files, Drive, server, USB](#backup-system-image-files-drive-server-usb)
  - [Go back in time: yesterday, last week, last month](#go-back-in-time-yesterday-last-week-last-month)
- **System**
  - [Processes and live view](#processes-and-live-view)
  - [The last minute: what holds the computer back?](#the-last-minute-what-holds-the-computer-back)
  - [Who is using this file?](#who-is-using-this-file)
  - [Temperature, CPU, memory and fan over time](#temperature-cpu-memory-and-fan-over-time)
  - [Power: processor limit and battery protection](#power-processor-limit-and-battery-protection)
  - [Disks](#disks)
  - [Start-up](#start-up)
- [Weekly summary](#weekly-summary)
- [Connect an AI as your analyst](#connect-an-ai-as-your-analyst)
- [All notifications](#all-notifications)
- [Linux and Windows compared](#linux-and-windows-compared)
- [What needs your password, and why](#what-needs-your-password-and-why)
- [Words explained](#words-explained)
- [What a good setup looks like](#what-a-good-setup-looks-like)
- [Privacy](#privacy)
- [Limits](#limits)
- [How SysNet protects itself](#how-sysnet-protects-itself)
- [For developers](#for-developers)

## Everything at a glance

| Area | What you get |
|---|---|
| **Network** | Every connection with program, website, country and risk from 1 to 10 · history of 90 days · search for beaconing · latency and loss of each connection · open ports, which program uses them, and closing them · VPN light, DNS leak test and kill switch · speed test with report · settings that speed up the internet · who got how much data · block addresses, websites and whole programs |
| **Security** | Score out of 100 with fixes · what starts by itself, with MITRE ATT&CK numbers · who used camera and microphone · USB history with a warning about fake keyboards · wrong passwords and SSH logins · new programs · devices in your home network · **alarms for signs of a break-in**: remote-controlled shells, commands of intruders, control servers, port 4444 and the like · which program opened your password files · event log with explanations · installs updates · **virus protection**: every download is examined in a closed folder first, ClamAV or Defender, VirusTotal with your key, quarantine, trap for ransomware · a **sandbox** when you want it: a downloaded program is run in isolation, and you read what it did · your own alarm rules · hardening with a way back · **backup** when you want it: bootable image of the whole system, all files or chosen folders, to a USB disk, a server or Google Drive, encrypted · **go back in time**: the system of yesterday, last week or last month with one click |
| **System** | Processes with disk use · live charts that name what holds the computer back · who is using a file · temperature, CPU, memory and fan as charts for 24 hours up to a year, with the programs behind every point · processor limit, also automatic · battery protection · health of the disks · what slows the start down |
| **Overview** | Weekly summary on one page · optional AI analyst with your own key that grades the system every hour and looks for attacks in the logs |

## Install

**Windows:** download `SysNetMonitoring.exe` from the [latest release](https://github.com/canyorg/sysnet-monitoring/releases/latest) and start it. The file is not code-signed, so SmartScreen may warn you: **More info** → **Run anyway**. To be sure that it is the real one, compare it with `SHA256SUMS.txt` beside it.

**Fedora, Ubuntu, Debian:**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

| You want to … | Do this |
|---|---|
| Update on Linux | `cd ~/sysnet-monitoring && git pull && bash install.sh` |
| Update on Windows | Quit SysNet and replace the file with the new one |
| Remove it on Linux | `bash install.sh --uninstall` also undoes blocks, limits and services |

## The first five minutes

1. **Open it once with the VPN off.** SysNet then knows your own provider and can recognise a DNS leak later.
2. **Say yes to the full view** (Linux). It takes your password once, and after that every connection has a name.
3. **Open Menu → Security score** and fix what is red.
4. **Turn the VPN on** and see whether the light turns green.
5. **Let it run.** Charts, history and the list of known programs fill up by themselves. The first look of the security watch only learns.
6. **Install the virus scanner** (Linux): Menu → **Virus protection** → **Install ClamAV**. Whoever wants VirusTotal as well enters a free key under **Settings** there.
7. **Make a backup plan**: Menu → **Back up files** → **New plan**. Nothing is backed up until you do.

## The panel

![Open panel with numbers](assets/panel.png)

| No. | What you see | What a click does |
|---|---|---|
| 1 | Your public IP address, as websites see it | Copies it |
| 2 | ↻ New IP | Runs your shell alias `newip`, otherwise the command of NordVPN or Mullvad. Another command: **Settings** → **Command for a new IP** |
| 3 | Robot | Opens the AI window |
| 4 | **Menu** | Opens [all features](#the-menu-find-everything) on one page, with a search. A right-click anywhere on the panel shows the same as a small menu. |
| 5 | VPN light: green on, red off, with a ring when the kill switch is on | |
| 6 | Small arrow | Shows or hides the details |
| 7 | Last speed test | Starts one (about 17 seconds), a second click stops it |
| 8 | Busiest program | Shows it in the system window |
| 9 | Servers you download most from (↓) and upload most to (↑) | Opens the connections |
| 10 | Your local IP and Wi-Fi | Shows the devices in your home network |
| 11 | Processor, temperature, memory, battery (`+` charging, `=` plugged in) | Opens the system window |
| 12 | Traffic of the last 30 seconds: blue comes in, orange goes out | |

The other rows: **Place** and **ISP** are what websites see; with a VPN that is the VPN's network. **DNS** is the server your system is set to use, **Test** says who really answers. **Data** is what you used today and this month.

Drag the panel to move it. Before you share your screen: Menu → **Hide my IP**. Language, notifications and start at login are in the menu too.

## The menu: find everything

![All features on one page](assets/features.png)

Click **Menu** on the panel. Everything SysNet can do stands on one page, by subject, each with a sentence about what it does. **One click opens it at the right place.** At the top is what people look for most: open ports, the system image, going back in time, virus protection, the security score and the processes.

**Type what you are looking for.** The search also knows other words: "iso" finds the system image, "webcam" the camera, "hash" the settings of VirusTotal. Enter opens the first one. Switches such as the kill switch can be turned on and off right there, and the settings are at the bottom of the same page.

![The search](assets/search.png)

## Which window answers my question?

| You want to know … | Open |
|---|---|
| Is my VPN on, is there a DNS leak? | The panel: VPN light and **Test** |
| Which program talks to whom right now? | **Connections now** |
| What happened yesterday at 3 a.m.? | **Connection history** |
| Does malware call home regularly? | **Regular connections** |
| Did something settle into the autostart? | **What starts by itself** |
| Who used my camera or microphone? | **Camera and microphone** |
| Was there a strange USB device? | **USB devices** |
| Is somebody guessing my password? | **Logins** |
| Has somebody broken in? | **Alarms** |
| Which program reads my saved passwords? | **Access to secrets** |
| What do the logs of the system say, and what does it mean? | **Event log** |
| Are security updates missing? | **Updates** |
| Is the file I downloaded clean? | **Virus protection** |
| What does this program do when it runs? | **Virus protection** → **Run in the sandbox** |
| Is there malware on my computer? | **Scan for viruses** |
| Tell me when this or that happens | **My rules** |
| Which doors could I still close? | **Hardening** |
| How do I get my files back after a disaster? | **Get files back** |
| An update broke the system, how do I get back to yesterday? | **Go back in time** |
| How well am I protected? | **Security score** |
| Who is in my home network? | The **LAN** row |
| What used up my data? | **Traffic report** |
| Why is the internet slow? | **Connection report** and **Speed report** |
| How do I make the internet faster? | **Speed up the internet** |
| Why is the computer slow right now? | **Live view** |
| Which program uses the disk? | **Live view**, or the columns **Read** and **Write** |
| Which programs can others in the network reach? | **Open ports** |
| Why can I not delete this file or remove the USB stick? | **Who uses this file?** |
| What made it hot at 3 p.m.? | **Temperature**, then click the point |
| How do I make it cooler and quieter? | **Power and battery** |
| Is my disk failing or filling up? | **Disks** |
| Why does the computer start slowly? | **Start-up** |
| What happened this week? | **Weekly summary** |
| What does all this mean for me? | The robot: **Connect an AI** |

**The computer feels strange, what now?**

1. **Alarms**: is something red there? Every alarm says what it could be besides an attack.
2. **What starts by itself**: is something new or unusual there?
3. **Connections now**: red rows are at the top. Double-click what you do not know.
4. **Regular (beaconing)**: "Suspicious" together with "belongs to no installed package" is the strongest sign.
5. Right-click → **Block program**. That stops it at once and deletes nothing (Linux).
6. Unsure? Let the AI look, or save the history as JSON and show it to somebody who knows.

---

# Network

## Connections: who talks to whom

![Connections window](assets/connections.png)

**What is it?** A live list of all open connections: program, website, IP, port, country, risk and how much goes in and out.

**What is it for?** To see who gets your data, to find a program you do not know, and to check that everything really goes through the VPN.

**How to use it.** Click the ↓ or ↑ row, or Menu → **Connections now**. **Double-click** a row for "What is this?": file, package, service, user and the command to check it yourself. **Right-click** to block it.

!["What is this?" window](assets/details.png)

<details><summary><b>How to read the rows</b></summary>

- **Sites are recognised by their address.** Many sit behind Cloudflare or Amazon. SysNet compares with almost 400 popular addresses, so you see `chatgpt.com (Cloudflare)`. Others appear as "unknown site (Cloudflare)".
- **The country** is where the address is registered. The table is built in, nothing is looked up online. Cloudflare, Google and others use one address worldwide, so the server can be much closer.
- **Port 443** is normal encrypted web traffic, 22 is SSH, 53 is DNS.
- **Latency** and **Loss** (Linux) say how long the way to this server and back takes and how many packets had to be sent again. From 150 ms or 2% they turn yellow. If only one server is slow, the problem is there and not your line.
- **"(system)"** is a system service, `nordvpnd (system)` for example is NordVPN itself. **"Kernel, or just closed"**: the program behind the row is gone.
- **"VPN/proxy"** (198.18.x.x) is a virtual address inside your computer.
- **Faint rows at the bottom** do not go through the VPN: the tunnel itself and your home network. A yellow **"NOT through the VPN"** bypasses the VPN, so look into it.

</details>

## History and most contacted

![History of connections](assets/past.png)

**What is it?** A diary of all connections of the last 90 days, with date, duration, program, destination and amount.

**What is it for?** "What did my computer do last night?" and "which sites do I contact most?"

**How to use it.** The tabs **History** and **Most contacted** in the connections window. Choose the last hour, 24 hours, 7 days, 30 days or everything, and search for a site, IP, program or port. **Download as JSON** saves the period, for example for a SIEM or your own script.

![Most contacted sites and addresses](assets/top.png)

## Beaconing: who calls home regularly

![Regular contacts](assets/beacons.png)

**What is it?** A search for programs that contact the same address again and again at a fixed interval.

**What is it for?** Malware often asks its server for orders in a steady rhythm. That rhythm gives it away.

**How to use it.** The tab **Regular (beaconing)**. For each program you see the interval, how steady it is, the last 60 contacts as a picture, and what speaks for or against it: blacklists, no package, unknown site, unusual port.

<details><summary><b>How far can I trust it?</b></summary>

Mail, chat, push messages and updates are regular too, so a rhythm alone proves nothing, and "probably normal" is no guarantee. At least 11 contacts are needed, and intervals below 25 seconds cannot be told from steady traffic. In simulations, intervals that vary by up to 20% were found almost every time, and random traffic was mistaken for a rhythm in at most 2 of 100 cases. With intervals that vary by half it takes 30 or more contacts.

</details>

## Open ports

![Open ports](assets/ports.png)

**What is it?** A list of the programs that wait for others to connect, which port each of them uses, and who can reach them: the network or only this computer.

**What is it for?** Every port open to the network is a door for attackers. Here you see the doors that you do not need, and close them.

**How to use it.** Menu → **Open ports**. Green means only this computer, yellow means the network, red means a service that often needs no password, such as Redis or MongoDB, and blue means closed by you. Choose a row: below the table you see the program, its process number, its file and its service.

| Button | What it does |
|---|---|
| **Close port** | Nobody else reaches the port any more, and connections from outside end at once. The program keeps running, and this computer itself can still use the port. It stays closed after a restart. |
| **Open port again** | Takes that back. Closed ports stay in the list even when no program uses them, so you find them again. |
| **End program** | Ends the program that holds the port. Services of the system often start again by themselves; SysNet tells you so, and then closing the port is the surer way. |
| **What is this?** | File, package, maker and what the program is |

- **Linux:** an own table in the firewall (nftables), which also stands in front of ports that Docker or Podman hand out. It needs your password. For others the port looks as if nothing were there.
- **Windows:** a rule in the Windows Firewall. Windows asks for the administrator. While the Windows Firewall is switched off it has no effect; SysNet tells you before. Open your ports again before you delete SysNet, otherwise the rules stay.
- **Port 22 (SSH) and remote desktop:** SysNet warns you first, because whoever works on the computer from afar locks himself out.
- The port through which your computer gets its address (DHCP) cannot be closed.
- A firewall of your system may already close a port to the outside. SysNet shows what the programs offer and what you closed with SysNet, not the rules of other firewalls.

## Risk score

**What is it?** A number from 1 to 10 for every address, from green to red.

**What is it for?** To see at a glance what deserves attention, without knowing anything about IP addresses.

| Score | Meaning |
|---|---|
| 1–3, green | Nothing known against it. Unknown owner, unencrypted or unusual port add a point each. |
| 4–6, yellow | On one or two blacklists. Often a false alarm. |
| 7–10, red | On three or more blacklists, or in a network run by criminals. The row moves to the top and you get a notification. |

**How to use it.** Point at the score to see the reason. The lists [IPsum](https://github.com/stamparm/ipsum) and [Spamhaus DROP](https://www.spamhaus.org/drop/) are downloaded once a day and compared **on your computer**, so nobody learns which addresses you use. A 1 is no proof of safety and a red one no proof of an infection: look at the program first.

## Full view with root rights

**What is it?** Permission to see what only the administrator of a Linux computer may see.

**What is it for?** Every row gets a name. Without it some system services stay vague, and that worries people for no reason. QUIC (YouTube, Google) is then counted per address too. It also lets SysNet notice commands that last only a blink, and who opens your password files.

**How to use it.** SysNet asks at the first start; enter your password **once**. To change it later: Menu → **Full view**. The window itself never runs as root. A small service does, answers only you and accepts no commands.

## Block addresses, websites and programs

![Block window](assets/block.png)

**What is it?** A switch that cuts an address, a website or a whole program off from the internet, for 15 minutes up to 7 days or without end. Linux only.

**What is it for?** To stop something suspicious at once, or to keep distracting sites away while you study.

**How to use it.** Right-click a row in the connections, or Menu → **Block** and enter an IP, a range (`203.0.113.0/24`) or a website. Change the time later with **Change time**.

- **IP addresses** are blocked in both directions, also through a VPN. One address can serve many websites; SysNet warns you first when it belongs to Cloudflare, Google or your own VPN or DNS.
- **Websites** are blocked by name in `/etc/hosts`, with `www.` and `m.`. Use the name and not the IP.
- **Programs** cannot go online through any address, and neither can what they start.
- **It ends on time**, also when SysNet is closed, and survives a restart. When the last block ends, nothing stays behind.
- **It is a helper, not a lock.** Whoever has the admin password can undo it, and a browser with its own proxy gets around a blocked name.

## VPN light and DNS test

**What is it?** The light shows whether your traffic goes through a VPN. The DNS test finds out who turns names like `example.com` into addresses for you.

**What is it for?** Whoever answers sees every website you look up. If your own provider answers although the VPN is on, that is a **DNS leak**.

**How to use it.** Both run by themselves. Menu → **DNS test** starts it now.

| Result | Meaning |
|---|---|
| Name only | No VPN. This company answers your lookups. |
| No leak | Your VPN answers them. |
| Check | Somebody else answers, for example Google. Fine if you chose them. |
| **LEAK** | Your own provider answers although the VPN is on. |

## Speed test, report and suggestions

![Speed report](assets/speeds.png)

**What is it?** A test of download, upload, ping and ping under load, every three hours by itself or with a click, with a history.

**What is it for?** To prove to your provider that the line is too slow, and to see whether VPN, Wi-Fi or the evening rush is to blame.

**How to use it.** Click the speed row on the panel. **Speed report** shows a chart and averages with and without VPN and by time of day; copy it or save it as CSV. Enter your contract speed under **Settings** → **Speed in my contract**, then SysNet knows what "slow" means.

![Connection report](assets/report.png)

When a result is low, SysNet measures again three minutes later and speaks up only if it is still low. **Connection report** then shows suggestions that fit your situation: Wi-Fi band and signal, power saving, cable, VPN, bufferbloat.

<details><summary><b>Details</b></summary>

- The automatic test waits until nobody uses the line and skips metered connections. Interval or off: **Settings** → **Automatic speed test**.
- **Under load** is the ping while the line is busy. If it is much higher than usual, calls and games stutter whenever somebody downloads something (bufferbloat).
- Without a contract speed, "low" means below half of your usual speed, compared only with tests made the same way.
- A test at 100 Mbps uses about 100 MB down plus the upload, never much more than 750 MB. Choose a longer interval if your data is limited.

![History window](assets/history.png)

</details>

## Speed up the internet

![Window Speed up the internet](assets/boost.png)

**What is it?** The settings of this computer that can slow the internet down, each with a tick, an explanation and the way back.

**What is it for?** To get the speed your line already has. **No setting makes the line faster than your contract.** The biggest gains usually come from a cable, the 5 GHz Wi-Fi and a VPN server nearby.

**How to use it.** Menu → **Speed up the internet**.

1. Run a speed test first, so that there is something to compare with.
2. Click **Select recommended**, then **Apply**. SysNet recommends only what applies to your computer.
3. Run two speed tests. **Did it help?** shows before and after in percent and says if it got faster or slower. Only tests made the same way are compared: VPN or not, Wi-Fi or cable.
4. No difference or slower? **Undo everything** brings back exactly the values from before.

| Setting | What it does | Good to know |
|---|---|---|
| Turn off Wi-Fi power saving | The Wi-Fi chip no longer sleeps between packets | Often the biggest gain on Linux laptops; costs a little battery |
| Use only 5 GHz in this Wi-Fi | No falling back to the slow 2.4 GHz | Only for this network; reaches less far. If the connection fails, SysNet goes back by itself. |
| Connect NordVPN with NordLynx | WireGuard instead of OpenVPN | Counts from the next connection. Only with NordVPN on Linux |
| Leave the energy saving mode | Back to the balanced mode | Costs battery |
| Larger buffers for fast lines | More data may be on its way at once | Helps with fast lines and servers far away |
| Upload with BBR | Another way to find the sending speed | Only to try: can also be slower over Wi-Fi |
| Avoid packets that are too big | Linux tries smaller packets when pages hang | Only to try, above all with a VPN |
| Let Windows receive at full speed | Turns auto-tuning on again | Windows only; some tuning programs switch it off |

The settings stay after a restart. On Windows there are two: Wi-Fi power saving and auto-tuning.

<details><summary><b>What exactly is changed?</b></summary>

| Setting | Where |
|---|---|
| Wi-Fi power saving | `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` and `iw dev … set power_save off`; Windows: the active power plan |
| 5 GHz | `nmcli connection modify … 802-11-wireless.band a` |
| NordLynx | `nordvpn set technology nordlynx` |
| Energy saving mode | the same switch as in the desktop settings |
| Buffers | `net.core.rmem_max`, `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`; values are only raised, never lowered |
| BBR | `net.ipv4.tcp_congestion_control = bbr` |
| Packet size | `net.ipv4.tcp_mtu_probing = 1` |
| Auto-tuning | `netsh interface tcp set global autotuninglevel=normal` |

</details>

## Traffic report

![Traffic report](assets/traffic.png)

**What is it?** A bill of your data by website, IP address, program or country. Linux only.

**What is it for?** To find out what used up your data plan, and whether a program uploads more than it should.

**How to use it.** Menu → **Traffic report**. Choose the period and the grouping, sort with a click on a column, save it as CSV. TCP is counted by the kernel and close to exact. UDP/QUIC is counted per address only with the full view.

## Browser log

![Browser log](assets/browser.png)

**What is it?** A recording that Brave, Chrome, Chromium, Edge or Vivaldi makes of its own connections for a few minutes.

**What is it for?** To know the exact website instead of a guess, and to catch browser extensions that send your data somewhere.

**How to use it.** Menu → **Browser log** → **Start with recording** (Linux): choose the browser and 1 to 15 minutes. By hand, also on Windows: open `brave://net-export` or `chrome://net-export`, keep "Strip private information", record, and SysNet finds the file in your downloads. You see every host with the page that loaded it, which extension contacts whom, and whether the browser bypasses your DNS. Delete a file you recorded by hand afterwards: it lists the pages you visited.

---

# Security

## Security score

![Security window](assets/security.png)

**What is it?** A check-up with up to 100 points: updates, disk encryption, firewall, open services, SELinux or AppArmor, screen lock, Wi-Fi encryption, DNS leak, kill switch and more.

**What is it for?** To see what is missing and to fix it.

**How to use it.** Menu → **Security score**. Select a row to read why it matters and what to do. Some things SysNet does itself with **Fix now**. It counts only what it can read, and a high score is no guarantee.

## Kill switch

**What is it?** When the VPN drops, your programs lose the internet until it is back. Linux only.

**What is it for?** So that nobody sees your real address for a few seconds.

**How to use it.** Connect the VPN, then Menu → **Kill switch**. A ring around the VPN light shows that it is on. It also holds after a restart. The home network keeps working. Virtual machines and containers are not covered. **Switch it off before you sign in to a hotel or café Wi-Fi.**

## New programs

![Programs that were online](assets/programs.png)

**What is it?** A list of all programs that were ever online, with package, file and amount of data.

**What is it for?** To notice when something new goes online.

**How to use it.** SysNet learns for one day and then tells you about each new one. The list is under **Programs online**. "No package" can be something you downloaded yourself; if you do not know it, look closer.

## Home network

![Devices in the home network](assets/network.png)

**What is it?** All devices in your network with local IP, operating system, maker and name.

**What is it for?** To notice a stranger in your Wi-Fi.

**How to use it.** Click the **LAN** row. SysNet looks every 15 minutes and reports new devices. In a new network it first asks whether it is yours, and never scans one you said no to. **Only use it in your own network**, not in a dormitory or at work. The operating system is a careful guess; no ports are scanned and no logins are tried. If NordVPN blocks it: `nordvpn set lan-discovery on`.

## Security watch: autostarts, camera, USB, logins

Menu → **What starts by itself**, **Camera and microphone**, **USB devices** or **Logins**. Four lists that write down what attackers leave behind. **The first look only learns, after that new things are reported.** Each list has its own switch for notifications.

### Starts by itself

![What starts by itself](assets/autostarts.png)

**What is it?** Everything that starts without you: autostart files, systemd services, timers and sockets, cron, shell files such as `.bashrc`, SSH keys, `ld.so.preload`, kernel modules, udev, PAM, and once a day all programs that run as root for everybody (SUID). On Windows: Run keys, the startup folder, services, scheduled tasks and Winlogon.

**What is it for?** Malware has to leave something here to survive a restart. Security people call that persistence.

**How to use it.** New entries are at the top. **Unusual** marks commands like `curl … | sh` or files in `/tmp`; a hint, not a proof. Every line has its [MITRE ATT&CK](https://attack.mitre.org/) number to look it up. If an entry is yours, click **I know these**. **What happened** shows the history.

What belongs to an installed package causes no notification, unless the file was changed afterwards. So a line added to `/etc/profile` or a `chmod u+s /usr/bin/bash` is reported.

### Camera and microphone

![Camera and microphone](assets/camera.png)

**What is it?** Which program used them, when and for how long. SysNet never sees or hears what is recorded.

**What is it for?** To notice a program that listens without being asked. The first time of every program is reported.

### USB

![USB devices](assets/usb.png)

**What is it?** Which device was plugged in when.

**What is it for?** A stick can pretend to be a keyboard and type commands (BadUSB). So a new device that acts as a keyboard gets a clear warning.

### Logins

![Logins](assets/logins.png)

**What is it?** Wrong passwords at the login screen, with `sudo` and over SSH, and every login over SSH. Linux only.

**What is it for?** To notice when somebody is guessing. A notification comes after 5 wrong passwords within 10 minutes, and when somebody logs in over SSH from a new address.

## Virus protection: downloads, scans, quarantine

![Virus protection](assets/protection.png)

**What is it?** An antivirus that puts good scanners to work instead of pretending to be a virus lab: ClamAV on Linux, Microsoft Defender (or whichever antivirus is installed) on Windows, a list of known malware, an analysis of its own, and VirusTotal if you enter a key.

**What is it for?** So that a download is examined before you can open it.

**What happens to a download?**

1. It moves into a closed folder as soon as it is complete. Nobody can start it there.
2. SysNet examines it in a separate process, on Linux with bubblewrap even in a room without network and without your files. It looks for a false ending (`invoice.pdf.exe`), packed code, macros, commands of attackers, programs inside archives and much more.
3. The virus scanner and the list of known malware have their say.
4. VirusTotal is asked with the fingerprint of the file. If nobody knows it there and you allow it, programs, scripts and archives of programs up to 100 MB are uploaded, and VirusTotal runs them in its own sandboxes. Documents need a permission of their own, and with **Send only the hash** nothing is ever uploaded.
5. If you have switched it on, the program is run and watched in the [sandbox](#sandbox-what-does-a-program-do-when-it-runs) of this computer.
6. **Clean:** it returns to your downloads under its old name, and you get a message. **Suspicious:** it waits for your decision. **Malware:** quarantine.

**How to use it.** Menu → **Virus protection**. Under **Scan** there are a quick scan, a full scan, and the scan of a folder or file. Under **Quarantine** you can put files back or delete them for good.

![Settings of the virus protection](assets/protection-settings.png)

| It also watches | How |
|---|---|
| New programs on the desktop, in temporary folders and the autostart | every 4 seconds |
| Programs that start from outside the system folders | every 3 seconds, each one once |
| USB sticks | scanned when they are plugged in |
| Ransomware | three hidden trap files in documents, pictures and on the desktop; whoever changes them sets off the alarm |
| The whole computer | quick scan once a week on mains power |

**Intervention is off until you switch it on.** Until then SysNet only tells you, apart from known malware among the downloads, which goes into quarantine. With **SysNet may intervene by itself** it stops programs behind strong signs of an attack (such as a remote-controlled shell) and locks their files away. System programs and your desktop are never touched. In an alarm you can also do it by hand: **Stop it, into quarantine**.

<details><summary><b>VirusTotal: key, limits and privacy</b></summary>

- You need a free account at [virustotal.com](https://www.virustotal.com/gui/my-apikey). The free key is for private use and allows 4 questions a minute and 500 a day; SysNet keeps to that.
- The key lies in the keyring of your desktop, or in a file that only you can read.
- **First only the fingerprint is sent**, a number worked out from the file (the SHA-256 hash). Nobody can turn it back into the file. Most known programs are answered with that alone.
- **What you upload can be seen by others:** VirusTotal shares files with its partners. The name of the file is never sent along. Four switches under Menu → **VirusTotal** decide:

| Switch | At first | What it does |
|---|---|---|
| **Ask VirusTotal about new files** | on, once you enter a key | Sends the hash |
| **Send only the hash, never the file** | off | While it is on, no file is uploaded, not even a suspicious one. The two switches below then do nothing. |
| **Upload unknown programs, scripts and archives** | on | Files that nobody knows there. An archive only if it holds programs and no documents. |
| **Upload documents and other archives as well** | off | Documents, pictures, archives with them or that cannot be looked into. Without it not even a suspicious document leaves the computer. |

- Without a key, **Open at VirusTotal** shows the page of the file in the browser.

</details>

<details><summary><b>How far can I trust it?</b></summary>

- **It is not ESET or Avast.** SysNet has no virus lab and no driver in the kernel. It notices a new file seconds later and not in the moment of opening, and it does not filter websites or mail. On Windows, Defender keeps doing that; leave it switched on.
- **Its own analysis never calls a file malware,** it only says "suspicious". Only the scanners and the lists condemn.
- **False alarms happen,** above all with small, unsigned programs. **Give it to me anyway** is remembered.
- ClamAV needs up to half a minute and more than 1 GB of memory for each look, unless its service `clamd` runs. It is good with mail and known malware, and weaker with brand-new one.
- If you save a document in the download folder again, it stays where it is.

</details>

## Sandbox: what does a program do when it runs?

![What a program did in the sandbox](assets/sandbox.png)

**What is it?** A program that you download is first started by itself in an isolated place, and everything it does is written down. It is the same technique that Docker and Flatpak use. Linux only.

**What is it for?** Virus scanners recognise files that they know. The sandbox looks at what a program **does**: does it open a reverse shell, does it create other files, does it go for your passwords?

**How do I use it?** It is off at first. Menu → **Sandbox** → **Run downloaded programs in the sandbox first**. If `bubblewrap` or `strace` is missing, SysNet installs it with one button. From then on every downloaded program is watched for up to 45 seconds before you get it. To try a single file, choose it on the tab **Files** and press **Run in the sandbox**.

| What the program sees there | What it really is |
|---|---|
| A home folder with documents, an SSH key and saved passwords | Invented bait. Your files are not there |
| The internet: every site exists, every address answers | A false network. Not one byte gets out |
| Your installed programs | Real, but read-only |
| Screen, desktop, camera, other programs | Not there |

| What SysNet looks for | For example |
|---|---|
| **Reverse shell** | When the program calls an address, the false server sends it a small sum. Only a real command line returns the right answer, so this is proof and not a guess |
| **Back door** | Can somebody who calls its open port run commands? |
| **Connections** | To which names and addresses, at which port, how often |
| **Files** | What it created, changed and deleted, and whether it ran a program that it had just fetched |
| **Ransomware** | Were the bait documents changed? |
| **Theft** | Did it read the bait passwords and keys? |
| **Persistence** | Did it write itself into the autostart, `.bashrc` or cron? |
| **Hiding** | Does it delete its own file, check whether it is watched, or wait for a long time? |

If something looks wrong, the file stays in the closed folder and you decide. Files that the scanners call malware are never run.

<details><summary><b>How safe is it, and what does it not see?</b></summary>

- **It is no computer of its own.** Like Docker, the sandbox shares the kernel of this computer. SysNet shuts off dangerous system calls, takes all rights away and limits memory and time. A program that knows an unpatched hole in the kernel could still break out, so keep your system up to date. Do not use it for files that you already know to be malware; that needs a virtual machine.
- **A quiet program is not proven clean.** It can wait longer than 45 seconds, notice that it is watched, or work only on a certain computer. That is why SysNet never says "clean" here, only "nothing suspicious in this time".
- **Programs with windows** show only their first steps, because there is no screen.
- **What can be run:** 64-bit Linux programs, AppImages, shell and Python scripts, `.desktop` files, and `.jar` files if Java is installed. Windows programs (`.exe`), packages (`.rpm`, `.deb`) and documents are not run.
- **Where it works:** Fedora, out of the box. Ubuntu reserves such rooms for root since 24.04, so there SysNet says that the system does not allow it, and runs nothing.
- **On Windows** SysNet can open the file in **Windows Sandbox**, a throw-away Windows without a network. SysNet cannot look inside; you watch yourself. It needs a Pro edition with that feature switched on, and this part has not been tried on a real computer yet.
- **How it is tested:** with every change, programs that behave like a reverse shell, a back door, ransomware, a password thief and a miner run in the sandbox, and another one tries to get out. This happens on Ubuntu and on a real Fedora with SELinux ([test](tests/test_box.py)).

</details>

## Alarms: signs of a break-in

![Alarms](assets/alarms.png)

**What is it?** SysNet compares what happens on the computer with the traces that attackers leave, in the jargon IoC (indicators of compromise), and warns you.

**What is it for?** To hear about a break-in while it happens, and not weeks later.

**How to use it.** It runs by itself. Menu → **Alarms**. A red or yellow dot on the menu button means that there is something new. Select a row to read what it means, what it could be besides an attack, and which program started it. **I know this** silences the same thing for the future. **Block address** cuts the connection (Linux).

| It warns about | Examples |
|---|---|
| Remote-controlled shell | A command line that hangs on a network connection (reverse shell) |
| Commands of intruders | Reading `/etc/shadow`, looking for SUID programs, `curl … \| sh`, hidden PowerShell, switching off the firewall or Defender, deleting logs or restore points, mimikatz, linpeas, nmap in the background |
| Somebody looking around | `whoami`, `uname`, `ps`, `ip a`, `/etc/passwd` and the like, several within minutes and not typed by you |
| Connections | Known control servers (C2), ports such as 4444, 1337 and 31337, mining pools, a program in `/tmp` that goes online, contact like a clock (beaconing), more than 1 GB in an hour to one address when that is not usual |
| Open doors | A program that waits for others at such a port |
| Forged programs | A program that calls itself `svchost` or `kworker` but lies somewhere else, or whose file was deleted |
| Password thieves | A program that has no business there opens saved browser passwords, SSH keys or `/etc/shadow` (Linux with the full view) |
| The machine | Processor at 90% for 5 minutes, a program with far more memory than usual, memory almost full, 90 °C and more |

**Your own terminal is only noted, not reported.** So you can practise with nmap or Metasploit. Tick **Warn about my own terminal too** if you want to hear about it.

<details><summary><b>How far can I trust it?</b></summary>

- **No alarm is no proof.** The rules know common tools and habits. Somebody who writes his own tools and knows SysNet can avoid them.
- **An alarm is no proof either.** Installers, backups and administrators do some of the same things. That is why every alarm names the harmless explanation.
- **On Linux with the full view** the kernel tells SysNet about every started program, so even a command that lasts a thousandth of a second is noticed. Without it, and on Windows, SysNet looks once a second and misses very short ones.
- **What is kept:** only commands that fit a rule, with passwords blacked out. All others are forgotten at once.
- The list of control servers comes from [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds), once a day. It is compared on your computer.

</details>

## Access: which program reached for what

![Access](assets/access.png)

**What is it?** One line per program: how many places on the internet and how much data, camera, microphone, location (Windows), files with passwords and keys, and whether it starts by itself. Below it, the history of the program you choose.

**What is it for?** "Why does this program read my browser passwords?"

**How to use it.** **Access to secrets**. What is unusual is at the top. SysNet watches browser passwords and logins, SSH and GPG keys, password safes, access to cloud and Git, crypto wallets and `/etc/shadow`. It sees that a file was opened, never what is in it. Linux with the full view; Windows does not tell ordinary users who opens a file.

## Event log

![Event log](assets/events.png)

**What is it?** The diary of the system itself, like the Windows Event Viewer but readable: systemd's journal on Linux, the event log on Windows.

**What is it for?** To find out why something does not work, and to see wrong passwords, new users, new services, deleted logs or finds of Microsoft Defender.

**How to use it.** **Event log**. Choose security, errors, warnings or everything, and the period. About 30 kinds of entries are explained in plain words; yellow ones can be the trace of an attack. **Save as file** writes a CSV. On Windows the log "Security" needs an administrator. On the left you choose a part of the log, like in the Event Viewer: security, kernel, services, updates, network, remote access and more. **Alarm when this happens…** makes a rule out of the selected entry.

## My own alarm rules

![My own rules](assets/rules.png)

**What is it?** Your own "when this happens, tell me". Two rules are there from the start: a new user was created, and somebody became administrator.

**What is it for?** To hear about what matters to you, and not only about what SysNet knows.

**How to use it.** **My rules** → **New rule…** or **Ready-made ones…**. Choose the event, say what it should contain, and how serious it is. `*` stands for anything, `|` for "or".

| Event | Example |
|---|---|
| New user, new administrator | also those that came while SysNet was closed |
| Wrong password | 3 times in 5 minutes |
| Entry in the system log | `sshd*Accepted*` |
| Command, program | `nmap *\|hydra *` |
| Connection | `* RU` for every connection to Russia |
| New open port, autostart, USB device, access to passwords | |
| Processor, memory, temperature, disk | above 95% for 10 minutes |
| File or folder | `/etc/ssh` or your website: new, changed, deleted |

**What happens then** can be more than a message: stop the program, lock its file away, or block the address for a day. This needs **SysNet may intervene by itself** to be on; blocking also asks for your password. Try a rule with **Only tell me** first.

## Updates

![Updates](assets/updates.png)

**What is it?** A list of the updates that are waiting for the system, for programs and for SysNet itself.

**What is it for?** Most attacks use holes that an update has already closed.

**How to use it.** **Updates**. SysNet looks once a day and speaks up when security updates wait. **Install all** or **Security only** (Fedora) asks for your password and runs `dnf` or `apt`; it continues even if you close SysNet. On Windows it installs programs with `winget`; for Windows itself it opens Windows Update. Nothing is installed without your click. A new SysNet is only announced, with a link to the download page.

## Hardening

![Hardening](assets/hardening.png)

**What is it?** A list of settings that close doors which are open by default: about 20 on Linux and 18 on Windows, with their own score.

**What is it for?** To make an attack harder before there is one.

**How to use it.** **Hardening**. Every item says what it is good for and what could stop working. Tick it and press **Apply**. Unticking brings back what was there before. What needs a decision from you, such as SSH without passwords, comes as a command to copy.

- **Linux:** secrets of the kernel, eBPF, reading the memory of other programs, tricks with links, redirected traffic, rights of your home folder and keys, SSH, automatic updates, unneeded services, flaws of the processor, automatic login, DNS, USBGuard.
- **Windows:** User Account Control, SMB 1, Remote Desktop, autorun, LLMNR, protection of stored passwords, memory integrity, PowerShell log, firewall, SmartScreen, file endings. Windows asks before every change for the whole computer.

## Backup: system image, files, Drive, server, USB

![Backup](assets/backup.png)

**What is it?** A backup that runs by itself once you have made a plan. In **Security** you see at the top whether it is active.

**What is it for?** Against a dead disk, a stolen laptop, ransomware and your own slip of the finger.

**How to use it.** Menu → **Back up files** → **New plan**. The tick in front of a plan switches it on and off.

![Backup plan](assets/backup-plan.png)

| What | What you get |
|---|---|
| **1. Image of the whole system** | Linux: one ISO that starts from a USB stick and brings everything back, also on an empty disk. The first one starts as soon as you save the plan. Windows: the system image of Windows itself. |
| **2. All my files** | your home folder, without caches and the trash |
| **3. Chosen folders** | only what you add |

| How | Good for |
|---|---|
| **Smart** | the best choice for files: only what changed is sent, old versions stay ([restic](https://restic.net)) |
| **One file each time** | a ZIP, or an encrypted archive (`.tar.gz.gpg`, Linux) |
| **Plain copy, like syncing** | ordinary files on a USB disk; changed and deleted ones move to the folder `older` |

| Where to | Good to know |
|---|---|
| **Only on this computer** | for the system image on Linux: always the newest one. SysNet then shows a yellow note and reminds you every two weeks until there is a copy outside. |
| **USB disk** | SysNet recognises the disk. If it is missing when the time has come, SysNet asks you to plug it in and starts by itself. |
| **Server over SSH** | with your SSH key, no password. **Test the connection** shows the fingerprint of the server and asks you once. |
| **Google Drive** | you allow it in the browser. SysNet can see only the files that it made there itself. |
| **Proton Drive** | with [Proton's own program](https://developer.proton.me/drive-cli), which SysNet fetches after asking you. You sign in in the browser. Proton encrypts on your computer and cannot read the files. |
| **Another folder** | a network drive, a second disk |

- **How often:** all the time (every 15 minutes), daily, weekly or monthly, if you like at a fixed hour, or only by hand. The system image is made around 12:30. If the computer is off at that time, the backup follows as soon as it runs.
- **Keep:** 7 daily, 4 weekly and 3 monthly backups at first. Or **three copies**: the newest, one that is up to a week old, and one that is up to five weeks old; the oldest is always at least a week old, once there has been time for it. **At most** sets a limit in GB, the oldest ones go first.
- **How much space?** With **Smart**, ten versions need hardly more than one, because only changes are stored. With **One file each time**, every copy counts in full.
- **Encryption** is your choice. It happens on your computer, before anything leaves it. Write the password down and keep it somewhere else: **without it nobody can bring the files back.**
- **Getting files back:** tab **Get files back**, choose a day and a folder. Nothing is ever overwritten.

<details><summary><b>Bringing back the whole system from the ISO (Linux)</b></summary>

1. Write the ISO to a USB stick, for example with Fedora Media Writer → **Select .iso file**. Everything on the stick is deleted.
2. Start the computer from the stick and choose the first entry, **Relax-and-Recover (BIOS or UEFI without Secure Boot)**, or the second one if Secure Boot is on. If you choose nothing, the computer starts as usual.
3. Log in as `root`, no password is asked for. Type `rear recover`. **This deletes the disk of the computer** and then brings the system back.
4. Type `reboot` and take the stick out.

The ISO is made with [Relax-and-Recover](https://relax-and-recover.org). Before every change to this part, GitHub runs the whole way: a real Fedora makes its image, the image starts on an empty disk, and the copy has to run with the same files and packages ([test](tests/image_vm.py)). An encrypted disk asks you for a new passphrase on the way. Your own hardware is something else: try at least once whether the computer starts from the stick.

Without encryption the ISO holds everything that the system knows, password hashes and saved Wi-Fi included. Keep it like a key to your home. With encryption it is an `.iso.gpg`; decrypt it first on another computer: `gpg -d -o system.iso FILE.iso.gpg`.

</details>

<details><summary><b>Getting files back without SysNet</b></summary>

- **Smart:** `restic -r FOLDER snapshots`, then `restic -r FOLDER restore latest --target back`. A plan without encryption has the password `sysnet`, because restic always wants one.
- **Encrypted archive:** `gpg -d FILE.tar.gz.gpg | tar xz`
- **ZIP and plain copy:** open them like any other file.

</details>

<details><summary><b>Ransomware, Google Drive and other traps</b></summary>

- A disk that is always plugged in can be encrypted by ransomware too. Keep a second plan for a disk that you plug in once a week.
- When the ransomware trap of SysNet fires, all backups stop until you allow them again, so that good copies are not replaced.
- **Malware that is found weeks later:** go back to a copy from before it came. Bring back the system from that image and your documents from that day; do not bring back programs that you do not trust. The older your oldest copy, the better: keep at least one month.
- **An encrypted disk does not encrypt the backup.** It protects the computer while it is switched off. What is copied from it is readable again, so switch on **Encrypt** for Google Drive, a server and a USB disk that leaves the house. Proton Drive is the exception, it encrypts by itself.
- **Little space on the computer?** Make two plans: the image without your personal files, and **All my files** to a USB disk with **Smart**. The second one needs hardly any space here, and after the first time it sends only what changed.
- Images are large. Free accounts are often too small for them; a USB disk is the simplest place, formatted with exFAT or ext4, because FAT32 takes no file above 4 GB.
- Google Drive is reached with [rclone](https://rclone.org/drive/). Without an ID of your own you share the one of rclone, which Google slows down strongly from April 2027. Making your own is free and is explained at [rclone.org](https://rclone.org/drive/#making-your-own-client-id).
- Backups over the internet wait while you are on a metered connection, and all of them while the battery is below 40%.
- Once a month a small part of a smart backup is read again and checked.

</details>

## Go back in time: yesterday, last week, last month

![Go back in time](assets/snapshots.png)

**What is it?** A time machine for the system. Once a day SysNet remembers its state; with btrfs that takes a second.

**What is it for?** An update, a driver or a wrong download broke something, or malware was found that settled in days ago.

**How to use it.** Menu → **Go back in time** → **Switch on**. When you need it: choose a day, **Go back to this day**, restart. That takes as long as a restart.

| | |
|---|---|
| **Goes back** | programs, updates, drivers, settings and passwords of the system, and everything under `/var`, such as databases and virtual machines |
| **Stays** | your personal files in `/home`, and the images that SysNet made |
| **Is kept** | 7 days, 4 weeks and 3 months, also the last 3 states from before an update installed with SysNet. What you remember by hand stays until you delete it. |

- **Changed your mind?** The system that you leave is kept as well (**before going back**). Choose it to return.
- **The system does not start at all?** Press Esc or hold Shift while the computer starts. In the menu you find entries such as **SysNet: system of 2027-01-02 12:00**. If that day is fine, open SysNet and go back to it for good.
- **Space:** nothing at first, then only what changes. Below 20 GB of free space (a tenth on small disks) the oldest states go by themselves.

<details><summary><b>What it cannot do</b></summary>

- **It is no backup.** Everything lies on the same disk. If the disk dies or an attacker with root rights deletes it, it is gone. Keep your backups.
- **Malware can also sit in `/home`,** for example in the autostart of your desktop. Going back does not touch it. Look into **What starts by itself** afterwards, and get your files from before that day out of the backup if in doubt.
- **Needs btrfs with volumes,** which is what Fedora sets up. Systems with snapper (openSUSE) already have something like it and are left alone.
- **How it is tested:** on GitHub a real Fedora gets a new kernel, loses the old one, is broken on purpose, goes back, and has to run as before, also by way of the start menu ([test](tests/snap_vm.py)).

</details>

---

# System

Menu → **Processes**, or click the **Sys** row.

## Processes and live view

![System window](assets/system.png)

**What is it?** A task manager in the style of btop: every core with its temperature, memory, disk, battery and all programs.

**What is it for?** To find out why the fan is loud and to end a program that hangs.

**How to use it.** Search, sort with a click on a column, group by program. Double-click shows what it is, right-click blocks it from the internet. **End process** asks politely, **Force to end** does not wait. SysNet does not end what the computer needs to run.

<details><summary><b>Battery and load average</b></summary>

- **Health** is the share of its original charge that the battery still holds. 80% and more is good, below 60% it is worn. If a battery claims to be like new after many cycles, SysNet does not believe it and says **Health unclear**. Use it once from full to below 20% with SysNet running: it measures the energy delivered and shows the real health.
- **Load average** says how many tasks wanted to run at once over the last 1, 5 and 15 minutes. Below the number of cores all is well.

</details>

## The last minute: what holds the computer back?

![Live charts](assets/live.png)

**What is it?** Four charts of the last 60 seconds: processor, disk, network and memory, each with the programs that need the most. It shows what the Windows Resource Monitor shows, and says what it means.

**What is it for?** "Why is it slow right now?" The line on top answers in one sentence, for example that the disk cannot keep up, and names the program.

**How to use it.** **Live** tab. The purple line is the speed of the processor in percent of its maximum. Blue is reading and download, orange is writing and upload.

| Word | Meaning | Look closer when |
|---|---|---|
| Disk busy | How much of the time the disk had work to do | It stays above 90%: programs wait |
| Hard faults | Something was not in the memory and had to come from the disk | There are hundreds per second and the memory is above 80%: you need more RAM or fewer programs |
| Of your line | Traffic compared with your contract, or with your usual speed test | It stays near 100%: everything else online gets slow |

The process list also has **Read** and **Write** columns. On Linux they are filled only for your own programs; what the system does appears as "System and others". On Windows they include network and other devices.

## Who is using this file?

![File search](assets/files.png)

**What is it?** A search for the programs that have a file or folder open.

**What is it for?** "The file is in use", or the USB stick cannot be removed: here you see by whom.

**How to use it.** **File search** tab. Choose a file or folder, or type a part of the name on Linux. Close the program normally; if that fails, end it here. Programs of other users stay hidden, and the page says how many.

## Temperature, CPU, memory and fan over time

![Temperature report](assets/heat.png)

**What is it?** Four charts for 24 hours, a week, a month or a year, each with average, highest value and how long the computer spent in which range.

**What is it for?** To answer "what made it hot yesterday at 3 p.m.?". **Click any point in a chart** and you see on the right which programs were at work at that moment. Without a click you see the busiest of the whole time.

![CPU usage](assets/cpu.png)

- **Hot and busy** points to a program. **Hot although idle** points to dust or a covered fan.
- **Memory** often above 90%: the computer has to swap and becomes slow.

![Memory](assets/memory.png)

- **Fan:** SysNet shows its speed and never controls it. If the processor is hot and the fan stands still, it says so. Some laptops do not reveal the speed.

![Fan](assets/fan.png)

**Copy report** gives you a text, **Save report…** a CSV or JSON file with all four values and the busiest programs. SysNet measures only while it runs. Temperature and fan cannot be read on Windows.

**Temperature alarm:** a notification names the busiest program when the processor stays at 90 °C or more for 15 seconds, or at 80 °C or more on average for 10 minutes. Change it under **Settings** → **Temperature alarm**.

## Power: processor limit and battery protection

![Processor limit and battery protection](assets/limit.png)

### Processor limit

**What is it?** The highest speed the processor may use, in percent of what it can reach.

**What is it for?** Less heat, a quieter fan and a longer battery, because the highest speeds cost the most power. Browsing, video and writing feel almost the same; games and video export take longer.

**How to use it.** Choose a value with **−**, **+**, the slider or a button and click **Apply**. 70% is a good start for a hot laptop. **Remove the limit** goes back to 100%.

**Automatic** uses one limit on battery and another one when plugged in. On Linux a third one starts at 90 °C and ends when the processor has cooled down to 75 °C.

**It stays**, also after a restart and with the panel closed. On Linux with an Intel processor it does the same as `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct`, which alone is gone after a restart. On Windows it changes "Maximum processor state" in the active energy plan.

### Battery protection

**What is it?** Charging stops at 60, 70, 80 or 90%.

**What is it for?** A lithium battery ages fastest when it is always full and warm. If your laptop is mostly plugged in, 80% is a good value. Choose **Charge fully** before a long trip.

**How to use it.** On the same page. The laptop has to support it, as many ThinkPads and ASUS models do; otherwise the page says so. On Windows only the maker's own program can do this.

## Disks

![Disks](assets/disks.png)

**What is it?** What the disks say about their own health (SMART), and when they will be full.

**What is it for?** To make a backup before a disk fails. A notification comes when one reports that it is failing.

**How to use it.** The tab **Disks**. After 5 days of records SysNet estimates when a disk will be full. A disk can also fail without a warning, so keep a backup in any case.

## Start-up

![Start of the computer](assets/start.png)

**What is it?** How long the last start took, which service took how long, and which programs start with the login.

**What is it for?** To find what slows the start down and to leave out what you do not need.

**How to use it.** Select a service and click **Do not start it**. SysNet offers this only for 13 known services that nobody needs to work, log in or go online, and explains each. Everything can be switched on again in the same place. On Windows only the programs at the login are shown.

---

## Weekly summary

![Weekly summary](assets/week.png)

**What is it?** Your week on one page: temperature, usage, data, new programs, events and security score, with what is worth a look on top.

**How to use it.** Menu → **Weekly summary**. Once a week a notification says that it is ready. Copy it or save it as a web page that loads nothing from the internet.

## Connect an AI as your analyst

![AI security analyst](assets/ai.png)

**What is it?** A connection to Claude or ChatGPT with your own API key. **Off by default.**

**What is it for?** Somebody who explains in plain words what is suspicious, why, and what to do, and who fixes it after your approval.

**How to use it.**

1. Click the robot, choose Claude or ChatGPT and click **Get a key**. API use is billed separately from a subscription.
2. Paste the key. It goes into your keyring if there is one, otherwise into a file that only you can read.
3. Read with **Show what is sent** exactly what would leave your computer. Then **Investigate everything now**.
4. If you like, tick **Investigate automatically and warn me** and choose how often, from every hour to once a day. The window shows roughly what that costs in a month.

You get every problem with severity, certainty, cause, evidence, ATT&CK technique and steps. Below it the AI can propose changes, such as blocking an address or turning the firewall on. **Nothing happens until you tick a change and click Apply selected.** SysNet accepts only a few kinds of changes and never runs commands the AI writes.

Above it stands a **grade** from 0 to 100 with the reasons, an answer to the question **Attack?**, and a list of **improvements** for security, speed and stability. For this it reads the alarms, the event log, access, disks, ports and updates. Each part has a tick, so you decide what it may see.

- **What leaves your computer:** connections, programs, autostarts and reports of the last week, so also which sites you used. With the ticks also alarms with their commands, names of opened password files, USB devices, use of camera and microphone, logins and entries of the event log. Passwords in commands, your own IP, Wi-Fi name, user name and computer name are blacked out, and contents of files are never sent. If you connected an AI before version 4, SysNet asks you first.
- **What it costs:** with the small model of Claude under one cent per investigation, so around 5 dollars a month if the computer runs day and night and checks every hour. Larger models cost 20 to 40 times as much.
- **What it cannot do:** it sees no contents of packets, and it can be wrong in both directions.

## All notifications

| When | Switch |
|---|---|
| The VPN dropped for more than 8 seconds, and when it is back | **Settings** → **Tell me when the VPN drops** |
| A connection to a dangerous address | **Settings** → **Warn about risky addresses** |
| A program goes online for the first time | **Settings** → **Tell me about new programs** |
| A new device in your home network | **Devices in my network** |
| The internet is slower than usual | **Settings** → **Automatic speed test** |
| The processor is too hot | **Settings** → **Temperature alarm** |
| New or changed autostart, camera or microphone for the first time, new USB device, many wrong passwords, failing disk, weekly summary | **Settings** → **Notifications** |
| Sign of a break-in, odd program opens password files, unusual memory use, security updates waiting | **Settings** → **Notifications** |
| Malware or a suspicious file, a clean download, a finished scan, your own rules | **Settings** → **Notifications** |
| A backup failed, is waiting for its disk or needs your click | **Settings** → **Notifications** |
| The processor is busy for 5 minutes | **Settings** → **Processor alarm** |
| The AI found something (only if connected) | In the AI window |

## Linux and Windows compared

| | Linux | Windows |
|---|---|---|
| Connections, history, beaconing, risk score | ✓ | ✓, without amounts |
| VPN light, DNS test, speed test | ✓ | ✓ |
| Speeding up the internet | ✓, up to 7 settings | ✓, 2 settings |
| Live charts, disk use, file search | ✓ | ✓, file search by path only |
| Open ports, and closing them | ✓ | ✓ |
| Latency and loss of each connection | ✓ | – |
| Full view, blocking, kill switch, traffic report | ✓ | – |
| Browser log | ✓ | ✓, recorded by hand |
| Security score, new programs, home network | ✓ | ✓, fewer checks |
| Autostarts, camera and microphone, USB | ✓ | ✓ |
| Logins | ✓ | – |
| Alarms for signs of a break-in | ✓ | ✓, looks once a second |
| Who opens password files | ✓, with the full view | – |
| Event log | ✓ | ✓, "Security" only as administrator |
| Install updates | ✓ Fedora, Ubuntu, Debian, Flatpak | ✓ programs; Windows itself in its settings |
| Virus protection | ✓ with ClamAV | ✓ with Defender or the installed antivirus |
| Sandbox | ✓ by itself, reports what the program did | opens Windows Sandbox, you watch |
| Own rules | ✓ | ✓; the log "Security" only as administrator |
| Hardening | ✓ | ✓ |
| Backup of files | ✓ | ✓, encrypted with **Smart** |
| Image of the whole system | ✓ one bootable ISO, Fedora tested | the system image of Windows itself, started by you |
| Go back to the system of an earlier day | ✓ on btrfs, as Fedora sets it up | opens System Restore |
| Processes, CPU and memory over time, disks | ✓ | ✓ |
| Temperature and fan | ✓, if the computer reveals them | – |
| Processor limit | ✓ | ✓ |
| Battery protection | ✓, if the laptop supports it | – |
| Start-up | ✓ | programs at the login |
| Weekly summary, AI | ✓ | ✓ |

## What needs your password, and why

The window runs as you. On Linux it asks for the password only when something has to change the system:

| What | What happens then |
|---|---|
| Full view | The service `sysnet-view` tells your user which program owns a connection, which commands look like those of an intruder, and which program opens files with passwords. |
| Block, kill switch, closed ports | Own tables in the firewall, own lines in `/etc/hosts` |
| Processor limit, battery protection | One number in `/sys`, set again after every start |
| Speed up the internet | A few settings of the kernel and of NetworkManager; what was there before is written down and comes back |
| Automatic limit | The service `sysnet-power`, without network access |
| Do not start a service | The same as `systemctl disable` for one of 13 known services |
| End a process of the system | That one process |
| Install updates | `dnf upgrade` or `apt-get upgrade`, nothing else |
| Install ClamAV | The packages `clamav` and `clamav-freshclam` of your distribution, and the service that renews the signatures |
| Install the programs of the sandbox | The packages `bubblewrap`, `strace`, `iproute` and `nftables`. The sandbox itself works without root rights |
| Hardening | About 20 settings of the kernel, set again after every start; what was there before is written down and comes back |
| Install programs for backups | The packages `restic`, `rclone` and `gnupg`; for the system image `rear` and the tools it needs for an ISO |
| Image of the system | The service `sysnet-image` and its timer make the ISO in `/var/lib/sysnet-image` and hand it to your user |
| Go back in time | The service `sysnet-snapshot` and its timer make a btrfs snapshot of the system once a day, where only root can reach it, and write up to 3 entries into the start menu |

`bash install.sh --uninstall` takes all of it back.

## Words explained

| Word | In short |
|---|---|
| IP address | The number that identifies a computer in a network. The **public** one is seen by websites, the **local** one only at home. |
| VPN | An encrypted tunnel to another computer. Websites see its address instead of yours. |
| DNS | The phone book of the internet: it finds the address for a name. |
| Ping, packet loss | How long a small packet travels, and how many never arrive. |
| Port | A numbered door on a computer. 443 is encrypted web traffic. |
| TCP, UDP, QUIC | Ways of sending data. QUIC is the fast web protocol that YouTube uses, for example. |
| Kill switch | Cuts the internet when the VPN drops. |
| Beaconing | A program reports to a server at steady intervals. |
| Persistence | What malware leaves behind to start again after a restart. |
| MITRE ATT&CK | A public catalogue of attack techniques, each with a number. |
| BadUSB | A USB device that pretends to be a keyboard. |
| SUID | A program that runs as its owner, often root, no matter who starts it. |
| SMART | What a disk reports about its own health. |
| Root | The administrator account of Linux. |
| IoC | Indicator of compromise: a trace that attackers typically leave. |
| C2 | The server from which attackers control hijacked computers. |
| Reverse shell | A command line that connects outwards by itself, so that somebody else can type in it. |
| Recon | The attacker looks around: who am I, what runs here, where can I go? |
| Exfiltration | Stolen data leaves the computer. |
| Quarantine | A locked place for dangerous files. Nothing in there can run. |
| Sandbox | An isolated place in which a program is run and watched without being able to do harm. |
| Fingerprint (SHA-256) | A number that belongs to exactly one file. It says nothing about the contents. |
| Hardening | Switching off what is not needed, so that there is less to attack. |

## What a good setup looks like

Rules of thumb, not standards:

| | Good | Acceptable | Look into it |
|---|---|---|---|
| Ping | under 30 ms | 30–80 ms | over 100 ms |
| Packet loss | 0% | under 1%, briefly | 1% or more, constantly |
| Extra ping under load | under 30 ms | 30–100 ms | over 100 ms |
| Download by cable | 90% or more of your contract | 70–90% | under 50% |
| Speed with the VPN | 80% or more of the speed without | 50–80% | under 50% |
| Processor under load | under 80 °C | 80–90 °C | over 90 °C, for long |
| Battery health | 80% or more | 60–80% | under 60% |

- **VPN on, light green, DNS test "no leak", kill switch on.** Let the VPN start at login.
- **Router up to date**, with WPA3 or WPA2 and its own admin password.
- **Cable** for the computer that matters, otherwise 5 or 6 GHz Wi-Fi.
- **Backup.** No health report replaces it. Three copies, two kinds of disks, one of them away from home is the old rule.
- **Watch the browser's "secure DNS".** It can bypass the DNS of your VPN; the browser log shows it.

## Privacy

No account, no telemetry, no advertising. Everything is stored on your computer, readable only by you: Linux `~/.local/share/sysnet-data`, Windows `%LOCALAPPDATA%\sysnet-data`.

| What | How long |
|---|---|
| Connections, traffic, programs at work | 90 days |
| Temperature, CPU, memory, fan | 13 months |
| Events of the security watch | up to 400 days |
| Alarms, access to password files | 120 days |
| Examined files, quarantine | the last 1,500 files; the quarantine 90 days, adjustable |

**Settings** → **Keep history** turns the recording off, and every window can delete its records. Your blocks and limits are in `/var/lib/sysnet`, which every user of the computer can read.

<details><summary><b>Which services see your IP address, as any website does</b></summary>

| Service | Why |
|---|---|
| `api.ipify.org` (or `checkip.amazonaws.com`, `icanhazip.com`) | your public address |
| `ipwho.is` (or `ipinfo.io`) | place and provider of that address and of your DNS server |
| `whoami.ds.akahelp.net` | DNS test |
| `1.1.1.1` | ping |
| your own DNS server | names of addresses, a fixed list of popular websites, owners of networks (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | blacklists, control servers and known malware, once a day |
| `speed.cloudflare.com` | speed test |
| `api.github.com` | is there a newer SysNet? once a day |
| servers of your distribution, of Flatpak, `winget` or Microsoft | which updates are waiting, once a day |
| `www.virustotal.com` | only with your key: fingerprint of new files, and unknown programs if you allow it |
| Google (`googleapis.com`), your own server | only if you make a backup plan for it |
| `proton.me` and Proton's servers | only if you connect Proton Drive |
| `api.anthropic.com` or `api.openai.com` | only if you connect an AI |

</details>

## Limits

- It is an antivirus with borrowed scanners, no security suite: no driver in the kernel, no web filter, no virus lab. Malware with root rights can hide from it completely. Leave Microsoft Defender switched on.
- Backups run only while SysNet is open and the computer is awake. The system image of Linux has a timer of its own. Google Drive and Proton Drive were not tested with real accounts, and the system image of Windows only as far as an automatic test can go.
- Something that comes and goes between two looks can be missed. Connections are read every 3 to 10 seconds, USB and camera every 5 seconds, autostarts and logins every 5 minutes (Windows: 15).
- Programs of other users at the camera are not seen, and programs describe themselves to the sound service. SysNet checks the running file where it can.
- A VPN on the router, or IPsec without its own adapter, is not recognised.
- Blocking and the kill switch need nftables and systemd, blocking programs also cgroup v2 (Fedora, Ubuntu 22.04+, Debian 11+).
- The place of an IP address is an estimate.
- The speed test measures the way to the nearest Cloudflare server. SysNet is not affiliated with Cloudflare.

## How SysNet protects itself

- **Little power.** Only small parts run as root, each with as few rights as possible. Nothing listens on the network.
- **Suspicious by nature.** A program cannot hide behind a forged name or another file's path, and a server cannot simply call itself Google.
- **Text stays text.** Names of programs, devices and servers are never shown as HTML.
- **Known files only.** The installation compares every library with a checksum. The Windows file is built on GitHub from this source.
- **Attacked on purpose.** More than 500 automatic tests run with every change, among them forged names, damaged files and nonsense for the root part.

Details and how to report a problem: [SECURITY.md](SECURITY.md).

## For developers

```bash
pip install . pytest && pytest        # all tests
sysnet --speed-test                   # speed test in the terminal
QT_QPA_PLATFORM=offscreen python assets/screenshot.py   # draws all pictures again
```

Texts are in `sysnet/i18n.py`, the root part is `sysnet/block.py`, the alarms `sysnet/ioc.py`, the virus protection `shield.py`, `scan.py`, `engines.py` and `vault.py`, the sandbox `box.py` and `cell.py`, own rules `rules.py`, hardening `harden.py`, the event log `eventlog.py`, updates `updates.py`, the security watch `sysnet/persist.py`, `usb.py`, `eyes.py` and `logins.py`. All pictures show sample data.

Vibe-coded with Claude. Flags: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Countries: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), as of June 2026. Known malware: [signature-base](https://github.com/Neo23x0/signature-base) by Florian Roth (Detection Rule License 1.1), downloaded daily. SysNet is MIT licensed.
