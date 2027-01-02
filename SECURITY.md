# Security

## Report a problem

Please use **[Report a vulnerability](https://github.com/canyorg/sysnet-monitoring/security/advisories/new)** (only the maintainer can read it) and not a public issue. Türkçe, English, Deutsch and Русский are all fine. Only the latest version gets fixes.

## What SysNet may do

| Part | Runs as | Can do |
|---|---|---|
| Panel and all windows | you | read what you may read, keep its history in your folder |
| Root helper (`/usr/local/libexec/sysnet-block`, Linux) | root, only after your password | change its own firewall tables, its own lines in `/etc/hosts`, end a process, turn the firewall on, turn Wi-Fi power saving off, change five network settings and about 25 protective settings of the kernel to fixed values and back, set the highest speed of the processor (20 to 100%), stop the battery from charging at 50 to 95%, switch 13 named services at the start off and on, install all waiting updates with `dnf` or `apt`, install a few named packages for the virus scanner, for backups and for the system image (no other package, no other option), switch the image service on and off |
| Automatic limit (`sysnet-power.service`, Linux, optional) | root, without any special right and without network | write the highest speed of the processor, depending on plug, battery and temperature |
| Security watch, alarms, event log and weekly summary | you | read autostart places, the USB list, the sound service, the system's log, running programs and their commands; they change nothing |
| Virus protection | you | move new downloads into a closed folder and back, put known malware among them into quarantine, read new programs; on Windows also ask the installed antivirus |
| Examination of a file | you, in a process of its own; with bubblewrap without network, without your files and with nothing to write to | read this one file and say what is unusual. It never starts it. |
| Sandbox (optional, off at first, Linux) | you, in two rooms one inside the other, without any right, without your files and without the real network | start a downloaded program and write down what it does |
| Intervention (optional, off at first) | you | stop programs of yours and lock their files away when an alarm is strong or your own rule asks for it; never system programs, the desktop or SysNet itself |
| System image (`sysnet-image.service` and timer, Linux, optional) | root, only while the plan is switched on | read the whole system with Relax-and-Recover, build the ISO where only root can write, and give the finished file to the one user who asked for it. That file contains everything, password hashes included. |
| Going back in time (`sysnet-snapshot.service` and timer, Linux, optional) | root, for about a second a day | make read-only btrfs snapshots of the system volume and delete its own old ones, keep the kernels that fit them, write up to 3 entries into the start menu, and, only when you ask for it, put the volume of an earlier day in the place of today's, which is kept |
| Backups (optional, off at first) | you | read the files of the plan and send them where the plan says, with restic, rclone, GnuPG, OpenSSH and Proton's own program; delete only old backups of the same plan |
| Full view (`sysnet-view.service`, Linux, optional) | root, with a reduced set of rights | tell your user which program owns a connection, which started commands fit a rule for intruders, and which program opened one of about 30 kinds of files with passwords or keys; hold blocked programs. It accepts no commands and opens no network port. |

Nothing listens on the network (only during a smart backup to Proton Drive a port on `127.0.0.1`, for this computer alone). There is no account and no telemetry. Updates are looked for once a day and installed only after your click; a newer SysNet is only announced.

## What it defends against

- **Programs that forge their name.** Quotes, line breaks or a fake process number in a name do not hide the real process. A program that runs behind the path of another file is marked "(other file)".
- **Servers that lie.** Whoever owns an address can call it `google.com` in the reverse DNS. SysNet believes a name only if it points back to the address.
- **Text from outside.** Names of programs, devices, Wi-Fi networks and servers, and answers of the AI are shown as text and never as HTML.
- **Hiding from the security watch.** A changed file of an installed package is reported although the package manager knows it, and so is a system program that suddenly runs as root. A program cannot use the name of a harmless one to listen to the microphone unseen: SysNet looks at the running file and at what it is connected to. Writing directions and control characters in names are removed.
- **Secrets in commands.** Only commands that fit a rule are kept, and passwords, tokens and logins in them are blacked out before they leave the root service. Of watched files only the fact that they were opened is known, never the contents. Links and files of other users are not watched, so nobody can use the service to spy on others.
- **Orders in logs.** An attacker can write into logs and choose the names of commands. They are shown as text, entries of ordinary users are not believed to come from the system, and the AI is told to treat them as data; whatever it answers, it can only propose the same few changes.
- **Files that attack the examiner.** Every file is read in a process of its own with limits for time and memory. Archives that grow to a gigantic size, broken files and endless patterns end there.
- **Programs in the sandbox.** A downloaded program is started only if you switched that on or pressed the button, and never if a scanner calls it malware. It sits in its own namespaces for users, processes, files, messages and network, sees the installed system read-only and an invented home folder, has no rights and can get none, and may not use about 60 system calls that holes in the kernel like to hide behind (among them mount, bpf, io_uring, keyrings, new namespaces and programs of another processor type). Memory, processor time, number of processes and size of files are limited, and after 45 seconds everything ends. The network leads nowhere: every address is answered inside the box. The watcher sits in an outer room that the program cannot see, and its report is checked like anything else from outside. The report can only make a file suspicious, never clean.
- **Losing your files.** A download is written down before it is moved and never overwrites another file. After a crash it is examined again and returned. The quarantine changes every byte, follows no links, and notices when a locked file was swapped.
- **Your key and your files at VirusTotal.** The key goes only to `www.virustotal.com` and its upload address, never to another host that an answer names. File names are not sent, documents only if you allow it.
- **Your backups.** With encryption nothing readable leaves the computer, not even in a temporary file. The password lies in the keyring and is handed to the programs through a pipe or their environment, never in the command line. A server must show the key that you confirmed; a changed key stops the backup. The permission for Google Drive covers only files that SysNet made. Proton's program is fetched only from proton.me after a question, and its SHA-512 is compared with the one in this source, again before it is started; its session has access to your whole Proton Drive and lies in the keyring, and SysNet never sees the password. What comes back goes into a new folder, and names in an archive cannot lead out of it. The file with SysNet's own keys goes only into encrypted backups; everything else in your home folder, such as `~/.ssh`, is part of "All my files", so encrypt what leaves the house.
- **The bridge to Proton Drive.** While a smart backup to Proton runs, restic speaks to a small server of SysNet on `127.0.0.1`. It has a new port and a new random password each time, answers nobody else, knows only the files of this one backup, and sees only what restic has already encrypted. It ends with the backup.
- **Old states of the system.** Snapshots hold old programs with known flaws and old password files. They lie in a folder that only root can enter, on a level of the disk that is not mounted in daily use, and nobody can write to them. The entries in the start menu start them without a further question, like the older kernels there; whoever must be kept from that needs a password for GRUB and an encrypted disk.
- **Rules that hang.** Your own rules know only `*` and `|`, no regular expressions, so a slip cannot stop the watch. A rule that fires all the time becomes quiet after 20 alarms in an hour.
- **Freezing.** Long lines, pipes and broken files do not stop the watch.
- **Rubbish.** Answers from the network and damaged files are checked; what does not fit is left out.
- **The AI.** It can only propose a few kinds of changes. Each is checked again and needs your click and your password.
- **Tampered downloads.** `install.sh` compares every library with a known checksum. The Windows file is built on GitHub from this source; check it with `gh attestation verify SysNetMonitoring.exe --repo canyorg/sysnet-monitoring` or with `SHA256SUMS.txt`.

## What it cannot do

- **Protect a computer that is already taken over.** Malware with your rights can change SysNet's files in your home folder, and malware with root rights can hide from it completely. A clean result is no proof.
- **Hold every program in the sandbox.** It shares the kernel with the computer, as Docker does. A program that knows an unpatched hole in the kernel can get out. Files that you already know to be malware belong into a virtual machine. A program can also wait, or notice that it is watched, and behave.
- **Recognise every attack.** The alarms know common tools and habits. Whoever writes own tools and knows SysNet can avoid them, and some alarms will be false.
- **See everything.** Without the full view, very short connections and the programs of other users can be missed. A blocked program that copies itself under another name gets around the block.
- **Look into encrypted traffic.** It sees who talks to whom and how much, not what.
- **Stop a file in the moment it is opened.** There is no driver in the kernel. New files are noticed seconds later, and unknown malware that no scanner knows can pass. Leave Microsoft Defender switched on.
- **Replace a firewall.**

## How it is tested

Every change runs on GitHub: attack tests (`tests/test_attacks.py`), a harmless rehearsal of a break-in with and without the root service (`tests/attack.py`), the test virus EICAR with the real ClamAV and the real Microsoft Defender, new users, own rules, intervention and hardening with the way back (`tests/virus.py`), programs that behave like malware and one that tries every way out of the sandbox, on Ubuntu and on a real Fedora with SELinux (`tests/test_box.py`), all other tests on Linux and Windows, a real system update, the block, kill switch, full view and internet settings on a real system, a check of the libraries for known holes, and a trial installation.
