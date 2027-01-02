<img src="assets/icon.svg" alt="Logo von SysNet Monitoring" width="96">

# SysNet Monitoring

[English](README.md) · [Türkçe](README.tr.md) · **Deutsch** · [Русский](README.ru.md)

**Mit wem spricht dein Computer, ist das gefährlich, was macht ihn heiß, hat sich etwas ungefragt eingenistet, und ist die Datei sauber, die du gerade geladen hast?** SysNet Monitoring beantwortet das in einem kleinen Fenster auf deinem Desktop. Für Linux und Windows, kostenlos, ohne Konto, und alles bleibt auf deinem Rechner.

![Geschlossenes Fenster, offenes Fenster und Menü](assets/screenshot.de.png)

**[Für Windows herunterladen](https://github.com/canyorg/sysnet-monitoring/releases/latest)** · [Unter Linux installieren](#installation) · [Was kann es?](#alles-auf-einen-blick) · [Welches Fenster beantwortet meine Frage?](#welches-fenster-beantwortet-meine-frage)

## Inhalt

- [Alles auf einen Blick](#alles-auf-einen-blick)
- [Installation](#installation)
- [Die ersten fünf Minuten](#die-ersten-fünf-minuten)
- [Das Panel](#das-panel)
- [Das Menü: alles finden](#das-menü-alles-finden)
- [Welches Fenster beantwortet meine Frage?](#welches-fenster-beantwortet-meine-frage)
- **Netzwerk**
  - [Verbindungen: wer mit wem spricht](#verbindungen-wer-mit-wem-spricht)
  - [Verlauf und am häufigsten](#verlauf-und-am-häufigsten)
  - [Beaconing: wer sich regelmäßig meldet](#beaconing-wer-sich-regelmäßig-meldet)
  - [Offene Ports](#offene-ports)
  - [Risikowert](#risikowert)
  - [Vollständige Ansicht mit Root-Rechten](#vollständige-ansicht-mit-root-rechten)
  - [Adressen, Websites und Programme blockieren](#adressen-websites-und-programme-blockieren)
  - [VPN-Licht und DNS-Test](#vpn-licht-und-dns-test)
  - [Speedtest, Bericht und Vorschläge](#speedtest-bericht-und-vorschläge)
  - [Internet beschleunigen](#internet-beschleunigen)
  - [Verkehrsbericht](#verkehrsbericht)
  - [Browser-Protokoll](#browser-protokoll)
- **Sicherheit**
  - [Sicherheitspunkte](#sicherheitspunkte)
  - [Kill-Switch](#kill-switch)
  - [Neue Programme](#neue-programme)
  - [Heimnetz](#heimnetz)
  - [Sicherheitsüberwachung: Autostarts, Kamera, USB, Anmeldungen](#sicherheitsüberwachung-autostarts-kamera-usb-anmeldungen)
  - [Virenschutz: Downloads, Scans, Quarantäne](#virenschutz-downloads-scans-quarantäne)
  - [Sandbox: Was tut ein Programm, wenn es läuft?](#sandbox-was-tut-ein-programm-wenn-es-läuft)
  - [Alarme: Zeichen eines Einbruchs](#alarme-zeichen-eines-einbruchs)
  - [Zugriffe: welches Programm wonach greift](#zugriffe-welches-programm-wonach-greift)
  - [Ereignisprotokoll](#ereignisprotokoll)
  - [Eigene Alarmregeln](#eigene-alarmregeln)
  - [Updates](#updates)
  - [Härtung](#härtung)
  - [Backup: Systemabbild, Dateien, Drive, Server, USB](#backup-systemabbild-dateien-drive-server-usb)
  - [Zurück in der Zeit: gestern, letzte Woche, letzter Monat](#zurück-in-der-zeit-gestern-letzte-woche-letzter-monat)
- **System**
  - [Prozesse und Live-Ansicht](#prozesse-und-live-ansicht)
  - [Die letzte Minute: Was bremst den Computer?](#die-letzte-minute-was-bremst-den-computer)
  - [Wer benutzt diese Datei?](#wer-benutzt-diese-datei)
  - [Temperatur, CPU, RAM und Lüfter im Verlauf](#temperatur-cpu-ram-und-lüfter-im-verlauf)
  - [Energie: Prozessorgrenze und Akkuschutz](#energie-prozessorgrenze-und-akkuschutz)
  - [Laufwerke](#laufwerke)
  - [Start](#start)
- [Wochenübersicht](#wochenübersicht)
- [Eine KI als Analyst verbinden](#eine-ki-als-analyst-verbinden)
- [Alle Meldungen](#alle-meldungen)
- [Linux und Windows im Vergleich](#linux-und-windows-im-vergleich)
- [Was dein Passwort braucht, und warum](#was-dein-passwort-braucht-und-warum)
- [Begriffe erklärt](#begriffe-erklärt)
- [So sieht ein gutes System aus](#so-sieht-ein-gutes-system-aus)
- [Datenschutz](#datenschutz)
- [Grenzen](#grenzen)
- [Wie SysNet sich selbst schützt](#wie-sysnet-sich-selbst-schützt)
- [Für Entwickler](#für-entwickler)

## Alles auf einen Blick

| Bereich | Was du bekommst |
|---|---|
| **Netzwerk** | Jede Verbindung mit Programm, Website, Land und Risiko von 1 bis 10 · Verlauf über 90 Tage · Suche nach Beaconing · Latenz und Verlust jeder Verbindung · offene Ports, die Programme dahinter und das Schließen · VPN-Licht, DNS-Leck-Test und Kill-Switch · Speedtest mit Bericht · Einstellungen, die das Internet beschleunigen · wer wie viele Daten bekam · Adressen, Websites und ganze Programme blockieren |
| **Sicherheit** | Bewertung bis 100 mit Abhilfe · was von selbst startet, mit Nummern aus MITRE ATT&CK · wer Kamera und Mikrofon benutzt hat · USB-Verlauf mit Warnung vor falschen Tastaturen · falsche Passwörter und SSH-Anmeldungen · neue Programme · Geräte im Heimnetz · **Alarme bei Zeichen eines Einbruchs**: ferngesteuerte Shells, Befehle von Eindringlingen, Steuerserver, Ports wie 4444 · welches Programm deine Passwortdateien geöffnet hat · Ereignisprotokoll mit Erklärungen · Updates installieren · **Virenschutz**: jeder Download wird zuerst in einem geschlossenen Ordner geprüft, ClamAV oder Defender, VirusTotal mit deinem Schlüssel, Quarantäne, Falle für Erpressungstrojaner · eine **Sandbox**, wenn du willst: ein heruntergeladenes Programm läuft abgeschottet, und du liest, was es getan hat · eigene Alarmregeln · Härtung mit Rückweg · **Backup**, wenn du willst: startfähiges Abbild des ganzen Systems, alle Dateien oder ausgewählte Ordner, auf eine USB-Platte, einen Server oder zu Google Drive, verschlüsselt · **zurück in der Zeit**: das System von gestern, letzter Woche oder letztem Monat mit einem Klick |
| **System** | Prozesse mit Laufwerksnutzung · Live-Diagramme, die sagen, was den Computer bremst · wer eine Datei benutzt · Temperatur, CPU, RAM und Lüfter als Diagramme von 24 Stunden bis zu einem Jahr, mit den Programmen hinter jedem Punkt · Prozessorgrenze, auch automatisch · Akkuschutz · Zustand der Laufwerke · was den Start bremst |
| **Überblick** | Wochenübersicht auf einer Seite · auf Wunsch ein KI-Analyst mit deinem eigenen Schlüssel, der das System stündlich benotet und in den Protokollen nach Angriffen sucht |

## Installation

**Windows:** Lade `SysNetMonitoring.exe` aus der [neuesten Version](https://github.com/canyorg/sysnet-monitoring/releases/latest) und starte sie. Die Datei ist nicht signiert, deshalb kann SmartScreen warnen: **Weitere Informationen** → **Trotzdem ausführen**. Ob sie echt ist, prüfst du mit `SHA256SUMS.txt` daneben.

**Fedora, Ubuntu, Debian:**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

| Du willst … | So geht es |
|---|---|
| Unter Linux aktualisieren | `cd ~/sysnet-monitoring && git pull && bash install.sh` |
| Unter Windows aktualisieren | SysNet beenden und die Datei durch die neue ersetzen |
| Unter Linux entfernen | `bash install.sh --uninstall` macht auch Sperren, Grenzen und Dienste rückgängig |

## Die ersten fünf Minuten

1. **Öffne es einmal bei ausgeschaltetem VPN.** Dann kennt SysNet deinen eigenen Anbieter und erkennt später ein DNS-Leck.
2. **Stimme der vollständigen Ansicht zu** (Linux). Das kostet einmal dein Passwort, danach hat jede Verbindung einen Namen.
3. **Öffne Menü → Sicherheitsbewertung** und behebe, was rot ist.
4. **Schalte das VPN ein** und sieh nach, ob das Licht grün wird.
5. **Lass es laufen.** Diagramme, Verlauf und die Liste bekannter Programme füllen sich von selbst. Die Sicherheitsüberwachung lernt beim ersten Blick nur.
6. **Installiere den Virenscanner** (Linux): Menü → **Virenschutz** → **ClamAV installieren**. Wer auch VirusTotal will, trägt dort unter **Einstellungen** einen kostenlosen Schlüssel ein.
7. **Lege einen Backup-Plan an**: Menü → **Dateien sichern** → **Neuer Plan**. Ohne ihn wird nichts gesichert.

## Das Panel

![Offenes Fenster mit Nummern](assets/panel.de.png)

| Nr. | Was du siehst | Was ein Klick tut |
|---|---|---|
| 1 | Deine öffentliche IP-Adresse, wie Websites sie sehen | Kopiert sie |
| 2 | ↻ Neue IP | Startet deinen Shell-Alias `newip`, sonst den Befehl von NordVPN oder Mullvad. Anderer Befehl: **Einstellungen** → **Befehl für neue IP** |
| 3 | Roboter | Öffnet das KI-Fenster |
| 4 | **Menü** | Öffnet [alle Funktionen](#das-menü-alles-finden) auf einer Seite, mit Suche. Ein Rechtsklick irgendwo auf das Panel zeigt dasselbe als kleines Menü. |
| 5 | VPN-Licht: grün an, rot aus, mit Ring bei eingeschaltetem Kill-Switch | |
| 6 | Kleiner Pfeil | Zeigt oder verbirgt die Einzelheiten |
| 7 | Letzter Speedtest | Startet einen (etwa 17 Sekunden), ein zweiter Klick bricht ab |
| 8 | Programm mit dem meisten Verkehr | Zeigt es im Systemfenster |
| 9 | Server mit dem meisten Download (↓) und Upload (↑) | Öffnet die Verbindungen |
| 10 | Deine lokale IP und das WLAN | Zeigt die Geräte im Heimnetz |
| 11 | Prozessor, Temperatur, Speicher, Akku (`+` lädt, `=` am Netz) | Öffnet das Systemfenster |
| 12 | Verkehr der letzten 30 Sekunden: Blau kommt herein, Orange geht hinaus | |

Die übrigen Zeilen: **Ort** und **ISP** sind das, was Websites sehen, mit VPN also dessen Netz. **DNS** ist der eingestellte Server, **Test** sagt, wer wirklich antwortet. **Daten** ist der Verbrauch von heute und diesem Monat.

Zieh das Fenster mit der Maus, um es zu verschieben. Bevor du deinen Bildschirm teilst: Menü → **Meine IP verbergen**. Sprache, Meldungen und Start bei der Anmeldung stehen auch im Menü.

## Das Menü: alles finden

![Alle Funktionen auf einer Seite](assets/features.de.png)

Klick im Panel auf **Menü**. Alles, was SysNet kann, steht nach Themen auf einer Seite, jeweils mit einem Satz dazu, was es tut. **Ein Klick öffnet es an der richtigen Stelle.** Ganz oben steht, was am meisten gesucht wird: offene Ports, das Systemabbild, die Rückkehr zu gestern, der Virenschutz, die Sicherheitsbewertung und die Prozesse.

**Tippe, was du suchst.** Die Suche kennt auch andere Wörter: „iso“ findet das Systemabbild, „Webcam“ die Kamera, „hash“ die Einstellungen von VirusTotal. Enter öffnet den ersten Treffer. Schalter wie den Kill Switch bedienst du gleich dort, und die Einstellungen stehen unten auf derselben Seite.

![Die Suche](assets/search.de.png)

## Welches Fenster beantwortet meine Frage?

| Du willst wissen … | Öffne |
|---|---|
| Ist mein VPN an, gibt es ein DNS-Leck? | Das Panel: VPN-Licht und **Test** |
| Welches Programm spricht gerade mit wem? | **Verbindungen jetzt** |
| Was war gestern Nacht um 3 Uhr los? | **Verbindungsverlauf** |
| Meldet sich Schadsoftware regelmäßig nach Hause? | **Regelmäßige Verbindungen** |
| Hat sich etwas in den Autostart gesetzt? | **Was von selbst startet** |
| Wer hat Kamera oder Mikrofon benutzt? | **Kamera und Mikrofon** |
| War ein fremdes USB-Gerät da? | **USB-Geräte** |
| Rät jemand mein Passwort? | **Anmeldungen** |
| Ist jemand eingebrochen? | **Alarme** |
| Welches Programm liest meine gespeicherten Passwörter? | **Zugriff auf Geheimes** |
| Was steht in den Protokollen des Systems, und was heißt es? | **Ereignisprotokoll** |
| Fehlen Sicherheitsupdates? | **Updates** |
| Ist die Datei sauber, die ich geladen habe? | **Virenschutz** |
| Was tut dieses Programm, wenn es läuft? | **Virenschutz** → **In der Sandbox ausführen** |
| Ist Schadsoftware auf meinem Computer? | **Nach Viren suchen** |
| Sag mir Bescheid, wenn dies oder das passiert | **Meine Regeln** |
| Welche Türen könnte ich noch schließen? | **Härten** |
| Wie bekomme ich nach einem Unglück meine Dateien zurück? | **Dateien zurückholen** |
| Ein Update hat das System zerstört, wie komme ich zurück zu gestern? | **Zurück zu gestern** |
| Wie gut bin ich geschützt? | **Sicherheitsbewertung** |
| Wer ist in meinem Heimnetz? | Die Zeile **LAN** |
| Was hat mein Datenvolumen verbraucht? | **Verkehrsbericht** |
| Warum ist das Internet langsam? | **Verbindungsbericht** und **Tempobericht** |
| Wie wird das Internet schneller? | **Internet beschleunigen** |
| Warum ist der Computer gerade langsam? | **Live-Ansicht** |
| Welches Programm belastet das Laufwerk? | **Live-Ansicht** oder die Spalten **Lesen** und **Schreiben** |
| Welche Programme erreichen andere im Netz? | **Offene Ports** |
| Warum lässt sich die Datei nicht löschen, der USB-Stick nicht entfernen? | **Wer benutzt diese Datei?** |
| Was hat ihn um 15 Uhr erhitzt? | **Temperatur**, dann auf den Punkt klicken |
| Wie wird er kühler und leiser? | **Energie und Akku** |
| Fällt mein Laufwerk aus oder wird es voll? | **Laufwerke** |
| Warum startet der Computer langsam? | **Systemstart** |
| Was war diese Woche los? | **Wochenübersicht** |
| Was bedeutet das alles für mich? | Der Roboter: **Mit KI verbinden** |

**Der Computer verhält sich seltsam, was nun?**

1. **Alarme**: Ist dort etwas rot? Jeder Alarm sagt auch, was es außer einem Angriff sein könnte.
2. **Was von selbst startet**: Ist dort etwas neu oder auffällig?
3. **Verbindungen jetzt**: Rote Zeilen stehen oben. Doppelklick auf das, was du nicht kennst.
4. **Regelmäßig (Beaconing)**: „Verdächtig“ zusammen mit „gehört zu keinem installierten Paket“ ist das stärkste Zeichen.
5. Rechtsklick → **Programm sperren**. Das stoppt es sofort und löscht nichts (Linux).
6. Unsicher? Lass die KI nachsehen oder speichere den Verlauf als JSON und zeig ihn jemandem, der sich auskennt.

---

# Netzwerk

## Verbindungen: wer mit wem spricht

![Verbindungsfenster](assets/connections.de.png)

**Was ist das?** Eine Live-Liste aller offenen Verbindungen: Programm, Website, IP, Port, Land, Risiko und wie viel hinein- und hinausgeht.

**Wofür ist das gut?** Du siehst, wer deine Daten bekommt, findest ein unbekanntes Programm und prüfst, ob wirklich alles durch das VPN geht.

**So benutzt du es.** Klick auf die Zeile ↓ oder ↑ oder Menü → **Verbindungen jetzt**. Ein **Doppelklick** zeigt „Was ist das?“: Datei, Paket, Dienst, Benutzer und den Befehl zum Nachprüfen. Zum Blockieren **Rechtsklick**.

![Fenster „Was ist das?“](assets/details.de.png)

<details><summary><b>So liest du die Zeilen</b></summary>

- **Websites werden an ihrer Adresse erkannt.** Viele liegen hinter Cloudflare oder Amazon. SysNet vergleicht mit fast 400 beliebten Adressen, deshalb siehst du `chatgpt.com (Cloudflare)`. Andere erscheinen als „unbekannte Website (Cloudflare)“.
- **Das Land** ist der Ort, an dem die Adresse registriert ist. Die Tabelle ist eingebaut, online wird nichts abgefragt. Cloudflare, Google und andere nutzen eine Adresse weltweit, der Server kann also viel näher sein.
- **Port 443** ist normaler verschlüsselter Webverkehr, 22 ist SSH, 53 ist DNS.
- **Latenz** und **Verlust** (Linux) sagen, wie lange der Weg zu diesem Server und zurück dauert und wie viele Pakete noch einmal gesendet wurden. Ab 150 ms oder 2 % werden sie gelb. Ist nur ein Server langsam, liegt es an ihm und nicht an deiner Leitung.
- **„(System)“** ist ein Systemdienst, `nordvpnd (System)` zum Beispiel NordVPN selbst. **„Kernel oder gerade beendet“**: Das Programm hinter der Zeile gibt es nicht mehr.
- **„VPN/Proxy“** (198.18.x.x) ist eine virtuelle Adresse in deinem Rechner.
- **Blasse Zeilen unten** gehen nicht durch das VPN: der Tunnel selbst und dein Heimnetz. Ein gelbes **„NICHT über das VPN“** umgeht das VPN, sieh dort nach.

</details>

## Verlauf und am häufigsten

![Verlauf der Verbindungen](assets/past.de.png)

**Was ist das?** Ein Tagebuch aller Verbindungen der letzten 90 Tage mit Datum, Dauer, Programm, Ziel und Datenmenge.

**Wofür ist das gut?** Für „Was hat mein Computer letzte Nacht gemacht?“ und „Welche Websites kontaktiere ich am meisten?“

**So benutzt du es.** Die Reiter **Verlauf** und **Am häufigsten** im Verbindungsfenster. Wähl die letzte Stunde, 24 Stunden, 7 Tage, 30 Tage oder alles und such nach Website, IP, Programm oder Port. **Als JSON speichern** sichert den Zeitraum, etwa für ein SIEM oder ein eigenes Skript.

![Am häufigsten kontaktierte Websites und Adressen](assets/top.de.png)

## Beaconing: wer sich regelmäßig meldet

![Regelmäßige Kontakte](assets/beacons.de.png)

**Was ist das?** Eine Suche nach Programmen, die sich immer wieder im selben Abstand bei derselben Adresse melden.

**Wofür ist das gut?** Schadsoftware fragt ihren Server oft in festem Takt nach Befehlen. Dieser Takt verrät sie.

**So benutzt du es.** Der Reiter **Regelmäßig (Beaconing)**. Zu jedem Programm siehst du den Abstand, wie gleichmäßig er ist, die letzten 60 Kontakte als Bild und was dafür oder dagegen spricht: Sperrlisten, kein Paket, unbekannte Website, ungewöhnlicher Port.

<details><summary><b>Wie weit kann ich dem trauen?</b></summary>

Mail, Chat, Push-Nachrichten und Updates sind auch regelmäßig; ein Takt allein beweist also nichts, und „wohl normal“ ist keine Garantie. Mindestens 11 Kontakte sind nötig, und Abstände unter 25 Sekunden lassen sich nicht von Dauerverkehr unterscheiden. In Simulationen wurden Abstände mit bis zu 20 % Schwankung fast immer gefunden, und zufälliger Verkehr wurde in höchstens 2 von 100 Fällen für einen Takt gehalten. Schwankt der Abstand um die Hälfte, braucht es 30 oder mehr Kontakte.

</details>

## Offene Ports

![Offene Ports](assets/ports.de.png)

**Was ist das?** Eine Liste der Programme, die auf Verbindungen von anderen warten, welchen Port jedes benutzt und wer es erreicht: das Netzwerk oder nur dieser Computer.

**Wofür ist das gut?** Jeder zum Netz offene Port ist eine Tür für Angreifer. Hier siehst du Türen, die du nicht brauchst, und schließt sie.

**So benutzt du es.** Menü → **Offene Ports**. Grün heißt nur dieser Computer, Gelb das Netzwerk, Rot ein Dienst, der oft kein Passwort verlangt, etwa Redis oder MongoDB, und Blau von dir geschlossen. Wähl eine Zeile: Unter der Tabelle stehen das Programm, seine Prozessnummer, seine Datei und sein Dienst.

| Knopf | Was er tut |
|---|---|
| **Port schließen** | Niemand sonst erreicht den Port mehr, Verbindungen von außen enden sofort. Das Programm läuft weiter, und dieser Computer selbst kann den Port noch nutzen. Er bleibt auch nach einem Neustart zu. |
| **Port wieder öffnen** | Nimmt das zurück. Geschlossene Ports bleiben in der Liste, auch wenn sie kein Programm benutzt. So findest du sie wieder. |
| **Programm beenden** | Beendet das Programm, das den Port hält. Dienste des Systems starten oft von selbst neu; SysNet sagt dir das, und dann ist das Schließen des Ports der sicherere Weg. |
| **Was ist das?** | Datei, Paket, Hersteller und was das Programm ist |

- **Linux:** eine eigene Tabelle in der Firewall (nftables), die auch vor Ports steht, die Docker oder Podman freigeben. Dein Passwort ist nötig. Für andere sieht der Port aus, als wäre dort nichts.
- **Windows:** eine Regel in der Windows-Firewall. Windows fragt nach dem Administrator. Ist die Windows-Firewall aus, hat sie keine Wirkung; SysNet sagt es vorher. Öffne deine Ports wieder, bevor du SysNet löschst, sonst bleiben die Regeln.
- **Port 22 (SSH) und Remotedesktop:** SysNet warnt zuerst, denn wer aus der Ferne an dem Computer arbeitet, sperrt sich aus.
- Der Port, über den dein Computer seine Adresse bekommt (DHCP), lässt sich nicht schließen.
- Die Firewall deines Systems schließt einen Port nach außen vielleicht schon. SysNet zeigt, was die Programme anbieten und was du mit SysNet geschlossen hast, nicht die Regeln anderer Firewalls.

## Risikowert

**Was ist das?** Eine Zahl von 1 bis 10 für jede Adresse, von Grün bis Rot.

**Wofür ist das gut?** Du siehst auf einen Blick, was Aufmerksamkeit verdient, auch ohne Ahnung von IP-Adressen.

| Wert | Bedeutung |
|---|---|
| 1–3, grün | Nichts Negatives bekannt. Unbekannter Besitzer, unverschlüsselter oder ungewöhnlicher Port zählen je einen Punkt. |
| 4–6, gelb | Auf einer oder zwei Sperrlisten. Oft ein Fehlalarm. |
| 7–10, rot | Auf drei oder mehr Sperrlisten oder in einem von Kriminellen betriebenen Netz. Die Zeile rückt nach oben, und du bekommst eine Meldung. |

**So benutzt du es.** Zeig mit der Maus auf den Wert, um den Grund zu sehen. Die Listen [IPsum](https://github.com/stamparm/ipsum) und [Spamhaus DROP](https://www.spamhaus.org/drop/) werden einmal am Tag geladen und **auf deinem Rechner** verglichen; niemand erfährt, welche Adressen du nutzt. Eine 1 beweist keine Sicherheit und Rot keine Infektion: Sieh dir zuerst das Programm an.

## Vollständige Ansicht mit Root-Rechten

**Was ist das?** Die Erlaubnis, zu sehen, was unter Linux nur der Administrator sehen darf.

**Wofür ist das gut?** Jede Zeile bekommt einen Namen. Ohne sie bleiben manche Systemdienste vage, und das beunruhigt grundlos. Auch QUIC (YouTube, Google) wird dann pro Adresse gezählt. Außerdem bemerkt SysNet so auch Befehle, die nur einen Wimpernschlag dauern, und wer deine Passwortdateien öffnet.

**So benutzt du es.** SysNet fragt beim ersten Start; gib dein Passwort **einmal** ein. Später ändern: Menü → **Volle Sicht**. Das Fenster selbst läuft nie als Root. Das tut ein kleiner Dienst, der nur dir antwortet und keine Befehle annimmt.

## Adressen, Websites und Programme blockieren

![Fenster zum Blockieren](assets/block.de.png)

**Was ist das?** Ein Schalter, der eine Adresse, eine Website oder ein ganzes Programm vom Internet trennt, für 15 Minuten bis 7 Tage oder ohne Ende. Nur unter Linux.

**Wofür ist das gut?** Um etwas Verdächtiges sofort zu stoppen oder beim Lernen ablenkende Websites fernzuhalten.

**So benutzt du es.** Rechtsklick auf eine Verbindung oder Menü → **Blockieren** und eine IP, einen Bereich (`203.0.113.0/24`) oder eine Website eingeben. Die Zeit änderst du später mit **Dauer ändern**.

- **IP-Adressen** werden in beide Richtungen gesperrt, auch durch ein VPN. Eine Adresse kann viele Websites bedienen; SysNet warnt vorher, wenn sie Cloudflare, Google oder deinem eigenen VPN oder DNS gehört.
- **Websites** werden über ihren Namen in `/etc/hosts` gesperrt, mit `www.` und `m.`. Nimm den Namen, nicht die IP.
- **Programme** kommen über keine Adresse mehr ins Internet, und auch nicht, was sie starten.
- **Es endet pünktlich**, auch wenn SysNet geschlossen ist, und übersteht einen Neustart. Nach der letzten Sperre bleibt nichts zurück.
- **Es ist eine Hilfe, kein Schloss.** Wer das Admin-Passwort hat, kann es aufheben, und ein Browser mit eigenem Proxy umgeht einen gesperrten Namen.

## VPN-Licht und DNS-Test

**Was ist das?** Das Licht zeigt, ob dein Verkehr durch ein VPN geht. Der DNS-Test findet heraus, wer Namen wie `example.com` für dich in Adressen übersetzt.

**Wofür ist das gut?** Wer antwortet, sieht jede Website, die du aufrufst. Antwortet dein eigener Anbieter, obwohl das VPN an ist, heißt das **DNS-Leck**.

**So benutzt du es.** Beides läuft von selbst. Menü → **DNS-Test** beginnt sofort.

| Ergebnis | Bedeutung |
|---|---|
| Nur ein Name | Kein VPN. Diese Firma beantwortet deine Anfragen. |
| Kein Leck | Dein VPN beantwortet sie. |
| Prüfen | Jemand anderes antwortet, zum Beispiel Google. In Ordnung, wenn du es so gewählt hast. |
| **LECK** | Dein eigener Anbieter antwortet, obwohl das VPN an ist. |

## Speedtest, Bericht und Vorschläge

![Tempobericht](assets/speeds.de.png)

**Was ist das?** Ein Test von Download, Upload, Ping und Ping unter Last, alle drei Stunden von selbst oder per Klick, mit Verlauf.

**Wofür ist das gut?** Um deinem Anbieter zu beweisen, dass die Leitung zu langsam ist, und um zu sehen, ob VPN, WLAN oder der Abendverkehr schuld ist.

**So benutzt du es.** Klick auf die Zeile mit dem Tempo. Der **Tempobericht** zeigt ein Diagramm und Durchschnitte mit und ohne VPN und nach Tageszeit; kopier ihn oder speichere ihn als CSV. Trag dein Vertragstempo unter **Einstellungen** → **Tempo laut Vertrag** ein, dann weiß SysNet, was „langsam“ heißt.

![Verbindungsbericht](assets/report.de.png)

Ist ein Ergebnis niedrig, misst SysNet drei Minuten später noch einmal und meldet sich nur, wenn es niedrig bleibt. Der **Verbindungsbericht** zeigt dann Vorschläge, die zu deiner Lage passen: WLAN-Band und Signal, Energiesparen, Kabel, VPN, Bufferbloat.

<details><summary><b>Einzelheiten</b></summary>

- Der automatische Test wartet, bis niemand die Leitung nutzt, und überspringt getaktete Verbindungen. Abstand oder aus: **Einstellungen** → **Automatischer Test**.
- **Unter Last** ist der Ping bei ausgelasteter Leitung. Liegt er deutlich höher als sonst, ruckeln Anrufe und Spiele, sobald jemand etwas herunterlädt (Bufferbloat).
- Ohne Vertragstempo heißt „niedrig“ weniger als die Hälfte deines üblichen Tempos, verglichen nur mit gleichartigen Tests.
- Ein Test bei 100 Mbit/s braucht etwa 100 MB Download plus den Upload, nie viel mehr als 750 MB. Wähl bei begrenztem Volumen einen längeren Abstand.

![Verlaufsfenster](assets/history.de.png)

</details>

## Internet beschleunigen

![Fenster Internet beschleunigen](assets/boost.de.png)

**Was ist das?** Die Einstellungen dieses Computers, die das Internet bremsen können, jede mit Haken, Erklärung und dem Weg zurück.

**Wofür ist das gut?** Um das Tempo zu bekommen, das deine Leitung schon hat. **Keine Einstellung macht die Leitung schneller als dein Vertrag.** Am meisten bringen meist ein Kabel, das 5-GHz-WLAN und ein naher VPN-Server.

**So benutzt du es.** Menü → **Internet beschleunigen**.

1. Mach zuerst einen Speedtest, damit es etwas zum Vergleichen gibt.
2. Klick auf **Empfohlene auswählen**, dann auf **Anwenden**. SysNet empfiehlt nur, was zu deinem Computer passt.
3. Mach zwei Speedtests. **Hat es geholfen?** zeigt vorher und nachher in Prozent und sagt, ob es schneller oder langsamer wurde. Verglichen werden nur gleichartige Tests: mit oder ohne VPN, WLAN oder Kabel.
4. Kein Unterschied oder langsamer? **Alles rückgängig machen** stellt genau die alten Werte wieder her.

| Einstellung | Was sie tut | Gut zu wissen |
|---|---|---|
| WLAN-Energiesparen ausschalten | Der WLAN-Chip schläft nicht mehr zwischen den Paketen | Bringt auf Linux-Laptops oft am meisten; kostet etwas Akku |
| In diesem WLAN nur 5 GHz nutzen | Kein Rückfall auf die langsamen 2,4 GHz | Nur für dieses Netz; reicht weniger weit. Scheitert die Verbindung, geht SysNet selbst zurück. |
| NordVPN mit NordLynx verbinden | WireGuard statt OpenVPN | Gilt ab der nächsten Verbindung. Nur mit NordVPN unter Linux |
| Energiesparmodus verlassen | Zurück zum ausgewogenen Modus | Kostet Akku |
| Größere Puffer für schnelle Leitungen | Mehr Daten dürfen gleichzeitig unterwegs sein | Hilft bei schnellen Leitungen und fernen Servern |
| Upload mit BBR | Ein anderer Weg, das Sendetempo zu finden | Nur zum Ausprobieren: über WLAN auch mal langsamer |
| Zu große Pakete vermeiden | Linux probiert kleinere Pakete, wenn Seiten hängen | Nur zum Ausprobieren, vor allem mit VPN |
| Windows mit vollem Tempo empfangen lassen | Schaltet das Auto-Tuning wieder ein | Nur Windows; manche Tuning-Programme schalten es ab |

Die Einstellungen bleiben nach einem Neustart. Unter Windows sind es zwei: WLAN-Energiesparen und Auto-Tuning.

<details><summary><b>Was genau wird geändert?</b></summary>

| Einstellung | Wo |
|---|---|
| WLAN-Energiesparen | `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` und `iw dev … set power_save off`; Windows: der aktive Energiesparplan |
| 5 GHz | `nmcli connection modify … 802-11-wireless.band a` |
| NordLynx | `nordvpn set technology nordlynx` |
| Energiesparmodus | derselbe Schalter wie in den Einstellungen des Desktops |
| Puffer | `net.core.rmem_max`, `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`; Werte werden nur erhöht, nie gesenkt |
| BBR | `net.ipv4.tcp_congestion_control = bbr` |
| Paketgröße | `net.ipv4.tcp_mtu_probing = 1` |
| Auto-Tuning | `netsh interface tcp set global autotuninglevel=normal` |

</details>

## Verkehrsbericht

![Verkehrsbericht](assets/traffic.de.png)

**Was ist das?** Eine Abrechnung deiner Daten nach Website, IP-Adresse, Programm oder Land. Nur unter Linux.

**Wofür ist das gut?** Um herauszufinden, was dein Datenvolumen verbraucht hat und ob ein Programm mehr hochlädt, als es sollte.

**So benutzt du es.** Menü → **Verkehrsbericht**. Zeitraum und Gruppierung wählen, per Klick auf eine Spalte sortieren, als CSV speichern. TCP zählt der Kernel, das ist fast genau. UDP/QUIC wird nur mit der vollständigen Ansicht pro Adresse gezählt.

## Browser-Protokoll

![Browser-Protokoll](assets/browser.de.png)

**Was ist das?** Eine Aufzeichnung, die Brave, Chrome, Chromium, Edge oder Vivaldi einige Minuten lang von den eigenen Verbindungen macht.

**Wofür ist das gut?** Du kennst die genaue Website statt einer Vermutung und erwischst Browser-Erweiterungen, die deine Daten irgendwohin schicken.

**So benutzt du es.** Menü → **Browser-Protokoll** → **Mit Aufzeichnung starten** (Linux): Browser und 1 bis 15 Minuten wählen. Von Hand, auch unter Windows: `brave://net-export` oder `chrome://net-export` öffnen, „Strip private information“ lassen, aufzeichnen; SysNet findet die Datei in deinen Downloads. Du siehst jeden Server mit der Seite, die ihn geladen hat, welche Erweiterung mit wem spricht und ob der Browser dein DNS umgeht. Lösch eine von Hand aufgezeichnete Datei danach: Sie enthält die besuchten Seiten.

---

# Sicherheit

## Sicherheitspunkte

![Sicherheitsfenster](assets/security.de.png)

**Was ist das?** Eine Prüfung mit bis zu 100 Punkten: Updates, Festplattenverschlüsselung, Firewall, offene Dienste, SELinux oder AppArmor, Bildschirmsperre, WLAN-Verschlüsselung, DNS-Leck, Kill-Switch und mehr.

**Wofür ist das gut?** Um zu sehen, was fehlt, und es zu beheben.

**So benutzt du es.** Menü → **Sicherheitsbewertung**. Wähl eine Zeile, um zu lesen, warum sie wichtig ist und was zu tun ist. Manches erledigt SysNet mit **Jetzt beheben** selbst. Gezählt wird nur, was lesbar ist, und viele Punkte sind keine Garantie.

## Kill-Switch

**Was ist das?** Fällt das VPN aus, verlieren deine Programme das Internet, bis es wieder da ist. Nur unter Linux.

**Wofür ist das gut?** Damit niemand auch nur für Sekunden deine echte Adresse sieht.

**So benutzt du es.** VPN verbinden, dann Menü → **Kill-Switch**. Ein Ring um das VPN-Licht zeigt, dass er an ist. Er gilt auch nach einem Neustart. Das Heimnetz funktioniert weiter. Virtuelle Maschinen und Container sind nicht abgedeckt. **Schalte ihn aus, bevor du dich in einem Hotel- oder Café-WLAN anmeldest.**

## Neue Programme

![Programme, die online waren](assets/programs.de.png)

**Was ist das?** Eine Liste aller Programme, die je online waren, mit Paket, Datei und Datenmenge.

**Wofür ist das gut?** Um zu bemerken, wenn etwas Neues online geht.

**So benutzt du es.** SysNet lernt einen Tag lang und meldet danach jedes neue Programm. Die Liste steht unter **Programme im Internet**. „Kein Paket“ kann etwas sein, das du selbst geladen hast; kennst du es nicht, sieh genauer hin.

## Heimnetz

![Geräte im Heimnetz](assets/network.de.png)

**Was ist das?** Alle Geräte in deinem Netz mit lokaler IP, Betriebssystem, Hersteller und Name.

**Wofür ist das gut?** Um einen Fremden in deinem WLAN zu bemerken.

**So benutzt du es.** Klick auf die Zeile **LAN**. SysNet sieht alle 15 Minuten nach und meldet neue Geräte. In einem neuen Netz fragt es zuerst, ob es deins ist, und durchsucht nie eines, das du abgelehnt hast. **Nutze es nur im eigenen Netz**, nicht im Wohnheim oder bei der Arbeit. Das Betriebssystem ist eine vorsichtige Vermutung; es werden keine Ports gescannt und keine Anmeldungen versucht. Blockiert NordVPN es: `nordvpn set lan-discovery on`.

## Sicherheitsüberwachung: Autostarts, Kamera, USB, Anmeldungen

Menü → **Was von selbst startet**, **Kamera und Mikrofon**, **USB-Geräte** oder **Anmeldungen**. Vier Listen, die festhalten, was Angreifer hinterlassen. **Der erste Blick lernt nur, danach wird Neues gemeldet.** Jede Liste hat ihren eigenen Schalter für Meldungen.

### Startet von selbst

![Was von selbst startet](assets/autostarts.de.png)

**Was ist das?** Alles, was ohne dein Zutun startet: Autostart-Dateien, systemd-Dienste, -Timer und -Sockets, Cron, Shell-Dateien wie `.bashrc`, SSH-Schlüssel, `ld.so.preload`, Kernelmodule, udev, PAM und einmal am Tag alle Programme, die für jeden als Root laufen (SUID). Unter Windows: Run-Schlüssel, Autostart-Ordner, Dienste, geplante Aufgaben und Winlogon.

**Wofür ist das gut?** Schadsoftware muss hier etwas hinterlassen, um einen Neustart zu überleben. Fachleute nennen das Persistenz.

**So benutzt du es.** Neues steht oben. **Auffällig** markiert Befehle wie `curl … | sh` oder Dateien in `/tmp`; ein Hinweis, kein Beweis. Jede Zeile hat eine Nummer aus [MITRE ATT&CK](https://attack.mitre.org/) zum Nachschlagen. Ist ein Eintrag von dir, klick auf **Kenne ich**. **Was geschah** zeigt den Verlauf.

Was zu einem installierten Paket gehört, löst keine Meldung aus, es sei denn, die Datei wurde danach verändert. Eine zusätzliche Zeile in `/etc/profile` oder ein `chmod u+s /usr/bin/bash` wird also gemeldet.

### Kamera und Mikrofon

![Kamera und Mikrofon](assets/camera.de.png)

**Was ist das?** Welches Programm sie wann und wie lange benutzt hat. SysNet sieht und hört nie, was aufgenommen wird.

**Wofür ist das gut?** Um ein Programm zu bemerken, das ungefragt mithört. Die erste Nutzung jedes Programms wird gemeldet.

### USB

![USB-Geräte](assets/usb.de.png)

**Was ist das?** Welches Gerät wann angesteckt wurde.

**Wofür ist das gut?** Ein Stick kann sich als Tastatur ausgeben und Befehle tippen (BadUSB). Ein neues Gerät, das sich wie eine Tastatur verhält, löst deshalb eine deutliche Warnung aus.

### Anmeldungen

![Anmeldungen](assets/logins.de.png)

**Was ist das?** Falsche Passwörter am Anmeldebildschirm, bei `sudo` und über SSH sowie jede Anmeldung über SSH. Nur unter Linux.

**Wofür ist das gut?** Um zu bemerken, wenn jemand rät. Eine Meldung kommt nach 5 falschen Passwörtern in 10 Minuten und bei einer SSH-Anmeldung von einer neuen Adresse.

## Virenschutz: Downloads, Scans, Quarantäne

![Virenschutz](assets/protection.de.png)

**Was ist das?** Ein Virenschutz, der gute Scanner arbeiten lässt, statt selbst Virenlabor zu spielen: ClamAV unter Linux, Microsoft Defender (oder was sonst installiert ist) unter Windows, eine Liste bekannter Schadsoftware, eine eigene Analyse und VirusTotal, wenn du einen Schlüssel einträgst.

**Wofür ist das gut?** Damit ein Download geprüft ist, bevor du ihn öffnen kannst.

**Was passiert mit einem Download?**

1. Sobald er vollständig ist, kommt er in einen geschlossenen Ordner. Dort kann ihn niemand starten.
2. SysNet untersucht ihn in einem eigenen Prozess, unter Linux mit bubblewrap sogar in einem Raum ohne Netz und ohne deine Dateien. Es achtet auf falsche Endungen (`rechnung.pdf.exe`), gepackten Code, Makros, Befehle von Angreifern, Programme in Archiven und vieles mehr.
3. Der Virenscanner und die Liste bekannter Schadsoftware urteilen.
4. VirusTotal wird mit dem Fingerabdruck der Datei gefragt. Kennt sie dort niemand und hast du es erlaubt, werden Programme, Skripte und Archive mit Programmen bis 100 MB hochgeladen, und VirusTotal lässt sie in eigenen Sandboxen laufen. Dokumente brauchen eine eigene Erlaubnis, und mit **Nur den Hash senden** wird nie etwas hochgeladen.
5. Wenn du es eingeschaltet hast, läuft das Programm beobachtet in der [Sandbox](#sandbox-was-tut-ein-programm-wenn-es-läuft) dieses Rechners.
6. **Sauber:** Er kommt unter seinem alten Namen zurück zu den Downloads, und du bekommst eine Meldung. **Verdächtig:** Er wartet auf deine Entscheidung. **Schadsoftware:** Quarantäne.

**So benutzt du es.** Menü → **Virenschutz**. Unter **Scan** gibt es einen schnellen und einen vollständigen Scan sowie die Prüfung eines Ordners oder einer Datei. Unter **Quarantäne** legst du Dateien zurück oder löschst sie endgültig.

![Einstellungen des Virenschutzes](assets/protection-settings.de.png)

| Das wird auch überwacht | Wie |
|---|---|
| Neue Programme auf dem Schreibtisch, in temporären Ordnern und im Autostart | alle 4 Sekunden |
| Programme, die außerhalb der Systemordner starten | alle 3 Sekunden, jedes einmal |
| USB-Sticks | beim Einstecken geprüft |
| Erpressungstrojaner | drei versteckte Fallendateien bei Dokumenten, Bildern und auf dem Schreibtisch; wer sie ändert, löst Alarm aus |
| Der ganze Computer | einmal pro Woche ein schneller Scan am Netzteil |

**Eingreifen ist aus, bis du es einschaltest.** Bis dahin meldet SysNet nur; einzige Ausnahme ist bekannte Schadsoftware unter den Downloads, sie kommt in Quarantäne. Mit **SysNet darf selbst eingreifen** stoppt es Programme hinter starken Zeichen eines Angriffs (etwa einer ferngesteuerten Shell) und sperrt ihre Dateien weg. Systemprogramme und deine Oberfläche werden nie angefasst. In einem Alarm geht es auch von Hand: **Stoppen, in Quarantäne**.

<details><summary><b>VirusTotal: Schlüssel, Grenzen und Datenschutz</b></summary>

- Du brauchst ein kostenloses Konto bei [virustotal.com](https://www.virustotal.com/gui/my-apikey). Der kostenlose Schlüssel ist für private Nutzung und erlaubt 4 Fragen pro Minute und 500 am Tag; daran hält sich SysNet.
- Der Schlüssel liegt im Schlüsselbund deines Desktops oder in einer Datei, die nur du lesen kannst.
- **Zuerst wird nur der Fingerabdruck gesendet**, eine aus der Datei berechnete Zahl (der SHA-256-Hash). Daraus lässt sich die Datei nicht zurückgewinnen. Für die meisten bekannten Programme genügt das.
- **Was du hochlädst, können andere sehen:** VirusTotal teilt Dateien mit seinen Partnern. Der Dateiname wird nie mitgeschickt. Vier Schalter unter Menü → **VirusTotal** entscheiden:

| Schalter | Am Anfang | Was er tut |
|---|---|---|
| **VirusTotal nach neuen Dateien fragen** | an, sobald ein Schlüssel da ist | Sendet den Hash |
| **Nur den Hash senden, nie die Datei** | aus | Solange er an ist, wird keine Datei hochgeladen, auch keine verdächtige. Die beiden Schalter darunter sind dann ohne Wirkung. |
| **Unbekannte Programme, Skripte und Archive hochladen** | an | Dateien, die dort niemand kennt. Ein Archiv nur, wenn Programme und keine Dokumente darin sind. |
| **Auch Dokumente und andere Archive hochladen** | aus | Dokumente, Bilder, Archive damit oder solche, in die man nicht hineinsehen kann. Ohne ihn verlässt nicht einmal ein verdächtiges Dokument den Computer. |

- Ohne Schlüssel zeigt **Bei VirusTotal öffnen** die Seite der Datei im Browser.

</details>

<details><summary><b>Wie weit kann ich dem trauen?</b></summary>

- **Es ist nicht ESET oder Avast.** SysNet hat kein Virenlabor und keinen Treiber im Kernel. Es bemerkt eine neue Datei Sekunden später und nicht im Moment des Öffnens, und es filtert weder Websites noch Mails. Unter Windows macht das weiterhin der Defender; lass ihn eingeschaltet.
- **Die eigene Analyse nennt nie eine Datei Schadsoftware,** sie sagt nur „verdächtig“. Verurteilen dürfen nur die Scanner und die Listen.
- **Fehlalarme kommen vor,** vor allem bei kleinen, nicht signierten Programmen. **Trotzdem herausgeben** wird gemerkt.
- ClamAV braucht pro Blick bis zu einer halben Minute und mehr als 1 GB Arbeitsspeicher, wenn sein Dienst `clamd` nicht läuft. Es ist gut bei Mails und bekannter Schadsoftware, schwächer bei ganz neuer.
- Speicherst du ein Dokument im Download-Ordner erneut, bleibt es, wo es ist.

</details>

## Sandbox: Was tut ein Programm, wenn es läuft?

![Was ein Programm in der Sandbox getan hat](assets/sandbox.de.png)

**Was ist das?** Ein heruntergeladenes Programm wird zuerst von selbst in einer abgeschotteten Umgebung gestartet, und alles, was es tut, wird aufgeschrieben. Dieselbe Technik nutzen Docker und Flatpak. Nur unter Linux.

**Wozu?** Virenscanner erkennen Dateien, die sie kennen. Die Sandbox sieht nach, was ein Programm **tut**: Öffnet es eine Reverse Shell, legt es andere Dateien an, greift es nach deinen Passwörtern?

**Wie benutze ich es?** Am Anfang ist es aus. Menü → **Sandbox** → **Heruntergeladene Programme zuerst in der Sandbox ausführen**. Fehlt `bubblewrap` oder `strace`, installiert SysNet es mit einem Knopf. Danach wird jedes heruntergeladene Programm bis zu 45 Sekunden beobachtet, bevor du es bekommst. Für eine einzelne Datei: im Reiter **Dateien** auswählen und **In der Sandbox ausführen** drücken.

| Was das Programm dort sieht | Was es wirklich ist |
|---|---|
| Einen Home-Ordner mit Dokumenten, SSH-Schlüssel und gespeicherten Passwörtern | Erfundene Köder. Deine Dateien sind nicht dort |
| Das Internet: Jede Seite gibt es, jede Adresse antwortet | Ein falsches Netz. Kein Byte kommt hinaus |
| Deine installierten Programme | Echt, aber nur lesbar |
| Bildschirm, Desktop, Kamera, andere Programme | Nicht vorhanden |

| Worauf SysNet achtet | Zum Beispiel |
|---|---|
| **Reverse Shell** | Ruft das Programm eine Adresse an, schickt ihm der falsche Server eine kleine Rechenaufgabe. Nur eine echte Befehlszeile gibt das richtige Ergebnis zurück; das ist also ein Beweis und keine Vermutung |
| **Hintertür** | Kann jemand, der den offenen Port anruft, Befehle ausführen? |
| **Verbindungen** | Zu welchen Namen und Adressen, an welchem Port, wie oft |
| **Dateien** | Was es angelegt, geändert und gelöscht hat, und ob es ein eben geholtes Programm gestartet hat |
| **Erpressersoftware** | Wurden die Köder-Dokumente verändert? |
| **Diebstahl** | Hat es die Köder-Passwörter und Schlüssel gelesen? |
| **Persistenz** | Hat es sich in den Autostart, in `.bashrc` oder cron eingetragen? |
| **Verstecken** | Löscht es seine eigene Datei, prüft es, ob es beobachtet wird, oder wartet es lange? |

Stimmt etwas nicht, bleibt die Datei im geschlossenen Ordner und du entscheidest. Dateien, die die Scanner Schadsoftware nennen, werden nie ausgeführt.

<details><summary><b>Wie sicher ist das, und was sieht es nicht?</b></summary>

- **Es ist kein eigener Rechner.** Wie Docker teilt sich die Sandbox den Kernel mit diesem Rechner. SysNet sperrt gefährliche Systemaufrufe, nimmt alle Rechte weg und begrenzt Speicher und Zeit. Ein Programm, das eine offene Lücke im Kernel kennt, könnte trotzdem ausbrechen; halte dein System also aktuell. Nimm sie nicht für Dateien, von denen du schon weißt, dass sie Schadsoftware sind; dafür braucht es eine virtuelle Maschine.
- **Ein ruhiges Programm ist nicht bewiesen sauber.** Es kann länger als 45 Sekunden warten, die Beobachtung bemerken oder nur auf einem bestimmten Rechner arbeiten. Darum sagt SysNet hier nie „sauber“, nur „in dieser Zeit nichts Verdächtiges“.
- **Programme mit Fenstern** zeigen nur ihre ersten Schritte, weil es keinen Bildschirm gibt.
- **Was laufen kann:** 64-Bit-Programme für Linux, AppImages, Shell- und Python-Skripte, `.desktop`-Dateien und `.jar`-Dateien, wenn Java installiert ist. Windows-Programme (`.exe`), Pakete (`.rpm`, `.deb`) und Dokumente werden nicht ausgeführt.
- **Wo es läuft:** auf Fedora ohne weitere Einstellung. Ubuntu lässt solche Räume seit 24.04 nur root bauen; dort sagt SysNet, dass das System es nicht erlaubt, und führt nichts aus.
- **Unter Windows** kann SysNet die Datei in der **Windows-Sandbox** öffnen, einem Wegwerf-Windows ohne Netz. SysNet kann nicht hineinsehen; du siehst selbst zu. Nötig ist eine Pro-Ausgabe mit eingeschalteter Funktion, und dieser Teil wurde noch nicht auf einem echten Rechner erprobt.
- **Wie es getestet wird:** Bei jeder Änderung laufen in der Sandbox Programme, die sich wie Reverse Shell, Hintertür, Erpressersoftware, Passwortdieb und Miner verhalten, und ein weiteres versucht auszubrechen. Das geschieht auf Ubuntu und auf einem echten Fedora mit SELinux ([Test](tests/test_box.py)).

</details>

## Alarme: Zeichen eines Einbruchs

![Alarme](assets/alarms.de.png)

**Was ist das?** SysNet vergleicht, was auf dem Computer geschieht, mit den Spuren von Angreifern, im Fachjargon IoC (Indicators of Compromise), und warnt dich.

**Wofür ist das gut?** Um von einem Einbruch zu erfahren, während er geschieht, und nicht Wochen später.

**So benutzt du es.** Es läuft von selbst. Menü → **Alarme**. Ein roter oder gelber Punkt am Menüknopf heißt, dass es etwas Neues gibt. Wähle eine Zeile, um zu lesen, was sie bedeutet, was es außer einem Angriff sein könnte und welches Programm es gestartet hat. **Kenne ich** lässt dasselbe künftig schweigen. **Adresse blockieren** kappt die Verbindung (Linux).

| Es warnt vor | Beispiele |
|---|---|
| Ferngesteuerter Shell | Eine Kommandozeile, die an einer Netzwerkverbindung hängt (Reverse Shell) |
| Befehlen von Eindringlingen | `/etc/shadow` lesen, SUID-Programme suchen, `curl … \| sh`, verschleiertes PowerShell, Firewall oder Defender abschalten, Protokolle oder Wiederherstellungspunkte löschen, mimikatz, linpeas, nmap im Hintergrund |
| Jemandem, der sich umsieht | `whoami`, `uname`, `ps`, `ip a`, `/etc/passwd` und Ähnliches, mehrere innerhalb von Minuten und nicht von dir getippt |
| Verbindungen | Bekannte Steuerserver (C2), Ports wie 4444, 1337 und 31337, Mining-Pools, ein Programm in `/tmp`, das online geht, Kontakt wie ein Uhrwerk (Beaconing), über 1 GB pro Stunde an eine Adresse, wenn das nicht üblich ist |
| Offenen Türen | Ein Programm, das an solch einem Port auf andere wartet |
| Gefälschten Programmen | Ein Programm, das sich `svchost` oder `kworker` nennt, aber woanders liegt, oder dessen Datei gelöscht wurde |
| Passwortdieben | Ein Programm, das dort nichts zu suchen hat, öffnet gespeicherte Browser-Passwörter, SSH-Schlüssel oder `/etc/shadow` (Linux mit vollständiger Ansicht) |
| Der Maschine | Prozessor 5 Minuten bei 90 %, ein Programm mit weit mehr Speicher als sonst, Speicher fast voll, 90 °C und mehr |

**Dein eigenes Terminal wird nur notiert, nicht gemeldet.** So kannst du mit nmap oder Metasploit üben. Willst du auch davon hören, kreuz **Auch bei meinem eigenen Terminal warnen** an.

<details><summary><b>Wie weit kann ich dem trauen?</b></summary>

- **Kein Alarm ist kein Beweis.** Die Regeln kennen verbreitete Werkzeuge und Gewohnheiten. Wer eigene Werkzeuge schreibt und SysNet kennt, kann ihnen ausweichen.
- **Ein Alarm ist auch kein Beweis.** Installer, Backups und Administratoren tun manches davon ebenfalls. Darum nennt jeder Alarm die harmlose Erklärung.
- **Unter Linux mit vollständiger Ansicht** meldet der Kernel SysNet jedes gestartete Programm; selbst ein Befehl von einer Tausendstelsekunde fällt auf. Ohne sie und unter Windows schaut SysNet einmal pro Sekunde und verpasst sehr kurze.
- **Was gespeichert wird:** nur Befehle, die zu einer Regel passen, mit geschwärzten Passwörtern. Alle anderen werden sofort vergessen.
- Die Liste der Steuerserver kommt einmal am Tag von [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) und wird auf deinem Computer verglichen.

</details>

## Zugriffe: welches Programm wonach greift

![Zugriffe](assets/access.de.png)

**Was ist das?** Eine Zeile pro Programm: wie viele Ziele im Internet und wie viele Daten, Kamera, Mikrofon, Standort (Windows), Dateien mit Passwörtern und Schlüsseln, und ob es von selbst startet. Darunter der Verlauf des gewählten Programms.

**Wofür ist das gut?** „Warum liest dieses Programm meine Browser-Passwörter?“

**So benutzt du es.** **Zugriff auf Geheimes**. Ungewöhnliches steht oben. SysNet achtet auf Browser-Passwörter und -Anmeldungen, SSH- und GPG-Schlüssel, Passwortspeicher, Zugänge zu Cloud und Git, Krypto-Wallets und `/etc/shadow`. Es sieht, dass eine Datei geöffnet wurde, nie, was darin steht. Unter Linux mit vollständiger Ansicht; Windows verrät normalen Benutzern nicht, wer eine Datei öffnet.

## Ereignisprotokoll

![Ereignisprotokoll](assets/events.de.png)

**Was ist das?** Das Tagebuch des Systems, wie die Windows-Ereignisanzeige, nur lesbar: das Journal von systemd unter Linux, das Ereignisprotokoll unter Windows.

**Wofür ist das gut?** Um herauszufinden, warum etwas nicht funktioniert, und um falsche Passwörter, neue Benutzer, neue Dienste, gelöschte Protokolle oder Funde von Microsoft Defender zu sehen.

**So benutzt du es.** **Ereignisprotokoll**. Wähle Sicherheit, Fehler, Warnungen oder alles und den Zeitraum. Rund 30 Arten von Einträgen werden in einfachen Worten erklärt; gelbe können die Spur eines Angriffs sein. **Als Datei speichern** schreibt eine CSV. Unter Windows braucht das Protokoll „Security“ einen Administrator. Links wählst du wie in der Ereignisanzeige einen Teil des Protokolls: Sicherheit, Kernel, Dienste, Updates, Netzwerk, Fernzugriff und mehr. **Alarm, wenn das passiert…** macht aus dem gewählten Eintrag eine Regel.

## Eigene Alarmregeln

![Eigene Regeln](assets/rules.de.png)

**Was ist das?** Dein eigenes „Wenn das passiert, sag mir Bescheid“. Zwei Regeln sind von Anfang an da: Ein neuer Benutzer wurde angelegt, und jemand wurde Administrator.

**Wofür ist das gut?** Um zu erfahren, was dir wichtig ist, und nicht nur, was SysNet kennt.

**So benutzt du es.** **Meine Regeln** → **Neue Regel…** oder **Fertige Regeln…**. Wähle das Ereignis, sag, was darin vorkommen soll und wie ernst es ist. `*` steht für alles, `|` für „oder“.

| Ereignis | Beispiel |
|---|---|
| Neuer Benutzer, neuer Administrator | auch solche, die kamen, während SysNet aus war |
| Falsches Passwort | 3-mal in 5 Minuten |
| Eintrag im Systemprotokoll | `sshd*Accepted*` |
| Befehl, Programm | `nmap *\|hydra *` |
| Verbindung | `* RU` für jede Verbindung nach Russland |
| Neuer offener Port, Autostart, USB-Gerät, Zugriff auf Passwörter | |
| Prozessor, Speicher, Temperatur, Platte | 10 Minuten lang über 95 % |
| Datei oder Ordner | `/etc/ssh` oder deine Website: neu, geändert, gelöscht |

**Was dann passiert** kann mehr sein als eine Meldung: das Programm stoppen, seine Datei wegsperren oder die Adresse einen Tag sperren. Dafür muss **SysNet darf selbst eingreifen** an sein; das Sperren fragt außerdem nach deinem Passwort. Probiere eine Regel zuerst mit **Nur melden**.

## Updates

![Updates](assets/updates.de.png)

**Was ist das?** Eine Liste der Updates, die für das System, für Programme und für SysNet selbst warten.

**Wofür ist das gut?** Die meisten Angriffe nutzen Lücken, die ein Update längst geschlossen hat.

**So benutzt du es.** **Updates**. SysNet schaut einmal am Tag nach und meldet sich, wenn Sicherheitsupdates warten. **Alle installieren** oder **Nur Sicherheit** (Fedora) fragt nach deinem Passwort und startet `dnf` oder `apt`; es läuft weiter, auch wenn du SysNet schließt. Unter Windows installiert es Programme mit `winget`; für Windows selbst öffnet es Windows Update. Ohne deinen Klick wird nichts installiert. Ein neues SysNet wird nur gemeldet, mit Link zur Download-Seite.

## Härtung

![Härtung](assets/hardening.de.png)

**Was ist das?** Eine Liste von Einstellungen, die Türen schließen, die normalerweise offen stehen: rund 20 unter Linux und 18 unter Windows, mit eigener Bewertung.

**Wofür ist das gut?** Um einen Angriff zu erschweren, bevor es einen gibt.

**So benutzt du es.** **Härten**. Jeder Punkt sagt, wofür er gut ist und was danach nicht mehr gehen könnte. Hake ihn an und drücke **Anwenden**. Ohne Haken kommt der alte Stand zurück. Was deine Entscheidung braucht, etwa SSH ohne Passwörter, gibt es als Befehl zum Kopieren.

- **Linux:** Geheimnisse des Kernels, eBPF, Lesen fremden Speichers, Tricks mit Links, umgeleiteter Verkehr, Rechte deines persönlichen Ordners und deiner Schlüssel, SSH, automatische Updates, unnötige Dienste, Fehler des Prozessors, automatische Anmeldung, DNS, USBGuard.
- **Windows:** Benutzerkontensteuerung, SMB 1, Remotedesktop, Autorun, LLMNR, Schutz gespeicherter Passwörter, Speicherintegrität, PowerShell-Protokoll, Firewall, SmartScreen, Dateiendungen. Windows fragt vor jeder Änderung für den ganzen Computer.

## Backup: Systemabbild, Dateien, Drive, Server, USB

![Backup](assets/backup.de.png)

**Was ist das?** Ein Backup, das von selbst läuft, sobald du einen Plan angelegt hast. In **Sicherheit** siehst du ganz oben, ob es aktiv ist.

**Wozu?** Gegen eine defekte Platte, einen gestohlenen Laptop, Erpressungstrojaner und den eigenen falschen Klick.

**So geht es.** Menü → **Dateien sichern** → **Neuer Plan**. Der Haken vor einem Plan schaltet ihn ein und aus.

![Backup-Plan](assets/backup-plan.de.png)

| Was | Was du bekommst |
|---|---|
| **1. Abbild des ganzen Systems** | Linux: eine ISO, die von einem USB-Stick startet und alles zurückbringt, auch auf einer leeren Platte. Die erste beginnt, sobald du den Plan speicherst. Windows: das Systemabbild von Windows selbst. |
| **2. Alle meine Dateien** | dein persönlicher Ordner, ohne Zwischenspeicher und Papierkorb |
| **3. Ausgewählte Ordner** | nur was du hinzufügst |

| Wie | Gut für |
|---|---|
| **Schlau** | die beste Wahl für Dateien: Nur Änderungen werden übertragen, alte Versionen bleiben ([restic](https://restic.net)) |
| **Jedes Mal eine Datei** | ein ZIP oder ein verschlüsseltes Archiv (`.tar.gz.gpg`, Linux) |
| **Einfache Kopie, wie Synchronisieren** | gewöhnliche Dateien auf einer USB-Platte; geänderte und gelöschte wandern in den Ordner `older` |

| Wohin | Gut zu wissen |
|---|---|
| **Nur auf diesem Computer** | für das Systemabbild unter Linux: immer das neueste. SysNet zeigt dann einen gelben Hinweis und erinnert alle zwei Wochen, bis es eine Kopie außerhalb gibt. |
| **USB-Platte** | SysNet erkennt die Platte wieder. Fehlt sie, wenn es Zeit ist, bittet es dich, sie anzustecken, und startet dann von selbst. |
| **Server über SSH** | mit deinem SSH-Schlüssel, ohne Passwort. **Verbindung testen** zeigt den Fingerabdruck des Servers und fragt dich einmal. |
| **Google Drive** | du erlaubst es im Browser. SysNet sieht dort nur die Dateien, die es selbst angelegt hat. |
| **Proton Drive** | mit dem [Programm von Proton selbst](https://developer.proton.me/drive-cli), das SysNet nach einer Frage holt. Du meldest dich im Browser an. Proton verschlüsselt auf deinem Computer und kann die Dateien nicht lesen. |
| **Anderer Ordner** | ein Netzlaufwerk, eine zweite Platte |

- **Wie oft:** laufend (alle 15 Minuten), täglich, wöchentlich oder monatlich, auf Wunsch zu einer festen Stunde, oder nur von Hand. Das Systemabbild entsteht gegen 12:30. Ist der Computer dann aus, folgt das Backup, sobald er läuft.
- **Behalten:** anfangs 7 tägliche, 4 wöchentliche und 3 monatliche Backups. Oder **drei Kopien**: die neueste, eine bis zu einer Woche alte und eine bis zu fünf Wochen alte; nach der Anlaufzeit ist die älteste immer mindestens eine Woche alt. **Höchstens** setzt eine Grenze in GB, die ältesten gehen zuerst.
- **Wie viel Platz?** Mit **Schlau** brauchen zehn Versionen kaum mehr als eine, weil nur Änderungen gespeichert werden. Mit **Jedes Mal eine Datei** zählt jede Kopie voll.
- **Verschlüsselung** ist deine Wahl. Sie passiert auf deinem Computer, bevor etwas ihn verlässt. Schreib das Passwort auf und bewahre es woanders auf: **Ohne es bringt niemand die Dateien zurück.**
- **Dateien zurückholen:** Reiter **Zurückholen**, Tag und Ordner wählen. Nie wird etwas überschrieben.

<details><summary><b>Das ganze System von der ISO zurückholen (Linux)</b></summary>

1. Schreib die ISO auf einen USB-Stick, zum Beispiel mit Fedora Media Writer → **Select .iso file**. Alles auf dem Stick wird gelöscht.
2. Starte den Computer vom Stick und wähle den ersten Eintrag, **Relax-and-Recover (BIOS or UEFI without Secure Boot)**, oder den zweiten, wenn Secure Boot an ist. Wählst du nichts, startet der Computer wie sonst.
3. Melde dich als `root` an, ein Passwort wird nicht verlangt. Tippe `rear recover`. **Das löscht die Platte des Computers** und bringt dann das System zurück.
4. Tippe `reboot` und zieh den Stick ab.

Die ISO entsteht mit [Relax-and-Recover](https://relax-and-recover.org). Bei jeder Änderung an diesem Teil geht GitHub den ganzen Weg: Ein echtes Fedora erstellt sein Abbild, das Abbild startet auf einer leeren Platte, und die Kopie muss mit denselben Dateien und Paketen laufen ([Test](tests/image_vm.py)). Eine verschlüsselte Platte fragt dich unterwegs nach einer neuen Passphrase. Deine eigene Hardware ist etwas anderes: Probiere wenigstens einmal, ob der Computer vom Stick startet.

Ohne Verschlüsselung enthält die ISO alles, was das System weiß, auch Passwort-Hashes und gespeicherte WLANs. Bewahre sie auf wie deinen Hausschlüssel. Mit Verschlüsselung ist es eine `.iso.gpg`; entschlüssle sie zuerst auf einem anderen Computer: `gpg -d -o system.iso DATEI.iso.gpg`.

</details>

<details><summary><b>Dateien ohne SysNet zurückholen</b></summary>

- **Schlau:** `restic -r ORDNER snapshots`, dann `restic -r ORDNER restore latest --target zurueck`. Ein Plan ohne Verschlüsselung hat das Passwort `sysnet`, weil restic immer eines will.
- **Verschlüsseltes Archiv:** `gpg -d DATEI.tar.gz.gpg | tar xz`
- **ZIP und einfache Kopie:** öffnen wie jede andere Datei.

</details>

<details><summary><b>Erpressungstrojaner, Google Drive und andere Fallen</b></summary>

- Eine Platte, die immer angesteckt ist, kann ein Erpressungstrojaner mit verschlüsseln. Lege einen zweiten Plan für eine Platte an, die du einmal pro Woche ansteckst.
- Schlägt die Falle von SysNet an, halten alle Backups an, bis du sie wieder erlaubst, damit gute Kopien nicht ersetzt werden.
- **Schadsoftware, die erst nach Wochen auffällt:** Geh zu einer Kopie von vorher zurück. Hol das System aus diesem Abbild und deine Dokumente von diesem Tag; Programme, denen du nicht traust, hol nicht zurück. Je älter deine älteste Kopie, desto besser: mindestens einen Monat behalten.
- **Eine verschlüsselte Platte verschlüsselt das Backup nicht.** Sie schützt den ausgeschalteten Computer. Was von ihr kopiert wird, ist wieder lesbar; schalte deshalb **Verschlüsseln** ein für Google Drive, einen Server und eine USB-Platte, die das Haus verlässt. Proton Drive ist die Ausnahme, es verschlüsselt selbst.
- **Wenig Platz auf dem Computer?** Lege zwei Pläne an: das Abbild ohne deine persönlichen Dateien, und **Alle meine Dateien** mit **Schlau** auf eine USB-Platte. Der zweite braucht hier kaum Platz und überträgt nach dem ersten Mal nur Änderungen.
- Abbilder sind groß. Kostenlose Konten sind oft zu klein dafür; am einfachsten ist eine USB-Platte mit exFAT oder ext4, denn FAT32 nimmt keine Datei über 4 GB.
- Google Drive wird mit [rclone](https://rclone.org/drive/) erreicht. Ohne eigene ID teilst du dir die von rclone, die Google ab April 2027 stark bremst. Eine eigene ist kostenlos und wird auf [rclone.org](https://rclone.org/drive/#making-your-own-client-id) erklärt.
- Backups über das Internet warten bei einer getakteten Verbindung, und alle warten, solange der Akku unter 40 % ist.
- Einmal im Monat wird ein kleiner Teil eines schlauen Backups wieder gelesen und geprüft.

</details>

## Zurück in der Zeit: gestern, letzte Woche, letzter Monat

![Zurück zu gestern](assets/snapshots.de.png)

**Was ist das?** Eine Zeitmaschine für das System. Einmal am Tag merkt sich SysNet seinen Zustand; mit btrfs dauert das eine Sekunde.

**Wozu?** Ein Update, ein Treiber oder ein falscher Download hat etwas zerstört, oder es wurde Schadsoftware gefunden, die sich vor Tagen eingenistet hat.

**So geht es.** Menü → **Zurück zu gestern** → **Einschalten**. Wenn du es brauchst: Tag wählen, **Zu diesem Tag zurück**, neu starten. Das dauert so lange wie ein Neustart.

| | |
|---|---|
| **Geht zurück** | Programme, Updates, Treiber, Einstellungen und Passwörter des Systems und alles unter `/var`, etwa Datenbanken und virtuelle Maschinen |
| **Bleibt** | deine persönlichen Dateien in `/home` und die Abbilder, die SysNet gemacht hat |
| **Wird behalten** | 7 Tage, 4 Wochen und 3 Monate, dazu die letzten 3 Stände vor einem Update, das mit SysNet installiert wurde. Was du von Hand merkst, bleibt, bis du es löschst. |

- **Anders überlegt?** Auch das System, das du verlässt, wird aufgehoben (**vor dem Zurückgehen**). Wähle es, um wiederzukommen.
- **Das System startet gar nicht?** Drücke beim Start Esc oder halte Umschalt gedrückt. Im Menü stehen Einträge wie **SysNet: system of 2027-01-02 12:00**. Ist dieser Tag in Ordnung, öffne SysNet und geh endgültig zu ihm zurück.
- **Platz:** anfangs keiner, dann nur, was sich ändert. Unter 20 GB freiem Platz (bei kleinen Platten ein Zehntel) gehen die ältesten Stände von selbst.

<details><summary><b>Was es nicht kann</b></summary>

- **Es ist kein Backup.** Alles liegt auf derselben Platte. Geht sie kaputt oder löscht es ein Angreifer mit Root-Rechten, ist es weg. Behalte deine Backups.
- **Schadsoftware kann auch in `/home` sitzen,** etwa im Autostart deines Desktops. Das Zurückgehen ändert daran nichts. Sieh danach in der **Was von selbst startet** nach, und hol im Zweifel deine Dateien von vor diesem Tag aus dem Backup.
- **Braucht btrfs mit Volumes,** so wie Fedora es einrichtet. Systeme mit Snapper (openSUSE) haben schon etwas Ähnliches und werden nicht angefasst.
- **So wird es getestet:** Auf GitHub bekommt ein echtes Fedora einen neuen Kernel, verliert den alten, wird absichtlich zerstört, geht zurück und muss laufen wie vorher, auch über das Startmenü ([Test](tests/snap_vm.py)).

</details>

---

# System

Menü → **Prozesse** oder Klick auf die Zeile **Sys**.

## Prozesse und Live-Ansicht

![Systemfenster](assets/system.de.png)

**Was ist das?** Ein Task-Manager im Stil von btop: jeder Kern mit Temperatur, Speicher, Laufwerk, Akku und alle Programme.

**Wofür ist das gut?** Um herauszufinden, warum der Lüfter laut ist, und um ein hängendes Programm zu beenden.

**So benutzt du es.** Suchen, per Spaltenklick sortieren, nach Programm gruppieren. Ein Doppelklick zeigt, was es ist, ein Rechtsklick sperrt ihm das Internet. **Prozess beenden** fragt höflich, **Sofort beenden** wartet nicht. Was der Rechner zum Laufen braucht, beendet SysNet nicht.

<details><summary><b>Akku und Lastdurchschnitt</b></summary>

- **Zustand** ist, wie viel Prozent der ursprünglichen Ladung der Akku noch fasst. Ab 80 % gut, unter 60 % verschlissen. Meldet ein Akku nach vielen Zyklen noch Neuzustand, glaubt SysNet das nicht und schreibt **Zustand unklar**. Nutze ihn bei laufendem SysNet einmal von voll bis unter 20 %: Es misst die gelieferte Energie und zeigt den echten Zustand.
- **Der Lastdurchschnitt** sagt, wie viele Aufgaben in den letzten 1, 5 und 15 Minuten gleichzeitig laufen wollten. Unter der Zahl der Kerne ist alles gut.

</details>

## Die letzte Minute: Was bremst den Computer?

![Live-Diagramme](assets/live.de.png)

**Was ist das?** Vier Diagramme der letzten 60 Sekunden: Prozessor, Laufwerk, Netzwerk und Speicher, jeweils mit den Programmen, die am meisten brauchen. Es zeigt, was der Windows-Ressourcenmonitor zeigt, und sagt dazu, was es bedeutet.

**Wofür ist das gut?** „Warum ist er gerade langsam?“ Die Zeile ganz oben antwortet in einem Satz, zum Beispiel dass das Laufwerk nicht hinterherkommt, und nennt das Programm.

**So benutzt du es.** Der Reiter **Live**. Die lila Linie ist das Tempo des Prozessors in Prozent seines Maximums. Blau ist Lesen und Download, Orange Schreiben und Upload.

| Wort | Bedeutung | Genauer hinsehen, wenn |
|---|---|---|
| Laufwerk ausgelastet | Wie viel der Zeit das Laufwerk zu tun hatte | Es bleibt über 90 %: Programme warten |
| Harte Seitenfehler | Etwas war nicht im Speicher und musste vom Laufwerk kommen | Es sind Hunderte pro Sekunde und der Speicher ist über 80 % voll: mehr RAM oder weniger Programme |
| Deiner Leitung | Verkehr im Vergleich zum Vertrag oder zum üblichen Speedtest | Es bleibt nahe 100 %: Alles andere im Netz wird langsam |

Die Prozessliste hat auch die Spalten **Lesen** und **Schreiben**. Unter Linux sind sie nur bei deinen eigenen Programmen gefüllt; was das System tut, erscheint als „System und andere“. Unter Windows zählen Netzwerk und andere Geräte mit.

## Wer benutzt diese Datei?

![Dateisuche](assets/files.de.png)

**Was ist das?** Eine Suche nach den Programmen, die eine Datei oder einen Ordner offen haben.

**Wofür ist das gut?** „Die Datei wird verwendet“, oder der USB-Stick lässt sich nicht entfernen: Hier siehst du, von wem.

**So benutzt du es.** Der Reiter **Dateisuche**. Wähl eine Datei oder einen Ordner, oder gib unter Linux einen Teil des Namens ein. Schließ das Programm normal; klappt das nicht, beende es hier. Programme anderer Benutzer bleiben verborgen, und die Seite sagt, wie viele es sind.

## Temperatur, CPU, RAM und Lüfter im Verlauf

![Temperaturbericht](assets/heat.de.png)

**Was ist das?** Vier Diagramme für 24 Stunden, Woche, Monat oder Jahr, jeweils mit Durchschnitt, Höchstwert und der Zeit in jedem Bereich.

**Wofür ist das gut?** Für die Frage „Was hat ihn gestern um 15 Uhr erhitzt?“. **Klick auf einen beliebigen Punkt**, und rechts stehen die Programme, die in diesem Moment gearbeitet haben. Ohne Klick siehst du die der ganzen Zeit.

![CPU-Auslastung](assets/cpu.de.png)

- **Heiß und beschäftigt** spricht für ein Programm. **Heiß im Leerlauf** spricht für Staub oder einen verdeckten Lüfter.
- **RAM** oft über 90 %: Der Rechner muss auslagern und wird langsam.

![Arbeitsspeicher](assets/memory.de.png)

- **Lüfter:** SysNet zeigt die Drehzahl und steuert sie nie. Ist der Prozessor heiß und der Lüfter steht, sagt es das. Manche Laptops verraten die Drehzahl nicht.

![Lüfter](assets/fan.de.png)

**Bericht kopieren** liefert einen Text, **Bericht speichern…** eine CSV- oder JSON-Datei mit allen vier Werten und den Programmen mit der meisten Last. Gemessen wird nur, solange SysNet läuft. Unter Windows sind Temperatur und Lüfter nicht lesbar.

**Temperaturalarm:** Eine Meldung nennt das Programm mit der meisten Last, wenn der Prozessor 15 Sekunden lang 90 °C oder mehr hat oder 10 Minuten lang im Schnitt 80 °C oder mehr. Ändern: **Einstellungen** → **Temperaturalarm**.

## Energie: Prozessorgrenze und Akkuschutz

![Prozessorgrenze und Akkuschutz](assets/limit.de.png)

### Prozessorgrenze

**Was ist das?** Das höchste Tempo, das der Prozessor nutzen darf, in Prozent seiner vollen Geschwindigkeit.

**Wofür ist das gut?** Weniger Hitze, ein leiserer Lüfter und mehr Akkulaufzeit, denn die höchsten Geschwindigkeiten kosten am meisten Strom. Surfen, Videos und Schreiben fühlen sich fast gleich an; Spiele und Videoexport dauern länger.

**So benutzt du es.** Wähl den Wert mit **−**, **+**, dem Schieber oder einem Knopf und klick auf **Anwenden**. Für einen heißen Laptop sind 70 % ein guter Anfang. **Grenze aufheben** führt zurück zu 100 %.

**Automatisch** nutzt im Akkubetrieb eine andere Grenze als am Netz. Unter Linux kommt bei 90 °C eine dritte dazu und endet, wenn der Prozessor auf 75 °C abgekühlt ist.

**Sie bleibt**, auch nach einem Neustart und bei geschlossenem Panel. Unter Linux mit Intel-Prozessor tut sie dasselbe wie `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct`; der Befehl allein ist nach einem Neustart weg. Unter Windows ändert sie den „Maximalen Leistungszustand des Prozessors“ im aktiven Energiesparplan.

### Akkuschutz

**Was ist das?** Das Laden endet bei 60, 70, 80 oder 90 %.

**Wofür ist das gut?** Ein Lithiumakku altert am schnellsten, wenn er ständig voll und warm ist. Hängt dein Laptop meist am Netz, sind 80 % ein guter Wert. Wähl vor einer langen Reise **Voll laden**.

**So benutzt du es.** Auf derselben Seite. Der Laptop muss es unterstützen, wie viele ThinkPads und ASUS-Modelle; sonst sagt es die Seite. Unter Windows kann das nur das Programm des Herstellers.

## Laufwerke

![Laufwerke](assets/disks.de.png)

**Was ist das?** Was die Laufwerke über ihren eigenen Zustand sagen (SMART) und wann sie voll sind.

**Wofür ist das gut?** Um ein Backup zu machen, bevor ein Laufwerk ausfällt. Meldet eines seinen Ausfall, bekommst du Bescheid.

**So benutzt du es.** Der Reiter **Laufwerke**. Nach 5 Tagen Aufzeichnung schätzt SysNet, wann ein Laufwerk voll ist. Es kann auch ohne Warnung ausfallen, ein Backup brauchst du also in jedem Fall.

## Start

![Start des Computers](assets/start.de.png)

**Was ist das?** Wie lange der letzte Start dauerte, welcher Dienst wie lange brauchte und welche Programme mit der Anmeldung starten.

**Wofür ist das gut?** Um zu finden, was den Start bremst, und wegzulassen, was du nicht brauchst.

**So benutzt du es.** Wähl einen Dienst und klick auf **Nicht mehr starten**. SysNet bietet das nur für 13 bekannte Dienste an, die niemand zum Arbeiten, Anmelden oder Surfen braucht, und erklärt jeden. Alles lässt sich dort wieder einschalten. Unter Windows siehst du nur die Programme bei der Anmeldung.

---

## Wochenübersicht

![Wochenübersicht](assets/week.de.png)

**Was ist das?** Deine Woche auf einer Seite: Temperatur, Auslastung, Daten, neue Programme, Ereignisse und Sicherheitspunkte, oben das, was einen Blick wert ist.

**So benutzt du es.** Menü → **Wochenübersicht**. Einmal pro Woche kommt eine Meldung, dass sie fertig ist. Kopier sie oder speichere sie als Webseite, die nichts aus dem Internet lädt.

## Eine KI als Analyst verbinden

![KI als Sicherheitsanalyst](assets/ai.de.png)

**Was ist das?** Eine Verbindung zu Claude oder ChatGPT mit deinem eigenen API-Schlüssel. **Anfangs ausgeschaltet.**

**Wofür ist das gut?** Jemand erklärt in einfachen Worten, was verdächtig ist, warum und was zu tun ist, und behebt es nach deiner Zustimmung.

**So benutzt du es.**

1. Klick auf den Roboter, wähl Claude oder ChatGPT und klick auf **Schlüssel holen**. Die API wird getrennt von einem Abo abgerechnet.
2. Füg den Schlüssel ein. Er kommt in deinen Schlüsselbund, falls vorhanden, sonst in eine Datei, die nur du lesen kannst.
3. Lies mit **Zeigen, was gesendet wird** genau, was deinen Rechner verlassen würde. Dann **Jetzt alles untersuchen**.
4. Wenn du magst, setz den Haken bei **Automatisch untersuchen und mich warnen** und wähle, wie oft: von jeder Stunde bis einmal am Tag. Das Fenster zeigt, was das ungefähr im Monat kostet.

Du bekommst jedes Problem mit Schwere, Sicherheit der Einschätzung, Ursache, Belegen, ATT&CK-Technik und Schritten. Darunter kann die KI Änderungen vorschlagen, etwa eine Adresse zu sperren oder die Firewall einzuschalten. **Nichts geschieht, bis du eine Änderung ankreuzt und auf Ausgewählte anwenden klickst.** SysNet nimmt nur wenige Arten von Änderungen an und führt nie Befehle aus, die die KI schreibt.

Ganz oben stehen eine **Note** von 0 bis 100 mit Begründung, die Antwort auf die Frage **Angriff?** und **Vorschläge**, was Sicherheit, Tempo und Stabilität verbessert. Dafür liest sie Alarme, Ereignisprotokoll, Zugriffe, Laufwerke, Ports und Updates. Jeder Teil hat einen Haken; du entscheidest, was sie sehen darf.

- **Was deinen Rechner verlässt:** Verbindungen, Programme, Autostarts und Berichte der letzten Woche, also auch, welche Websites du genutzt hast. Mit den Haken außerdem Alarme mit ihren Befehlen, Namen geöffneter Passwortdateien, USB-Geräte, Nutzung von Kamera und Mikrofon, Anmeldungen und Einträge des Ereignisprotokolls. Passwörter in Befehlen, deine eigene IP, WLAN-Name, Benutzer- und Computername werden geschwärzt, Dateiinhalte nie gesendet. Hast du eine KI vor Version 4 verbunden, fragt SysNet dich zuerst.
- **Was es kostet:** mit dem kleinen Modell von Claude unter einem Cent pro Untersuchung, also rund 5 Dollar im Monat, wenn der Computer Tag und Nacht läuft und stündlich prüft. Größere Modelle kosten das 20- bis 40-Fache.
- **Was es nicht kann:** Es sieht keine Paketinhalte und kann sich in beide Richtungen irren.

## Alle Meldungen

| Wann | Schalter |
|---|---|
| Das VPN ist länger als 8 Sekunden ausgefallen, und wenn es wieder da ist | **Einstellungen** → **Melden, wenn das VPN abbricht** |
| Verbindung zu einer gefährlichen Adresse | **Einstellungen** → **Vor riskanten Adressen warnen** |
| Ein Programm geht zum ersten Mal online | **Einstellungen** → **Neue Programme melden** |
| Ein neues Gerät im Heimnetz | **Geräte in meinem Netz** |
| Das Internet ist langsamer als sonst | **Einstellungen** → **Automatischer Test** |
| Der Prozessor ist zu heiß | **Einstellungen** → **Temperaturalarm** |
| Neuer oder geänderter Autostart, Kamera oder Mikrofon zum ersten Mal, neues USB-Gerät, viele falsche Passwörter, ausfallendes Laufwerk, Wochenübersicht | **Einstellungen** → **Mitteilungen** |
| Zeichen eines Einbruchs, seltsames Programm öffnet Passwortdateien, ungewöhnliche Speichernutzung, wartende Sicherheitsupdates | **Einstellungen** → **Mitteilungen** |
| Schadsoftware oder verdächtige Datei, sauberer Download, fertiger Scan, eigene Regeln | **Einstellungen** → **Mitteilungen** |
| Ein Backup ist fehlgeschlagen, wartet auf seine Platte oder braucht deinen Klick | **Einstellungen** → **Mitteilungen** |
| Der Prozessor ist 5 Minuten lang ausgelastet | **Einstellungen** → **Prozessoralarm** |
| Die KI hat etwas gefunden (nur wenn verbunden) | Im KI-Fenster |

## Linux und Windows im Vergleich

| | Linux | Windows |
|---|---|---|
| Verbindungen, Verlauf, Beaconing, Risikowert | ✓ | ✓, ohne Datenmengen |
| VPN-Licht, DNS-Test, Speedtest | ✓ | ✓ |
| Internet beschleunigen | ✓, bis zu 7 Einstellungen | ✓, 2 Einstellungen |
| Live-Diagramme, Laufwerksnutzung, Dateisuche | ✓ | ✓, Dateisuche nur mit Pfad |
| Offene Ports und Schließen | ✓ | ✓ |
| Latenz und Verlust jeder Verbindung | ✓ | – |
| Vollständige Ansicht, Blockieren, Kill-Switch, Verkehrsbericht | ✓ | – |
| Browser-Protokoll | ✓ | ✓, von Hand aufgezeichnet |
| Sicherheitspunkte, neue Programme, Heimnetz | ✓ | ✓, weniger Prüfungen |
| Autostarts, Kamera und Mikrofon, USB | ✓ | ✓ |
| Anmeldungen | ✓ | – |
| Alarme bei Zeichen eines Einbruchs | ✓ | ✓, schaut einmal pro Sekunde |
| Wer Passwortdateien öffnet | ✓, mit vollständiger Ansicht | – |
| Ereignisprotokoll | ✓ | ✓, „Security“ nur als Administrator |
| Updates installieren | ✓ Fedora, Ubuntu, Debian, Flatpak | ✓ Programme; Windows selbst in seinen Einstellungen |
| Virenschutz | ✓ mit ClamAV | ✓ mit Defender oder dem installierten Virenschutz |
| Sandbox | ✓ von selbst, berichtet, was das Programm tat | öffnet die Windows-Sandbox, du siehst zu |
| Eigene Regeln | ✓ | ✓; das Protokoll „Security“ nur als Administrator |
| Härtung | ✓ | ✓ |
| Backup von Dateien | ✓ | ✓, verschlüsselt mit **Schlau** |
| Abbild des ganzen Systems | ✓ eine startfähige ISO, mit Fedora getestet | das Systemabbild von Windows selbst, von dir gestartet |
| Zurück zum System eines früheren Tages | ✓ mit btrfs, wie Fedora es einrichtet | öffnet die Systemwiederherstellung |
| Prozesse, CPU und RAM im Verlauf, Laufwerke | ✓ | ✓ |
| Temperatur und Lüfter | ✓, wenn der Rechner sie verrät | – |
| Prozessorgrenze | ✓ | ✓ |
| Akkuschutz | ✓, wenn der Laptop ihn unterstützt | – |
| Start | ✓ | Programme bei der Anmeldung |
| Wochenübersicht, KI | ✓ | ✓ |

## Was dein Passwort braucht, und warum

Das Fenster läuft mit deinen Rechten. Unter Linux fragt es nur dann nach dem Passwort, wenn sich am System etwas ändern muss:

| Was | Was dann geschieht |
|---|---|
| Vollständige Ansicht | Der Dienst `sysnet-view` sagt deinem Benutzer, welchem Programm eine Verbindung gehört, welche Befehle nach einem Eindringling aussehen und welches Programm Dateien mit Passwörtern öffnet. |
| Blockieren, Kill-Switch, geschlossene Ports | Eigene Tabellen in der Firewall, eigene Zeilen in `/etc/hosts` |
| Prozessorgrenze, Akkuschutz | Eine Zahl in `/sys`, nach jedem Start neu gesetzt |
| Internet beschleunigen | Einige Einstellungen des Kernels und von NetworkManager; die alten Werte werden notiert und kommen zurück |
| Automatische Grenze | Der Dienst `sysnet-power`, ohne Netzzugang |
| Einen Dienst nicht mehr starten | Dasselbe wie `systemctl disable` für einen von 13 bekannten Diensten |
| Einen Prozess des Systems beenden | Genau dieser eine Prozess |
| Updates installieren | `dnf upgrade` oder `apt-get upgrade`, sonst nichts |
| ClamAV installieren | Die Pakete `clamav` und `clamav-freshclam` deiner Distribution und der Dienst, der die Signaturen erneuert |
| Programme der Sandbox installieren | Die Pakete `bubblewrap`, `strace`, `iproute` und `nftables`. Die Sandbox selbst arbeitet ohne Root-Rechte |
| Härtung | Rund 20 Einstellungen des Kernels, nach jedem Start neu gesetzt; die alten Werte werden notiert und kommen zurück |
| Programme für Backups installieren | Die Pakete `restic`, `rclone` und `gnupg`; für das Systemabbild `rear` und die Werkzeuge für eine ISO |
| Abbild des Systems | Der Dienst `sysnet-image` und sein Timer erstellen die ISO in `/var/lib/sysnet-image` und übergeben sie deinem Benutzer |
| Zurück zu gestern | Der Dienst `sysnet-snapshot` und sein Timer machen einmal am Tag einen btrfs-Schnappschuss des Systems, an einem Ort, den nur root erreicht, und schreiben bis zu 3 Einträge ins Startmenü |

`bash install.sh --uninstall` nimmt alles zurück.

## Begriffe erklärt

| Begriff | Kurz gesagt |
|---|---|
| IP-Adresse | Die Nummer, die einen Computer im Netz kennzeichnet. Die **öffentliche** sehen Websites, die **lokale** nur dein Heimnetz. |
| VPN | Ein verschlüsselter Tunnel zu einem anderen Computer. Websites sehen dessen Adresse statt deiner. |
| DNS | Das Telefonbuch des Internets: Es findet zu einem Namen die Adresse. |
| Ping, Paketverlust | Wie lange ein kleines Paket unterwegs ist und wie viele nie ankommen. |
| Port | Eine nummerierte Tür am Computer. 443 ist verschlüsselter Webverkehr. |
| TCP, UDP, QUIC | Arten, Daten zu senden. QUIC ist das schnelle Webprotokoll, das zum Beispiel YouTube nutzt. |
| Kill-Switch | Trennt das Internet, wenn das VPN ausfällt. |
| Beaconing | Ein Programm meldet sich in festem Abstand bei einem Server. |
| Persistenz | Was Schadsoftware hinterlässt, um nach einem Neustart wieder zu laufen. |
| MITRE ATT&CK | Ein öffentlicher Katalog von Angriffstechniken, jede mit einer Nummer. |
| BadUSB | Ein USB-Gerät, das sich als Tastatur ausgibt. |
| SUID | Ein Programm, das mit den Rechten seines Besitzers läuft, oft Root, egal wer es startet. |
| SMART | Was ein Laufwerk über seinen eigenen Zustand meldet. |
| Root | Das Administratorkonto von Linux. |
| IoC | Indicator of Compromise: eine Spur, die Angreifer typischerweise hinterlassen. |
| C2 | Der Server, von dem aus Angreifer gekaperte Computer steuern. |
| Reverse Shell | Eine Kommandozeile, die sich selbst nach außen verbindet, damit jemand anders darin tippen kann. |
| Recon | Der Angreifer sieht sich um: Wer bin ich, was läuft hier, wohin komme ich? |
| Exfiltration | Gestohlene Daten verlassen den Computer. |
| Quarantäne | Ein verschlossener Ort für gefährliche Dateien. Nichts darin kann laufen. |
| Sandbox | Eine abgeschottete Umgebung, in der ein Programm läuft und beobachtet wird, ohne Schaden anzurichten. |
| Fingerabdruck (SHA-256) | Eine Zahl, die zu genau einer Datei gehört. Über den Inhalt sagt sie nichts. |
| Härtung | Abschalten, was nicht gebraucht wird, damit weniger angreifbar ist. |

## So sieht ein gutes System aus

Faustregeln, keine Normen:

| | Gut | In Ordnung | Nachsehen |
|---|---|---|---|
| Ping | unter 30 ms | 30–80 ms | über 100 ms |
| Paketverlust | 0 % | unter 1 %, kurz | 1 % oder mehr, dauernd |
| Zusätzlicher Ping unter Last | unter 30 ms | 30–100 ms | über 100 ms |
| Download per Kabel | 90 % oder mehr des Vertrags | 70–90 % | unter 50 % |
| Tempo mit VPN | 80 % oder mehr des Tempos ohne | 50–80 % | unter 50 % |
| Prozessor unter Last | unter 80 °C | 80–90 °C | lange über 90 °C |
| Zustand des Akkus | 80 % oder mehr | 60–80 % | unter 60 % |

- **VPN an, Licht grün, DNS-Test „kein Leck“, Kill-Switch an.** Lass das VPN mit der Anmeldung starten.
- **Router aktuell**, mit WPA3 oder WPA2 und eigenem Admin-Passwort.
- **Kabel** für den wichtigen Rechner, sonst WLAN mit 5 oder 6 GHz.
- **Backup.** Kein Zustandsbericht ersetzt es. Die alte Regel: drei Kopien, zwei Arten von Platten, eine davon außer Haus.
- **Achte auf das „sichere DNS“ des Browsers.** Es kann das DNS deines VPN umgehen; das Browser-Protokoll zeigt es.

## Datenschutz

Kein Konto, keine Telemetrie, keine Werbung. Alles liegt auf deinem Rechner, nur für dich lesbar: Linux `~/.local/share/sysnet-data`, Windows `%LOCALAPPDATA%\sysnet-data`.

| Was | Wie lange |
|---|---|
| Verbindungen, Verkehr, arbeitende Programme | 90 Tage |
| Temperatur, CPU, RAM, Lüfter | 13 Monate |
| Ereignisse der Sicherheitsüberwachung | bis zu 400 Tage |
| Alarme, Zugriffe auf Passwortdateien | 120 Tage |
| Geprüfte Dateien, Quarantäne | die letzten 1.500 Dateien; Quarantäne 90 Tage, einstellbar |

**Einstellungen** → **Verlauf behalten** schaltet die Aufzeichnung aus, und jedes Fenster kann seine Aufzeichnungen löschen. Sperren und Grenzen stehen in `/var/lib/sysnet`, das jeder Benutzer des Rechners lesen kann.

<details><summary><b>Welche Dienste deine IP-Adresse sehen, wie jede Website</b></summary>

| Dienst | Wofür |
|---|---|
| `api.ipify.org` (oder `checkip.amazonaws.com`, `icanhazip.com`) | deine öffentliche Adresse |
| `ipwho.is` (oder `ipinfo.io`) | Ort und Anbieter dieser Adresse und deines DNS-Servers |
| `whoami.ds.akahelp.net` | DNS-Test |
| `1.1.1.1` | Ping |
| dein eigener DNS-Server | Namen zu Adressen, eine feste Liste beliebter Websites, Besitzer von Netzen (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | Sperrlisten, Steuerserver und bekannte Schadsoftware, einmal am Tag |
| `speed.cloudflare.com` | Speedtest |
| `api.github.com` | gibt es ein neueres SysNet? einmal am Tag |
| Server deiner Distribution, von Flatpak, `winget` oder Microsoft | welche Updates warten, einmal am Tag |
| `www.virustotal.com` | nur mit deinem Schlüssel: Fingerabdruck neuer Dateien, und unbekannte Programme, wenn du es erlaubst |
| Google (`googleapis.com`), dein eigener Server | nur wenn du dafür einen Backup-Plan anlegst |
| `proton.me` und die Server von Proton | nur wenn du Proton Drive verbindest |
| `api.anthropic.com` oder `api.openai.com` | nur wenn du eine KI verbindest |

</details>

## Grenzen

- Es ist ein Virenschutz mit geliehenen Scannern, keine komplette Sicherheits-Suite: kein Treiber im Kernel, kein Webfilter, kein Virenlabor. Schadsoftware mit Root-Rechten kann sich vollständig davor verstecken. Lass Microsoft Defender eingeschaltet.
- Backups laufen nur, solange SysNet offen und der Computer wach ist. Das Systemabbild unter Linux hat einen eigenen Timer. Google Drive und Proton Drive sind nicht mit echten Konten getestet, und das Systemabbild von Windows nur so weit, wie ein automatischer Test kommt.
- Was zwischen zwei Blicken kommt und geht, kann ihm entgehen. Verbindungen werden alle 3 bis 10 Sekunden gelesen, USB und Kamera alle 5 Sekunden, Autostarts und Anmeldungen alle 5 Minuten (Windows: 15).
- Programme anderer Benutzer an der Kamera sind nicht sichtbar, und Programme beschreiben sich beim Tondienst selbst. SysNet prüft die laufende Datei, wo es kann.
- Ein VPN auf dem Router oder IPsec ohne eigenen Adapter wird nicht erkannt.
- Blockieren und Kill-Switch brauchen nftables und systemd, das Sperren von Programmen auch cgroup v2 (Fedora, Ubuntu 22.04+, Debian 11+).
- Der Ort einer IP-Adresse ist eine Schätzung.
- Der Speedtest misst den Weg zum nächsten Cloudflare-Server. SysNet hat keine Verbindung zu Cloudflare.

## Wie SysNet sich selbst schützt

- **Wenig Macht.** Nur kleine Teile laufen als Root, jeder mit so wenigen Rechten wie möglich. Nichts lauscht im Netz.
- **Von Natur aus misstrauisch.** Ein Programm kann sich nicht hinter einem falschen Namen oder dem Pfad einer anderen Datei verstecken, und ein Server kann sich nicht einfach Google nennen.
- **Text bleibt Text.** Namen von Programmen, Geräten und Servern werden nie als HTML gezeigt.
- **Nur bekannte Dateien.** Die Installation vergleicht jede Bibliothek mit einer Prüfsumme. Die Windows-Datei entsteht auf GitHub aus diesem Quelltext.
- **Absichtlich angegriffen.** Mehr als 500 automatische Tests laufen bei jeder Änderung, darunter gefälschte Namen, beschädigte Dateien und Unsinn für den Root-Teil.

Einzelheiten und wie du ein Problem meldest: [SECURITY.md](SECURITY.md).

## Für Entwickler

```bash
pip install . pytest && pytest        # alle Tests
sysnet --speed-test                   # Speedtest im Terminal
QT_QPA_PLATFORM=offscreen python assets/screenshot.py   # zeichnet alle Bilder neu
```

Texte stehen in `sysnet/i18n.py`, der Root-Teil ist `sysnet/block.py`, der Virenschutz `shield.py`, `scan.py`, `engines.py` und `vault.py`, die Sandbox `box.py` und `cell.py`, die Regeln `rules.py`, die Härtung `harden.py`, die Sicherheitsüberwachung `sysnet/persist.py`, `usb.py`, `eyes.py` und `logins.py`. Alle Bilder zeigen Beispieldaten.

Mit Claude per Vibe-Coding geschrieben. Flaggen: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Länder: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), Stand Juni 2026. Bekannte Schadsoftware: [signature-base](https://github.com/Neo23x0/signature-base) von Florian Roth (Detection Rule License 1.1), täglich geladen. SysNet steht unter der MIT-Lizenz.
