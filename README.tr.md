<img src="assets/icon.svg" alt="SysNet Monitoring logosu" width="96">

# SysNet Monitoring

[English](README.md) · **Türkçe** · [Deutsch](README.de.md) · [Русский](README.ru.md)

**Bilgisayarın kiminle konuşuyor? Bu tehlikeli mi? Onu ne ısıtıyor? Sana sormadan kendini başlatan bir şey mi var? Az önce indirdiğin dosya temiz mi?** SysNet Monitoring bu soruları masaüstündeki küçük bir panelden yanıtlar. Linux ve Windows'ta çalışır, ücretsizdir, hesap istemez. Bilgilerin bilgisayarından çıkmaz.

![Kapalı panel, açık panel ve menü](assets/screenshot.tr.png)

**[Windows için indir](https://github.com/canyorg/sysnet-monitoring/releases/latest)** · [Linux'a kur](#kurulum) · [Neler yapabilir?](#tek-bakışta-her-şey) · [Aradığım hangi pencerede?](#aradığım-hangi-pencerede)

## İçindekiler

- [Tek bakışta her şey](#tek-bakışta-her-şey)
- [Kurulum](#kurulum)
- [İlk beş dakika](#i̇lk-beş-dakika)
- [Panel](#panel)
- [Menü: her şeyi kolayca bul](#menü-her-şeyi-kolayca-bul)
- [Aradığım hangi pencerede?](#aradığım-hangi-pencerede)
- **Ağ**
  - [Bağlantılar: Kim kiminle konuşuyor?](#bağlantılar-kim-kiminle-konuşuyor)
  - [Geçmiş ve en çok bağlanılanlar](#geçmiş-ve-en-çok-bağlanılanlar)
  - [Beaconing: düzenli bağlantılar](#beaconing-düzenli-bağlantılar)
  - [Açık portlar](#açık-portlar)
  - [Risk puanı](#risk-puanı)
  - [Ayrıntılı görünüm (root yetkisiyle)](#ayrıntılı-görünüm-root-yetkisiyle)
  - [Adres, site ve program engelleme](#adres-site-ve-program-engelleme)
  - [VPN ışığı ve DNS testi](#vpn-ışığı-ve-dns-testi)
  - [Hız testi, rapor ve öneriler](#hız-testi-rapor-ve-öneriler)
  - [İnterneti hızlandırma](#i̇nterneti-hızlandırma)
  - [Trafik raporu](#trafik-raporu)
  - [Tarayıcı kaydı](#tarayıcı-kaydı)
- **Güvenlik**
  - [Güvenlik puanı](#güvenlik-puanı)
  - [Kill switch](#kill-switch)
  - [Yeni programlar](#yeni-programlar)
  - [Ev ağı](#ev-ağı)
  - [Güvenlik takibi: kendiliğinden başlayanlar, kamera, USB, girişler](#güvenlik-takibi-kendiliğinden-başlayanlar-kamera-usb-girişler)
  - [Virüs koruması: indirilenler, tarama, karantina](#virüs-koruması-indirilenler-tarama-karantina)
  - [Sandbox: Program çalışınca ne yapıyor?](#sandbox-program-çalışınca-ne-yapıyor)
  - [Alarmlar: sızma belirtileri](#alarmlar-sızma-belirtileri)
  - [Erişimler: Hangi program neye ulaştı?](#erişimler-hangi-program-neye-ulaştı)
  - [Olay günlüğü](#olay-günlüğü)
  - [Kendi alarm kurallarım](#kendi-alarm-kurallarım)
  - [Güncellemeler](#güncellemeler)
  - [Sıkılaştırma](#sıkılaştırma)
  - [Yedekleme: sistem imajı, dosyalar, Drive, sunucu, USB](#yedekleme-sistem-imajı-dosyalar-drive-sunucu-usb)
  - [Önceki güne dönme: dün, geçen hafta, geçen ay](#önceki-güne-dönme-dün-geçen-hafta-geçen-ay)
- **Sistem**
  - [İşlemler ve canlı görünüm](#i̇şlemler-ve-canlı-görünüm)
  - [Son dakika: Bilgisayarı ne yavaşlatıyor?](#son-dakika-bilgisayarı-ne-yavaşlatıyor)
  - [Bu dosyayı kim kullanıyor?](#bu-dosyayı-kim-kullanıyor)
  - [Sıcaklık, CPU, RAM ve fan geçmişi](#sıcaklık-cpu-ram-ve-fan-geçmişi)
  - [Güç: işlemci sınırı ve pil koruması](#güç-işlemci-sınırı-ve-pil-koruması)
  - [Diskler](#diskler)
  - [Başlangıç](#başlangıç)
- [Haftalık özet](#haftalık-özet)
- [Yapay zekâyı güvenlik analistin yap](#yapay-zekâyı-güvenlik-analistin-yap)
- [Tüm bildirimler](#tüm-bildirimler)
- [Linux ve Windows arasındaki farklar](#linux-ve-windows-arasındaki-farklar)
- [Şifremi ne zaman, neden ister?](#şifremi-ne-zaman-neden-ister)
- [Terimler ne anlama geliyor?](#terimler-ne-anlama-geliyor)
- [İyi bir sistemde değerler nasıl olmalı?](#i̇yi-bir-sistemde-değerler-nasıl-olmalı)
- [Gizlilik](#gizlilik)
- [Sınırlar](#sınırlar)
- [SysNet kendini nasıl koruyor?](#sysnet-kendini-nasıl-koruyor)
- [Geliştiriciler için](#geliştiriciler-için)

## Tek bakışta her şey

| Alan | Neler var? |
|---|---|
| **Ağ** | Her bağlantının programı, sitesi, ülkesi ve 1-10 arası risk puanı · 90 günlük geçmiş · düzenli bağlantıların (beaconing) tespiti · bağlantı başına gecikme ve kayıp · açık portlar, onları kullanan programlar ve port kapatma · VPN ışığı, DNS sızıntı testi ve kill switch · raporlu hız testi · interneti hızlandıran ayarlar · kime ne kadar veri gittiği · adres, site ve program engelleme |
| **Güvenlik** | 100 üzerinden puan ve düzeltme önerileri · kendiliğinden başlayanlar, MITRE ATT&CK numaralarıyla · kamerayı ve mikrofonu kimin kullandığı · USB geçmişi ve sahte klavye uyarısı · yanlış şifreler ve SSH girişleri · internete ilk kez çıkan programlar · ev ağındaki cihazlar · **sızma belirtilerine karşı alarmlar**: uzaktan yönetilen komut satırı, saldırgan komutları, komuta sunucuları, 4444 gibi portlar · şifre dosyalarını hangi programın açtığı · açıklamalı olay günlüğü · güncelleme kurma · **virüs koruması**: her indirme önce izole bir klasörde ClamAV veya Defender ile, istersen VirusTotal ile incelenir; karantina ve fidye yazılımı tuzağı · istersen **sandbox**: indirilen program yalıtılmış bir ortamda çalıştırılır ve ne yaptığı izlenir · kendi alarm kuralların · geri alınabilir sıkılaştırma ayarları · istersen **yedekleme**: sistemin açılabilir tam imajı, tüm dosyaların ya da seçtiğin klasörler; USB diske, sunucuya, Google Drive'a veya Proton Drive'a, şifreli · **önceki güne dönme**: dünkü, geçen haftaki ya da geçen ayki sistemine dön |
| **Sistem** | Disk kullanımıyla birlikte tüm işlemler · bilgisayarı neyin yavaşlattığını söyleyen canlı grafikler · bir dosyayı kimin kullandığı · 24 saatten bir yıla kadar sıcaklık, CPU, RAM ve fan grafikleri, her noktada o an çalışan programlarla · işlemci sınırı, istersen otomatik · pil koruması · disk sağlığı · açılışı neyin yavaşlattığı |
| **Özet** | Tek sayfalık haftalık özet · istersen kendi anahtarınla bağlayacağın, saatte bir sisteme not veren ve günlüklerde saldırı izi arayan yapay zekâ analisti |

## Kurulum

**Windows:** [Son sürüm sayfasından](https://github.com/canyorg/sysnet-monitoring/releases/latest) `SysNetMonitoring.exe` dosyasını indirip aç. Dosya imzalı olmadığı için SmartScreen uyarı verebilir: **Ek bilgi** → **Yine de çalıştır**. Dosyanın gerçekten buradan geldiğinden emin olmak istersen sağlama değerini aynı sayfadaki `SHA256SUMS.txt` ile karşılaştır.

**Fedora, Ubuntu, Debian:**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

| Yapmak istediğin | Nasıl? |
|---|---|
| Linux'ta güncellemek | `cd ~/sysnet-monitoring && git pull && bash install.sh` |
| Windows'ta güncellemek | SysNet'i kapat, eski dosyanın yerine yenisini koy |
| Linux'ta kaldırmak | `bash install.sh --uninstall`. Engeller, sınırlar ve servisler de geri alınır |

## İlk beş dakika

1. **SysNet'i ilk kez VPN kapalıyken aç.** Böylece internet sağlayıcını öğrenir ve ileride DNS sızıntısını fark edebilir.
2. **Ayrıntılı görünüme izin ver** (Linux). Şifreni bir kez ister; sonrasında her bağlantının hangi programa ait olduğunu görürsün.
3. **Menü → Güvenlik puanı** penceresini aç ve kırmızı satırları düzelt.
4. **VPN'ini aç** ve ışığın yeşile döndüğünü kontrol et.
5. **Bırak çalışsın.** Grafikler, geçmiş ve tanınan programlar zamanla kendiliğinden dolar. Güvenlik takibi ilk başta yalnızca öğrenir.
6. **Virüs tarayıcısını kur** (Linux): Menü → **Virüs koruması** → **ClamAV'ı kur**. VirusTotal da kullanmak istersen aynı pencerenin **Ayarlar** sekmesine ücretsiz anahtarını gir.
7. **Bir yedekleme planı oluştur**: Menü → **Dosyalarını yedekle** → **Yeni plan**. Plan oluşturana kadar hiçbir şey yedeklenmez.

## Panel

![Numaralı açık panel](assets/panel.tr.png)

| No | Ne gösterir? | Tıklayınca ne olur? |
|---|---|---|
| 1 | Sitelerin gördüğü genel IP adresin | Kopyalanır |
| 2 | ↻ Yeni IP | Terminalindeki `newip` alias'ını, yoksa NordVPN veya Mullvad komutunu çalıştırır. Başka bir komut için: **Ayarlar** → **Yeni IP için komut** |
| 3 | Robot | Yapay zekâ penceresini açar |
| 4 | **Menü** | [Tüm özellikleri](#menü-her-şeyi-kolayca-bul) tek sayfada, arama kutusuyla açar. Panelin herhangi bir yerine sağ tıklarsan aynı liste küçük bir menü olarak gelir. |
| 5 | VPN ışığı: yeşil açık, kırmızı kapalı. Kill switch açıkken çevresinde bir halka görünür | |
| 6 | Küçük ok | Ayrıntıları açar ve kapatır |
| 7 | Son hız testi | Testi başlatır (yaklaşık 17 saniye). Yeniden tıklarsan durur |
| 8 | En çok trafik yapan program | Programı sistem penceresinde gösterir |
| 9 | En çok veri indirdiğin (↓) ve yüklediğin (↑) sunucu | Bağlantılar penceresini açar |
| 10 | Yerel IP adresin ve Wi-Fi adı | Ağındaki cihazları gösterir |
| 11 | İşlemci, sıcaklık, bellek, pil (`+` şarj oluyor, `=` fişe takılı) | Sistem penceresini açar |
| 12 | Son 30 saniyenin trafiği: mavi gelen, turuncu giden | |

Diğer satırlar: **Konum** ve **ISP**, sitelerin seni nerede ve hangi sağlayıcıda gördüğünü gösterir; VPN açıksa VPN'in bilgileri görünür. **DNS** sisteminde ayarlı sunucuyu, **Test** ise sorularını gerçekte kimin yanıtladığını söyler. **Veri**, bugün ve bu ay ne kadar kullandığındır.

Paneli sürükleyerek istediğin yere taşıyabilirsin. Ekranını paylaşacaksan önce Menü → **IP'mi gizle**. Dil, bildirimler ve otomatik başlatma da menüdedir.

## Menü: her şeyi kolayca bul

![Tüm özellikler tek sayfada](assets/features.tr.png)

Paneldeki **Menü** düğmesine tıkla. SysNet'in yapabildiği her şey konularına göre tek sayfada durur; her birinin altında ne işe yaradığı yazar. **Tek tıkla doğrudan ilgili yer açılır.** En üstte en çok aranan özellikler var: açık portlar, sistem yedeği, önceki güne dönme, virüs koruması, güvenlik puanı ve işlemler.

**Aradığın şeyi yaz.** Arama başka kelimeleri de tanır: "iso" sistem yedeğini, "webcam" kamerayı, "hash" VirusTotal ayarlarını bulur. Enter tuşu ilk sonucu açar. Kill switch gibi özellikleri aynı sayfada açıp kapatabilirsin; ayarlar da sayfanın en altında.

![Arama](assets/search.tr.png)

## Aradığım hangi pencerede?

| Sorun | Bakacağın yer |
|---|---|
| VPN'im açık mı, DNS sızıntısı var mı? | Panel: VPN ışığı ve **Test** |
| Şu an hangi program kiminle konuşuyor? | **Şu anki bağlantılar** |
| Dün gece saat 3'te ne oldu? | **Bağlantı geçmişi** |
| Düzenli olarak dışarıya bağlanan bir zararlı var mı? | **Düzenli bağlantılar** |
| Kendini otomatik başlatan yeni bir şey var mı? | **Kendiliğinden başlayanlar** |
| Kameramı veya mikrofonumu kim kullandı? | **Kamera ve mikrofon** |
| Tanımadığım bir USB cihazı takıldı mı? | **USB cihazları** |
| Biri şifremi mi deniyor? | **Girişler** |
| Bilgisayarıma biri sızdı mı? | **Alarmlar** |
| Kayıtlı şifrelerimi hangi program okuyor? | **Gizli dosyalara erişim** |
| Sistem günlüğünde ne yazıyor, ne anlama geliyor? | **Olay günlüğü** |
| Güvenlik güncellemem eksik mi? | **Güncellemeler** |
| İndirdiğim dosya temiz mi? | **Virüs koruması** |
| Bu program çalışınca ne yapıyor? | **Virüs koruması** → **Sandbox'ta çalıştır** |
| Bilgisayarımda zararlı yazılım var mı? | **Virüs taraması** |
| Şu olduğunda bana haber ver | **Kurallarım** |
| Sistemimi nasıl daha güvenli yaparım? | **Sistemi sıkılaştır** |
| Bir felaketten sonra dosyalarımı nasıl geri alırım? | **Dosyaları geri yükle** |
| Güncelleme sistemi bozdu, düne nasıl dönerim? | **Önceki güne dön** |
| Bilgisayarım ne kadar güvende? | **Güvenlik puanı** |
| Ev ağımda kimler var? | Paneldeki **LAN** satırı |
| İnternet kotamı ne bitirdi? | **Trafik raporu** |
| İnternet neden yavaş? | **Bağlantı raporu** ve **Hız raporu** |
| İnterneti nasıl hızlandırırım? | **İnterneti hızlandır** |
| Bilgisayar şu an neden yavaş? | **Canlı grafikler** |
| Diski hangi program kullanıyor? | **Canlı grafikler** ya da **Okuma** ve **Yazma** sütunları |
| Ağdakiler hangi programlarıma ulaşabilir? | **Açık portlar** |
| Bu dosya neden silinmiyor, USB neden çıkmıyor? | **Bu dosyayı kim kullanıyor?** |
| Saat 15'te bilgisayarı ne ısıttı? | **Sıcaklık**, sonra grafikte o noktaya tıkla |
| Bilgisayarı nasıl daha serin ve sessiz yaparım? | **Güç ve pil** |
| Diskim bozuluyor mu, doluyor mu? | **Diskler** |
| Bilgisayar neden yavaş açılıyor? | **Başlangıç** |
| Bu hafta neler oldu? | **Haftalık özet** |
| Bütün bunlar benim için ne anlama geliyor? | Robot simgesi: **Yapay zekâ bağla** |

**Bilgisayarda bir tuhaflık var, ne yapmalıyım?**

1. **Alarmlar**: Kırmızı bir satır var mı? Her alarm, saldırı değilse ne olabileceğini de yazar.
2. **Kendiliğinden başlayanlar**: Yeni ya da olağan dışı bir kayıt var mı?
3. **Şu anki bağlantılar**: Kırmızı satırlar en üstte durur. Tanımadığına çift tıkla.
4. **Düzenli bağlantılar**: Bir satırda hem "şüpheli" hem de "kurulu paketlerin hiçbirine ait değil" yazıyorsa bu en güçlü işarettir.
5. Satıra sağ tıkla → **programının internetini kes**. Programı hemen durdurur, hiçbir şeyi silmez (Linux).
6. Emin değil misin? Yapay zekâya incelet ya da geçmişi JSON olarak kaydedip bilen birine göster.

---

# Ağ

## Bağlantılar: Kim kiminle konuşuyor?

![Bağlantılar penceresi](assets/connections.tr.png)

**Nedir?** O an açık olan tüm bağlantıların canlı listesi: program, site, IP, port, ülke, risk ve gelen-giden veri.

**Ne işe yarar?** Verilerinin kime gittiğini görürsün, tanımadığın programları fark edersin ve her şeyin gerçekten VPN'den geçip geçmediğini kontrol edersin.

**Nasıl kullanılır?** Paneldeki ↓ veya ↑ satırına tıkla ya da Menü → **Şu anki bağlantılar**. Bir satıra **çift tıklarsan** "Bu nedir?" penceresi açılır: dosya, paket, servis, kullanıcı ve kendin kontrol edebileceğin komut. Engellemek için **sağ tıkla**.

![Bu nedir? penceresi](assets/details.tr.png)

<details><summary><b>Satırlar nasıl okunur?</b></summary>

- **Siteler adreslerinden tanınır.** Birçok site Cloudflare veya Amazon'un arkasında durur. SysNet adresleri yaklaşık 400 popüler siteyle karşılaştırır; bu sayede `chatgpt.com (Cloudflare)` gibi bir ad görürsün. Tanıyamadıkları "site bilinmiyor (Cloudflare)" olarak görünür.
- **Ülke**, adresin kayıtlı olduğu yerdir. Ülke tablosu uygulamanın içindedir, internete sorulmaz. Cloudflare ve Google gibi şirketler aynı adresi tüm dünyada kullandığı için sunucu aslında çok daha yakında olabilir.
- **Port 443** normal, şifreli web trafiğidir. 22 SSH, 53 DNS içindir.
- **Gecikme** ve **Kayıp** (Linux), bir paketin sunucuya gidip gelmesinin ne kadar sürdüğünü ve yüzde kaçının yeniden gönderildiğini gösterir. 150 ms'yi veya %2'yi geçince sarı olur. Yalnızca tek bir sunucu yavaşsa sorun senin hattında değil, oradadır.
- **"(sistem)"** yazanlar sistem servisleridir. Örneğin `nordvpnd (sistem)` NordVPN'in kendisidir. **"Çekirdek ya da az önce kapandı"** yazıyorsa satırın ait olduğu program artık çalışmıyordur.
- **"VPN/proxy"** (198.18.x.x), bilgisayarının içindeki sanal bir adrestir.
- **En altta soluk yazılan satırlar** doğal olarak VPN'den geçmez: VPN tünelinin kendisi ve ev ağın. Sarı renkli **"VPN'DEN GEÇMİYOR"** yazısını görürsen o bağlantıyı incele.

</details>

## Geçmiş ve en çok bağlanılanlar

![Bağlantı geçmişi](assets/past.tr.png)

**Nedir?** Son 90 gündeki tüm bağlantıların kaydı: tarih, süre, program, hedef ve veri miktarı.

**Ne işe yarar?** "Bilgisayarım dün gece ne yaptı?" ve "En çok hangi sitelere bağlanıyorum?" sorularını yanıtlar.

**Nasıl kullanılır?** Bağlantılar penceresinde **Geçmiş** ve **En çok bağlanılanlar** sekmelerini aç. Dönemi seç (son 1 saat, 24 saat, 7 gün, 30 gün, tüm zamanlar); site, IP, program veya port ara. **JSON olarak indir** düğmesi seçtiğin dönemi kaydeder; bunu bir SIEM'de ya da kendi betiğinde kullanabilirsin.

![En çok bağlanılan siteler ve adresler](assets/top.tr.png)

## Beaconing: düzenli bağlantılar

![Düzenli bağlantılar](assets/beacons.tr.png)

**Nedir?** Aynı adrese hep aynı aralıklarla bağlanan programları bulur.

**Ne işe yarar?** Zararlı yazılımlar çoğu zaman sunucularına düzenli aralıklarla bağlanıp komut bekler. Onları ele veren de bu düzendir.

**Nasıl kullanılır?** **Düzenli bağlantılar** sekmesini aç. Her program için bağlanma sıklığını, ne kadar düzenli olduğunu, son 60 bağlantının grafiğini ve lehine ya da aleyhine olan bilgileri görürsün: kara liste, pakete ait olmayan program, bilinmeyen site, alışılmadık port.

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

E-posta, sohbet, bildirim ve güncelleme programları da düzenli bağlanır; yani düzen tek başına bir şey kanıtlamaz. "Büyük olasılıkla normal" ifadesi de garanti değildir. Sonuca varmak için en az 11 bağlantı gerekir; 25 saniyeden kısa aralıklar sürekli trafikten ayırt edilemez. Simülasyonlarda aralığı %20'ye kadar değişen bağlantılar neredeyse her seferinde bulundu, rastgele trafik ise 100 denemede en fazla 2 kez yanlışlıkla düzenli sanıldı. Aralık yarı yarıya değişiyorsa 30 veya daha fazla bağlantı gerekir.

</details>

## Açık portlar

![Açık portlar](assets/ports.tr.png)

**Nedir?** Başkalarının bağlanmasını bekleyen programların listesi: hangi program hangi portu kullanıyor ve o porta kimler ulaşabiliyor, ağdaki herkes mi, yalnızca bu bilgisayar mı?

**Ne işe yarar?** Ağa açık her port, saldırgan için olası bir giriş noktasıdır. Gereksiz olanları burada görür ve kapatırsın.

**Nasıl kullanılır?** Menü → **Açık portlar**. Yeşil satırlara yalnızca bu bilgisayar, sarı satırlara ağdaki herkes ulaşabilir. Kırmızı, Redis veya MongoDB gibi çoğu zaman şifre istemeyen bir servis olduğunu, mavi ise portu senin kapattığını gösterir. Bir satır seçtiğinde tablonun altında programı, işlem numarasını, dosyasını ve servisini görürsün.

| Düğme | Ne yapar? |
|---|---|
| **Portu kapat** | Porta artık dışarıdan kimse ulaşamaz, dışarıdan gelen bağlantılar hemen kesilir. Program çalışmaya devam eder, bu bilgisayar da portu kullanabilir. Bilgisayarı yeniden başlatsan da kapalı kalır. |
| **Portu yeniden aç** | Kapattığın portu açar. Kapalı portlar, kullanan program olmasa bile listede kalır; böylece onları kolayca bulursun. |
| **Programı sonlandır** | Portu kullanan programı durdurur. Sistem servisleri çoğu zaman kendiliğinden yeniden başlar; SysNet bunu sana söyler. Böyle durumlarda portu kapatmak daha kesin sonuç verir. |
| **Bu nedir?** | Programın dosyası, paketi, üreticisi ve ne olduğu |

- **Linux:** SysNet güvenlik duvarında (nftables) kendine ait bir tablo kullanır. Bu tablo Docker veya Podman'in dışarıya açtığı portlar için de geçerlidir. İşlem şifreni ister. Dışarıdan bakan biri o portta hiçbir şey yokmuş gibi görür.
- **Windows:** Windows Güvenlik Duvarı'na bir kural eklenir; Windows yönetici izni ister. Windows Güvenlik Duvarı kapalıysa kuralın etkisi olmaz, SysNet bunu önceden söyler. SysNet'i silmeden önce kapattığın portları yeniden aç, yoksa kurallar kalır.
- **22 numaralı port (SSH) ve uzak masaüstü:** SysNet önce uyarır, çünkü bilgisayara uzaktan bağlıysan kendini dışarıda bırakırsın.
- Bilgisayarının IP adresini aldığı port (DHCP) kapatılamaz.
- Sisteminin güvenlik duvarı bir portu dışarıya zaten kapatıyor olabilir. SysNet programların neyi açtığını ve senin SysNet ile neyi kapattığını gösterir, başka güvenlik duvarlarının kurallarını göstermez.

## Risk puanı

**Nedir?** Her adrese verilen, 1 ile 10 arasında, yeşilden kırmızıya uzanan bir puan.

**Ne işe yarar?** IP adreslerinden hiç anlamasan bile neye bakman gerektiğini bir bakışta görürsün.

| Puan | Anlamı |
|---|---|
| 1–3, yeşil | Bilinen olumsuz bir kayıt yok. Sahibinin bilinmemesi, bağlantının şifresiz olması ve alışılmadık port birer puan ekler. |
| 4–6, sarı | Bir ya da iki kara listede geçiyor. Çoğu zaman yanlış alarmdır. |
| 7–10, kırmızı | Üç ya da daha fazla kara listede geçiyor veya suçluların yönettiği bir ağda. Satır en üste çıkar ve bildirim gelir. |

**Nasıl kullanılır?** Nedenini görmek için fareyi puanın üzerine getir. [IPsum](https://github.com/stamparm/ipsum) ve [Spamhaus DROP](https://www.spamhaus.org/drop/) listeleri günde bir kez indirilir ve karşılaştırma **senin bilgisayarında** yapılır; hangi adreslere bağlandığını kimse öğrenmez. 1 puan bir adresin güvenli olduğunu, kırmızı da virüs olduğunu kanıtlamaz. Önce programın kendisine bak.

## Ayrıntılı görünüm (root yetkisiyle)

**Nedir?** Linux'ta yalnızca yöneticinin görebildiği bilgileri görme izni.

**Ne işe yarar?** Her satırın hangi programa ait olduğunu görürsün. Bu izin olmadan bazı sistem servisleri adsız kalır ve insanı boş yere telaşlandırır. QUIC trafiği (YouTube, Google) de adreslere göre ayrılır. Ayrıca SysNet göz açıp kapayana kadar biten komutları ve şifre dosyalarını kimin açtığını ancak bu sayede fark eder.

**Nasıl kullanılır?** SysNet ilk açılışta sorar; şifreni **bir kez** girersin. Sonradan değiştirmek için Menü → **Ayrıntılı görünüm**. SysNet'in penceresi hiçbir zaman root yetkisiyle çalışmaz. Bu işi küçük bir servis yapar; yalnızca sana yanıt verir ve dışarıdan komut kabul etmez.

## Adres, site ve program engelleme

![Engelle penceresi](assets/block.tr.png)

**Nedir?** Bir adresin, bir sitenin ya da bir programın internetini kesersin; 15 dakikadan 7 güne kadar ya da süresiz olarak. Yalnızca Linux'ta vardır.

**Ne işe yarar?** Şüpheli bir şeyi hemen durdurursun ya da ders çalışırken dikkatini dağıtan siteleri kapatırsın.

**Nasıl kullanılır?** Bağlantılar penceresinde bir satıra sağ tıkla ya da Menü → **Engelle** penceresine bir IP, adres aralığı (`203.0.113.0/24`) veya site yaz. Süreyi sonradan **Süreyi değiştir** ile değiştirebilirsin.

- **IP adresleri** her iki yönde de engellenir, VPN açıkken de. Tek bir adresin arkasında birçok site olabilir. Adres Cloudflare'e, Google'a ya da senin VPN veya DNS sunucuna aitse SysNet önce uyarır.
- **Siteler** adlarıyla, `/etc/hosts` dosyası üzerinden engellenir; `www.` ve `m.` ile başlayan adresleri de kapsar. Sitenin IP'sini değil adını yaz.
- **Programlar** hiçbir adres üzerinden internete çıkamaz; başlattıkları diğer programlar da çıkamaz.
- **Engel süresi dolunca kalkar**, SysNet kapalı olsa bile. Bilgisayarı yeniden başlatsan da engel sürer. Son engel de kalkınca geride hiçbir şey kalmaz.
- **Bu bir yardımcıdır, kilit değil.** Yönetici şifresini bilen biri engeli kaldırabilir; kendi proxy'sini kullanan bir tarayıcı site engelini aşabilir.

## VPN ışığı ve DNS testi

**Nedir?** Işık, trafiğinin VPN'den geçip geçmediğini gösterir. DNS testi ise `example.com` gibi adları senin için kimin IP adresine çevirdiğini bulur.

**Ne işe yarar?** Bu soruları kim yanıtlıyorsa girdiğin tüm siteleri görebilir. VPN açıkken soruları hâlâ internet sağlayıcın yanıtlıyorsa buna **DNS sızıntısı** denir.

**Nasıl kullanılır?** İkisi de kendiliğinden çalışır. Menü → **DNS testi** ile hemen başlatabilirsin.

| Sonuç | Anlamı |
|---|---|
| Yalnızca bir ad | VPN kapalı. Sorularını bu şirket yanıtlıyor. |
| Sızıntı yok | Sorularını VPN'in yanıtlıyor. |
| Kontrol et | Başka biri yanıtlıyor, örneğin Google. Bunu kendin ayarladıysan sorun yok. |
| **SIZINTI** | VPN açık ama sorularını internet sağlayıcın yanıtlıyor. |

## Hız testi, rapor ve öneriler

![Hız raporu](assets/speeds.tr.png)

**Nedir?** İndirme, yükleme, ping ve hat doluyken ping ölçümü. Üç saatte bir kendiliğinden ya da tek tıkla yapılır, sonuçlar saklanır.

**Ne işe yarar?** Hattının yavaş olduğunu sağlayıcına kanıtlayabilirsin. Yavaşlığın VPN'den mi, Wi-Fi'dan mı yoksa akşam yoğunluğundan mı geldiğini görürsün.

**Nasıl kullanılır?** Paneldeki hız satırına tıkla. **Hız raporu** grafiği, VPN açık ve kapalı ortalamaları ve günün saatlerini karşılaştırır; kopyalayabilir ya da CSV olarak kaydedebilirsin. **Ayarlar** → **Sözleşmemdeki hız** bölümüne hızını yazarsan SysNet neyin "yavaş" sayılacağını bilir.

![Bağlantı raporu](assets/report.tr.png)

Sonuç düşük çıkarsa SysNet üç dakika sonra yeniden ölçer ve ancak hâlâ düşükse haber verir. **Bağlantı raporu** o zaman durumuna uygun öneriler gösterir: Wi-Fi bandı ve sinyali, güç tasarrufu, kablo, VPN, bufferbloat.

<details><summary><b>Ayrıntılar</b></summary>

- Otomatik test, hattı kimse kullanmıyorken başlar; kotalı bağlantılarda yapılmaz. Sıklığını değiştirmek veya kapatmak için: **Ayarlar** → **Otomatik hız testi**.
- **Hat doluyken ping**, hat tam kapasite çalışırken ölçülür. Normalden çok yüksekse evde biri bir şey indirdiğinde görüşmelerin ve oyunların takılır (bufferbloat).
- Sözleşme hızını girmediysen "düşük", her zamanki hızının yarısının altı demektir. Yalnızca aynı koşullarda yapılan testler karşılaştırılır.
- 100 Mbps'lik bir hatta tek bir test yaklaşık 100 MB indirir, buna yükleme de eklenir. Toplam hiçbir zaman 750 MB'ı pek aşmaz. Kotan sınırlıysa daha uzun bir aralık seç.

![Geçmiş penceresi](assets/history.tr.png)

</details>

## İnterneti hızlandırma

![İnterneti hızlandır penceresi](assets/boost.tr.png)

**Nedir?** Bu bilgisayarda interneti yavaşlatabilecek ayarların listesi. Her birinin kutucuğu, açıklaması ve geri alma yolu var.

**Ne işe yarar?** Hattının zaten verebildiği hızı tam olarak kullanırsın. **Hiçbir ayar hattını sözleşmendeki hızın üzerine çıkarmaz.** En çok fark yaratanlar genellikle kablo, 5 GHz Wi-Fi ve yakındaki bir VPN sunucusudur.

**Nasıl kullanılır?** Menü → **İnterneti hızlandır**.

1. Önce bir hız testi yap ki karşılaştıracağın bir sonuç olsun.
2. **Önerilenleri seç**'e, sonra **Uygula**'ya bas. SysNet yalnızca senin bilgisayarına uygun olanları önerir.
3. İki hız testi daha yap. **İşe yaradı mı?** bölümü öncesini ve sonrasını yüzde olarak gösterir ve internetin hızlanıp hızlanmadığını söyler. Yalnızca aynı koşullarda yapılan testler karşılaştırılır: VPN açık veya kapalı, Wi-Fi veya kablo.
4. Fark yoksa ya da yavaşladıysa **Hepsini geri al** tam olarak önceki değerlere döner.

| Ayar | Ne yapar? | Bilmen gereken |
|---|---|---|
| Wi-Fi güç tasarrufunu kapat | Wi-Fi kartı paketler arasında uykuya geçmez | Linux dizüstülerde çoğu zaman en büyük farkı bu yaratır; biraz daha pil harcar |
| Bu Wi-Fi ağında yalnızca 5 GHz kullan | Yavaş olan 2,4 GHz bandına düşmez | Yalnızca bu ağ için geçerlidir, menzili daha kısadır. Bağlanamazsa SysNet kendisi geri alır. |
| NordVPN'i NordLynx ile bağla | OpenVPN yerine WireGuard kullanır | Bir sonraki bağlanışında geçerli olur. Yalnızca Linux'ta, NordVPN kuruluysa |
| Güç tasarrufu modundan çık | Dengeli moda döner | Daha fazla pil harcar |
| Hızlı hatlar için daha büyük ara bellek | Aynı anda daha çok veri yolda olabilir | Hızlı hatlarda ve uzaktaki sunucularda fark eder |
| Yüklemede BBR kullan | Gönderme hızını farklı bir yöntemle ayarlar | Deneme amaçlı: Wi-Fi'da daha yavaş kalabilir |
| Paketler fazla büyükse küçült | Sayfalar yarıda kalıyorsa Linux daha küçük paketler dener | Deneme amaçlı, daha çok VPN kullanırken |
| Windows tam hızda veri alabilsin | Auto-tuning'i yeniden açar | Yalnızca Windows. Bazı hızlandırma programları bunu kapatır |

Ayarlar bilgisayarı yeniden başlatsan da geçerli kalır. Windows'ta iki ayar bulunur: Wi-Fi güç tasarrufu ve auto-tuning.

<details><summary><b>Tam olarak neler değişiyor?</b></summary>

| Ayar | Değişen yer |
|---|---|
| Wi-Fi güç tasarrufu | `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` ve `iw dev … set power_save off`; Windows'ta etkin güç planı |
| 5 GHz | `nmcli connection modify … 802-11-wireless.band a` |
| NordLynx | `nordvpn set technology nordlynx` |
| Güç tasarrufu modu | masaüstü ayarlarındaki anahtarın aynısı |
| Ara bellek | `net.core.rmem_max`, `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`. Değerler yalnızca yükseltilir, düşürülmez |
| BBR | `net.ipv4.tcp_congestion_control = bbr` |
| Paket boyutu | `net.ipv4.tcp_mtu_probing = 1` |
| Auto-tuning | `netsh interface tcp set global autotuninglevel=normal` |

</details>

## Trafik raporu

![Trafik raporu](assets/traffic.tr.png)

**Nedir?** Verilerinin dökümü: siteye, IP adresine, programa veya ülkeye göre. Yalnızca Linux'ta vardır.

**Ne işe yarar?** İnternet kotanı neyin bitirdiğini ve bir programın gereğinden fazla veri yükleyip yüklemediğini görürsün.

**Nasıl kullanılır?** Menü → **Trafik raporu**. Dönemi ve gruplamayı seç, sıralamak için sütun başlığına tıkla, istersen CSV olarak kaydet. TCP trafiğini çekirdek saydığı için sonuç neredeyse kesindir. UDP/QUIC yalnızca ayrıntılı görünüm açıkken adreslere göre ayrılır.

## Tarayıcı kaydı

![Tarayıcı kaydı](assets/browser.tr.png)

**Nedir?** Brave, Chrome, Chromium, Edge veya Vivaldi'nin birkaç dakika boyunca kendi bağlantılarını kaydetmesi.

**Ne işe yarar?** Tahmin etmek yerine sitenin tam adını öğrenirsin. Verilerini bir yere gönderen tarayıcı eklentilerini de yakalarsın.

**Nasıl kullanılır?** Menü → **Tarayıcı kaydı** → **Kaydederek başlat** (Linux). Tarayıcıyı ve 1-15 dakika arasında bir süre seç. Elle kaydetmek için (Windows'ta da) `brave://net-export` veya `chrome://net-export` sayfasını aç, "Strip private information" seçili kalsın ve kaydı başlat; SysNet dosyayı İndirilenler klasöründe bulur. Her sunucuyu, onu hangi sayfanın çağırdığını, hangi eklentinin nereye bağlandığını ve tarayıcının VPN'inin DNS'ini devre dışı bırakıp bırakmadığını görürsün. Elle kaydettiğin dosyayı işin bitince sil, çünkü girdiğin sayfaları içerir.

---

# Güvenlik

## Güvenlik puanı

![Güvenlik penceresi](assets/security.tr.png)

**Nedir?** 100 üzerinden puanlanan bir kontrol: güncellemeler, disk şifreleme, güvenlik duvarı, ağa açık servisler, SELinux veya AppArmor, ekran kilidi, Wi-Fi şifrelemesi, DNS sızıntısı, kill switch ve daha fazlası.

**Ne işe yarar?** Nelerin eksik olduğunu görür ve düzeltirsin.

**Nasıl kullanılır?** Menü → **Güvenlik puanı**. Bir satır seç; neden önemli olduğunu ve ne yapman gerektiğini oku. Bazılarını **Şimdi düzelt** düğmesiyle SysNet kendisi düzeltir. Puana yalnızca SysNet'in okuyabildikleri dahildir; yüksek puan kesin güvenlik anlamına gelmez.

## Kill switch

**Nedir?** VPN koparsa, geri gelene kadar programların interneti kesilir. Yalnızca Linux'ta vardır.

**Ne işe yarar?** Gerçek IP adresin birkaç saniyeliğine bile görünmez.

**Nasıl kullanılır?** Önce VPN'e bağlan, sonra Menü → **Kill switch**. Açık olduğunu VPN ışığının çevresindeki halkadan anlarsın. Bilgisayarı yeniden başlatsan da geçerli kalır. Ev ağın çalışmaya devam eder. Sanal makineler ve konteynerler bu korumanın dışındadır. **Otel veya kafe Wi-Fi'ında oturum açmadan önce kapat.**

## Yeni programlar

![İnternete çıkan programlar](assets/programs.tr.png)

**Nedir?** İnternete en az bir kez çıkmış tüm programların listesi; paketleri, dosyaları ve veri miktarlarıyla birlikte.

**Ne işe yarar?** Yeni bir program internete çıktığında hemen haberin olur.

**Nasıl kullanılır?** SysNet bir gün boyunca kullandığın programları öğrenir, sonra internete ilk kez çıkan her programı bildirir. Liste **İnternete çıkan programlar** sekmesindedir. "Paketi yok" yazan, kendi indirdiğin bir program olabilir; tanımıyorsan incele.

## Ev ağı

![Ev ağındaki cihazlar](assets/network.tr.png)

**Nedir?** Ağındaki tüm cihazlar: yerel IP, işletim sistemi, üretici ve ad.

**Ne işe yarar?** Wi-Fi'ına bağlanan yabancı bir cihazı fark edersin.

**Nasıl kullanılır?** Paneldeki **LAN** satırına tıkla. SysNet 15 dakikada bir ağa bakar ve yeni cihazları bildirir. Yeni bir ağa bağlandığında önce o ağın sana ait olup olmadığını sorar; hayır dediğin ağı hiçbir zaman taramaz. **Bunu yalnızca kendi ağında kullan**, yurt veya iş yeri ağında değil. İşletim sistemi dikkatli bir tahmindir; SysNet port taramaz ve cihazlara giriş yapmayı denemez. NordVPN engelliyorsa: `nordvpn set lan-discovery on`.

## Güvenlik takibi: kendiliğinden başlayanlar, kamera, USB, girişler

Menü → **Kendiliğinden başlayanlar**, **Kamera ve mikrofon**, **USB cihazları** veya **Girişler**. Saldırganların geride bıraktığı izleri kaydeden dört liste. **SysNet ilk bakışta yalnızca öğrenir, sonra yeni olan her şeyi bildirir.** Her listenin bildirimini ayrı ayrı açıp kapatabilirsin.

### Kendiliğinden başlayanlar

![Kendiliğinden başlayanlar](assets/autostarts.tr.png)

**Nedir?** Sen bir şey yapmadan çalışan her şey: otomatik başlatma dosyaları; systemd servisleri, zamanlayıcıları ve soketleri; cron görevleri; `.bashrc` gibi kabuk dosyaları; SSH anahtarları; `ld.so.preload`; çekirdek modülleri; udev ve PAM kuralları. Günde bir kez de, kim çalıştırırsa çalıştırsın root yetkisi alan programlar (SUID) kontrol edilir. Windows'ta Run anahtarları, başlangıç klasörü, servisler, zamanlanmış görevler ve Winlogon izlenir.

**Ne işe yarar?** Zararlı yazılımlar bilgisayar yeniden başladığında da çalışabilmek için buralara bir iz bırakmak zorundadır. Güvenlikte buna kalıcılık (persistence) denir.

**Nasıl kullanılır?** Yeni kayıtlar en üstte görünür. **Olağan dışı** işareti, `curl … | sh` gibi komutları veya `/tmp` içindeki dosyaları gösterir; bu bir ipucudur, kanıt değildir. Her satırda araştırabileceğin bir [MITRE ATT&CK](https://attack.mitre.org/) numarası vardır. Kayıt sana aitse **Bunları tanıyorum**'a bas. Eski değişiklikler **Değişiklikler** bölümünde durur.

Kurulu bir pakete ait kayıtlar için bildirim gelmez; ama dosya sonradan değiştirilmişse gelir. Yani `/etc/profile` dosyasına eklenen bir satır ya da `chmod u+s /usr/bin/bash` komutu sana bildirilir.

### Kamera ve mikrofon

![Kamera ve mikrofon](assets/camera.tr.png)

**Nedir?** Kamerayı ve mikrofonu hangi programın, ne zaman ve ne kadar süre kullandığı. SysNet kaydedilen görüntüyü veya sesi hiçbir zaman görmez.

**Ne işe yarar?** Sana sormadan dinleyen bir programı fark edersin. Bir program bunları ilk kez kullandığında bildirim gelir.

### USB

![USB cihazları](assets/usb.tr.png)

**Nedir?** Hangi cihazın ne zaman takıldığı.

**Ne işe yarar?** Bir USB bellek kendini klavye gibi tanıtıp bilgisayara komut yazabilir (BadUSB). Bu yüzden klavye olarak görünen yeni bir cihazda açık bir uyarı alırsın.

### Girişler

![Girişler](assets/logins.tr.png)

**Nedir?** Oturum açma ekranında, `sudo` komutunda ve SSH'de girilen yanlış şifreler ile tüm SSH girişleri. Yalnızca Linux'ta vardır.

**Ne işe yarar?** Birinin şifreni denediğini fark edersin. 10 dakikada 5 yanlış şifre girildiğinde ya da yeni bir adresten SSH ile giriş yapıldığında bildirim gelir.

## Virüs koruması: indirilenler, tarama, karantina

![Virüs koruması](assets/protection.tr.png)

**Nedir?** Kendi virüs laboratuvarı olduğunu iddia etmeyen, bunun yerine iyi tarayıcıları birlikte çalıştıran bir koruma: Linux'ta ClamAV, Windows'ta Microsoft Defender (ya da hangi antivirüs kuruluysa), bilinen zararlı yazılımların listesi, SysNet'in kendi analizi ve anahtar girersen VirusTotal.

**Ne işe yarar?** İndirdiğin dosya, sen açamadan incelenmiş olur.

**İndirdiğin dosyaya ne olur?**

1. İndirme biter bitmez dosya izole bir klasöre taşınır. Orada hiç kimse çalıştıramaz.
2. SysNet dosyayı ayrı bir işlemde inceler. Linux'ta bubblewrap kuruluysa bu işlem internete çıkamaz ve dosyalarını göremez. Sahte uzantılara (`fatura.pdf.exe`), paketlenmiş koda, makrolara, saldırgan komutlarına, arşivlerin içindeki programlara ve daha fazlasına bakılır.
3. Virüs tarayıcısı çalışır ve dosya bilinen zararlı yazılım listesiyle karşılaştırılır.
4. Dosyanın parmak izi VirusTotal'e sorulur. VirusTotal dosyayı hiç görmemişse ve sen izin verdiysen 100 MB'a kadar olan programlar, betikler ve program arşivleri yüklenir; VirusTotal bunları kendi sandbox ortamında çalıştırır. Belgeler için ayrı bir izin gerekir. **Yalnızca hash gönder** açıksa hiçbir dosya yüklenmez.
5. Açtıysan, program bu bilgisayardaki [sandbox'ta](#sandbox-program-çalışınca-ne-yapıyor) çalıştırılıp izlenir.
6. **Temizse** aynı adla İndirilenler klasörüne döner ve haber alırsın. **Şüpheliyse** kararını bekler. **Zararlıysa** karantinaya gider.

**Nasıl kullanılır?** Menü → **Virüs koruması**. **Tarama** sekmesinde hızlı tarama, tam tarama ve tek bir klasörü ya da dosyayı tarama seçenekleri vardır. **Karantina** sekmesinden dosyaları geri yükleyebilir ya da kalıcı olarak silebilirsin.

![Virüs koruması ayarları](assets/protection-settings.tr.png)

| Ayrıca izlenenler | Nasıl? |
|---|---|
| Masaüstüne, geçici klasörlere ve otomatik başlatmaya eklenen yeni programlar | 4 saniyede bir |
| Sistem klasörleri dışından başlatılan programlar | 3 saniyede bir, her program bir kez |
| USB bellekler | takıldığında taranır |
| Fidye yazılımları | Belgeler, Resimler ve masaüstünde birer gizli tuzak dosyası. Değiştirildikleri anda alarm verilir |
| Tüm bilgisayar | haftada bir, fişe takılıyken hızlı tarama |

**Otomatik müdahale, sen açana kadar kapalıdır.** O zamana kadar SysNet yalnızca haber verir. Tek istisna indirilen dosyalardır: Bilinen bir zararlı yazılımsa karantinaya alınır. **SysNet kendiliğinden müdahale edebilsin** ayarını açarsan, uzaktan yönetilen komut satırı gibi güçlü bir saldırı işaretinde SysNet programı durdurur ve dosyasını karantinaya alır. Sistem programlarına ve masaüstüne hiçbir zaman dokunmaz. Bunu bir alarmın içinden elle de yapabilirsin: **Durdur, karantinaya al**.

<details><summary><b>VirusTotal: anahtar, sınırlar ve gizlilik</b></summary>

- [virustotal.com](https://www.virustotal.com/gui/my-apikey) adresinde ücretsiz bir hesap açman gerekir. Ücretsiz anahtar kişisel kullanım içindir; dakikada 4, günde 500 sorguya izin verir. SysNet bu sınırlara uyar.
- Anahtarın masaüstünün anahtarlığında ya da yalnızca senin okuyabildiğin bir dosyada saklanır.
- **Önce yalnızca dosyanın parmak izi gönderilir.** Bu, dosyadan hesaplanan bir sayıdır (SHA-256 hash'i); bundan dosyanın içeriğine ulaşılamaz. Bilinen programların çoğu için bu yeterlidir.
- **Yüklediğin dosyaları başkaları da görebilir:** VirusTotal bunları iş ortaklarıyla paylaşır. Dosyanın adı hiçbir zaman gönderilmez. Neyin gönderileceğini Menü → **VirusTotal** altındaki dört seçenek belirler:

| Seçenek | Başlangıçta | Ne yapar? |
|---|---|---|
| **Yeni dosyaları VirusTotal'e sor** | anahtar girince açık | Hash'i gönderir |
| **Yalnızca hash gönder, dosyayı asla yükleme** | kapalı | Açıkken şüpheli olanlar dahil hiçbir dosya yüklenmez; alttaki iki seçenek devre dışı kalır. |
| **Tanınmayan programları, betikleri ve arşivleri yükle** | açık | VirusTotal'in hiç görmediği dosyaları yükler. Arşivler ancak içinde program varsa ve hiç belge yoksa yüklenir. |
| **Belgeleri ve diğer arşivleri de yükle** | kapalı | Belgeleri, resimleri, bunları içeren ya da içine bakılamayan arşivleri de yükler. Bu izin yoksa şüpheli bir belge bile bilgisayarından çıkmaz. |

- Anahtarın yoksa **VirusTotal'de göster** düğmesi dosyanın sayfasını tarayıcında açar.

</details>

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

- **ESET veya Avast'ın yerini tutmaz.** SysNet'in virüs laboratuvarı ve çekirdekte çalışan bir sürücüsü yok. Yeni bir dosyayı açıldığı anda değil, birkaç saniye sonra fark eder; web sitelerini ve e-postaları süzmez. Windows'ta bunu Defender yapmaya devam eder, onu açık bırak.
- **SysNet'in kendi analizi bir dosyaya "zararlı" demez,** en fazla "şüpheli" der. Kesin kararı tarayıcılar ve listeler verir.
- **Yanlış alarm olabilir,** özellikle küçük ve imzasız programlarda. **Yine de dosyayı ver** dersen SysNet bunu hatırlar.
- `clamd` servisi çalışmıyorsa ClamAV her taramada yarım dakikaya kadar süre ve 1 GB'tan fazla bellek ister. E-posta eklerinde ve bilinen zararlı yazılımlarda iyidir, yepyeni olanlarda daha zayıftır.
- İndirilenler klasöründeki bir belgeyi düzenleyip yeniden kaydedersen yerinde kalır, yeniden alınmaz.

</details>

## Sandbox: Program çalışınca ne yapıyor?

![Sandbox sonucu](assets/sandbox.tr.png)

**Nedir?** İndirdiğin programın önce yalıtılmış bir ortamda kendiliğinden çalıştırılması ve bu sırada yaptıklarının kaydedilmesi. Docker ve Flatpak'ın kullandığı yöntemin aynısıdır. Linux'ta çalışır.

**Ne işe yarar?** Virüs tarayıcıları bildikleri dosyaları tanır. Sandbox ise programın **ne yaptığına** bakar: Dışarıya reverse shell açıyor mu? Başka dosyalar oluşturuyor mu? Şifrelerine ulaşmaya çalışıyor mu?

**Nasıl kullanılır?** Başlangıçta kapalıdır. Menü → **Sandbox** → **İndirilen programları önce sandbox'ta çalıştır**. Eksik programlar varsa (`bubblewrap`, `strace`) SysNet tek düğmeyle kurar. Bundan sonra indirdiğin her program, sana ulaşmadan önce en fazla 45 saniye izlenir. Tek bir dosyayı denemek için **Dosyalar** sekmesinde onu seç ve **Sandbox'ta çalıştır**'a bas.

| Program orada ne görür? | Aslında ne var? |
|---|---|
| İçinde belgeler, SSH anahtarı ve kayıtlı şifreler olan bir ev klasörü | Hepsi uydurma yemdir. Senin dosyaların orada yoktur |
| İnternet: Her site var, her adres yanıt veriyor | Sahte bir ağ. Dışarıya tek bir bayt bile çıkmaz |
| Kurulu programların | Gerçek ama yalnızca okunabilir |
| Ekran, masaüstü, kamera, diğer programlar | Yok |

| SysNet neye bakar? | Örnek |
|---|---|
| **Reverse shell** | Program bir adrese bağlanınca sahte sunucu ona küçük bir hesap sorusu gönderir. Yalnızca gerçek bir komut satırı doğru yanıtı verir; yani bu bir tahmin değil, kanıttır |
| **Arka kapı** | Açtığı porta bağlanan biri komut çalıştırabiliyor mu? |
| **Bağlantılar** | Hangi adlara ve adreslere, hangi porttan, kaç kez |
| **Dosyalar** | Neleri oluşturdu, değiştirdi, sildi; indirdiği bir programı çalıştırdı mı |
| **Fidye yazılımı** | Yem belgeler değişti mi? |
| **Hırsızlık** | Yem şifreleri ve anahtarları okudu mu? |
| **Kalıcılık** | Otomatik başlatmaya, `.bashrc` dosyasına veya cron'a kendini yazdı mı? |
| **Gizlenme** | Kendi dosyasını siliyor mu, izlendiğini kontrol ediyor mu, uzun süre bekliyor mu? |

Şüpheli bir davranış görülürse dosya izole klasörde kalır ve kararı sen verirsin. Tarayıcıların zararlı dediği dosyalar hiç çalıştırılmaz.

<details><summary><b>Ne kadar güvenli ve neleri göremez?</b></summary>

- **Ayrı bir bilgisayar değildir.** Sandbox, Docker gibi bu bilgisayarın çekirdeğini kullanır. SysNet tehlikeli sistem çağrılarını kapatır, yetkileri alır, belleği ve süreyi sınırlar. Yine de çekirdekte henüz kapatılmamış bir açığı bilen bir program dışarı çıkabilir. Sistemini güncel tut. Zararlı olduğunu zaten bildiğin dosyaları burada deneme; onun için ayrı bir sanal makine gerekir.
- **Sakin bir program temiz olduğunu kanıtlamaz.** 45 saniyeden uzun bekleyebilir, izlendiğini fark edebilir ya da yalnızca belirli bir bilgisayarda çalışabilir. Bu yüzden SysNet hiçbir zaman "temiz" demez, "bu sürede şüpheli bir şey yapmadı" der.
- **Pencereli programlarda** ekran olmadığı için yalnızca ilk adımlar görülür.
- **Çalıştırılabilenler:** 64 bit Linux programları, AppImage dosyaları, kabuk ve Python betikleri, `.desktop` kısayolları ve Java kuruluysa `.jar` dosyaları. Windows programları (`.exe`), `.rpm` ve `.deb` paketleri ve belgeler çalıştırılmaz.
- **Nerede çalışır?** Fedora'da ek ayar gerekmez. Ubuntu 24.04'ten beri böyle yalıtılmış ortamları yalnızca root'a açar; orada SysNet sistemin izin vermediğini söyler ve hiçbir şey çalıştırmaz.
- **Windows'ta** SysNet dosyayı **Windows Sandbox** içinde açabilir: tek kullanımlık, ağı kapalı bir Windows. İçeriyi SysNet göremez, sen izlersin. Windows'un Pro sürümünü ve bu özelliğin açık olmasını gerektirir; bu bölüm henüz gerçek bir bilgisayarda denenmedi.
- **Nasıl test ediliyor?** Her değişiklikte sandbox'ta reverse shell, arka kapı, fidye yazılımı, şifre hırsızı ve madenci gibi davranan programlar çalıştırılır; bir başka program da dışarı çıkmayı dener. Bu testler Ubuntu'da ve SELinux açık gerçek bir Fedora'da yapılır ([test](tests/test_box.py)).

</details>

## Alarmlar: sızma belirtileri

![Alarmlar](assets/alarms.tr.png)

**Nedir?** SysNet, bilgisayarda olup bitenleri saldırganların genellikle geride bıraktığı izlerle (IoC, indicators of compromise) karşılaştırır ve benzerlik bulursa seni uyarır.

**Ne işe yarar?** Bir sızmayı haftalar sonra değil, olurken öğrenirsin.

**Nasıl kullanılır?** Kendiliğinden çalışır. Menü → **Alarmlar**. Menü düğmesindeki kırmızı veya sarı nokta yeni bir alarm olduğunu gösterir. Bir satır seçtiğinde ne anlama geldiğini, saldırı değilse ne olabileceğini ve hangi programın başlattığını okursun. **Bunu tanıyorum** dersen aynı olay için bir daha uyarı gelmez. **Adresi engelle** bağlantıyı keser (Linux).

| Ne için uyarır? | Örnekler |
|---|---|
| Uzaktan yönetilen komut satırı | Ağ bağlantısına bağlanmış bir komut satırı (reverse shell) |
| Saldırgan komutları | `/etc/shadow` dosyasını okumak, SUID programları aramak, `curl … \| sh`, kodlanmış PowerShell, güvenlik duvarını veya Defender'ı kapatmak, günlükleri ya da geri yükleme noktalarını silmek, arka planda çalışan mimikatz, linpeas, nmap |
| Sistemi tanımaya çalışan biri | `whoami`, `uname`, `ps`, `ip a`, `/etc/passwd` gibi komutların birkaç dakika içinde art arda ve senin yazmadığın hâlde çalışması |
| Bağlantılar | Bilinen komuta sunucuları (C2), 4444, 1337 ve 31337 gibi portlar, madencilik havuzları, `/tmp` içinden internete çıkan programlar, düzenli bağlantılar (beaconing), bir saatte tek bir adrese alışılmadık biçimde 1 GB'tan fazla veri gönderilmesi |
| Açık portlar | Böyle bir portta bağlantı bekleyen program |
| Kılık değiştiren programlar | Adı `svchost` veya `kworker` olan ama başka bir yerde duran ya da dosyası silinmiş programlar |
| Şifre hırsızları | Kayıtlı tarayıcı şifrelerini, SSH anahtarlarını veya `/etc/shadow` dosyasını açması için bir neden olmayan program (Linux'ta, ayrıntılı görünüm açıkken) |
| Bilgisayarın durumu | 5 dakika boyunca %90 işlemci kullanımı, her zamankinden çok daha fazla RAM kullanan program, dolmak üzere olan bellek, 90 °C ve üzeri sıcaklık |

**Kendi terminalinde yazdığın komutlar yalnızca kaydedilir, uyarı gelmez.** Böylece nmap veya Metasploit ile rahatça çalışabilirsin. Onlar için de uyarı istersen **Kendi terminalim için de uyar**'ı işaretle.

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

- **Alarm olmaması güvende olduğun anlamına gelmez.** Kurallar yaygın araçları ve yöntemleri bilir. Kendi aracını yazan ve SysNet'i tanıyan biri bu kurallardan kaçabilir.
- **Alarm da tek başına kanıt değildir.** Kurulum programları, yedekleme araçları ve sistem yöneticileri de benzer şeyler yapar. Bu yüzden her alarm zararsız açıklamayı da yazar.
- **Linux'ta ayrıntılı görünüm açıkken** çekirdek, başlayan her programı SysNet'e bildirir; saniyenin binde biri kadar süren bir komut bile fark edilir. Ayrıntılı görünüm kapalıyken ve Windows'ta SysNet saniyede bir bakar ve çok kısa süren komutları kaçırır.
- **Neler saklanır?** Yalnızca bir kurala uyan komutlar, içlerindeki şifreler karartılarak saklanır. Diğerleri hemen unutulur.
- Komuta sunucularının listesi günde bir kez [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) kaynağından indirilir ve karşılaştırma senin bilgisayarında yapılır.

</details>

## Erişimler: Hangi program neye ulaştı?

![Erişimler](assets/access.tr.png)

**Nedir?** Her program için bir satır: internette kaç adrese bağlandığı ve ne kadar veri kullandığı, kamera, mikrofon, konum (Windows), şifre ve anahtar dosyaları, kendiliğinden başlayıp başlamadığı. Altta, seçtiğin programın geçmişi görünür.

**Ne işe yarar?** "Bu program neden tarayıcı şifrelerimi okuyor?" sorusunun yanıtı buradadır.

**Nasıl kullanılır?** **Gizli dosyalara erişim**. Olağan dışı olanlar en üstte durur. SysNet; tarayıcı şifrelerini ve oturumlarını, SSH ve GPG anahtarlarını, şifre kasalarını, bulut ve Git erişim bilgilerini, kripto cüzdanlarını ve `/etc/shadow` dosyasını izler. Bir dosyanın açıldığını görür, içeriğini görmez. Linux'ta ayrıntılı görünüm gerekir. Windows, bir dosyayı kimin açtığını sıradan kullanıcılara söylemez.

## Olay günlüğü

![Olay günlüğü](assets/events.tr.png)

**Nedir?** Sistemin kendi tuttuğu günlük. Windows Olay Görüntüleyicisi'ne benzer ama ne yazdığını anlayabilirsin. Linux'ta systemd journal'ı, Windows'ta olay günlüğünü okur.

**Ne işe yarar?** Bir şeyin neden çalışmadığını bulursun. Yanlış şifreleri, yeni kullanıcıları, yeni servisleri, silinen günlükleri ve Microsoft Defender'ın bulduklarını görürsün.

**Nasıl kullanılır?** **Olay günlüğü**. Güvenlik, hatalar, uyarılar ya da hepsi arasından seç ve dönemi belirle. Yaklaşık 30 tür kayıt sade bir dille açıklanır; sarı olanlar bir saldırının izi olabilir. Solda, Olay Görüntüleyicisi'ndeki gibi günlüğün bir bölümünü seçebilirsin: güvenlik, çekirdek, servisler, güncellemeler, ağ, uzaktan erişim ve diğerleri. **Dosya olarak kaydet** CSV dosyası oluşturur. **Bu tekrarlanırsa alarm ver…** seçtiğin kayıttan bir kural yapar. Windows'ta "Security" günlüğünü yalnızca yöneticiler okuyabilir.

## Kendi alarm kurallarım

![Kendi kurallarım](assets/rules.tr.png)

**Nedir?** Kendi "şu olduğunda bana haber ver" listen. İki kural baştan hazır gelir: yeni kullanıcı oluşturulması ve birine yönetici yetkisi verilmesi.

**Ne işe yarar?** Yalnızca SysNet'in bildiği belirtileri değil, senin için önemli olanları da öğrenirsin.

**Nasıl kullanılır?** **Kurallarım** → **Yeni kural…** ya da **Hazır kurallar…**. Olayı seç, içinde ne geçmesi gerektiğini yaz ve önemini belirle. `*` herhangi bir metnin yerine geçer, `|` "veya" anlamına gelir.

| Olay | Örnek |
|---|---|
| Yeni kullanıcı, yeni yönetici | SysNet kapalıyken eklenenler de yakalanır |
| Yanlış şifre | 5 dakikada 3 kez |
| Sistem günlüğünde bir kayıt | `sshd*Accepted*` |
| Komut, program | `nmap *\|hydra *` |
| Bağlantı | `* RU`: Rusya'ya giden her bağlantı |
| Yeni açılan port, kendiliğinden başlayan yeni kayıt, USB cihazı, şifre dosyalarına erişim | |
| İşlemci, bellek, sıcaklık, disk | 10 dakika boyunca %95'in üzerinde |
| Dosya veya klasör | `/etc/ssh` ya da web siten: eklenen, değişen, silinen dosyalar |

**Yapılacak işlem** yalnızca haber vermek olmak zorunda değil. Kural programı durdurabilir, dosyasını karantinaya alabilir ya da adresi bir gün engelleyebilir. Bunun için **SysNet kendiliğinden müdahale edebilsin** ayarı açık olmalı; adres engellemek ayrıca şifreni ister. Kuralı önce **Yalnızca haber ver** ile dene.

## Güncellemeler

![Güncellemeler](assets/updates.tr.png)

**Nedir?** Sistem, programlar ve SysNet için bekleyen güncellemelerin listesi.

**Ne işe yarar?** Saldırıların çoğu, güncellemesi çoktan yayımlanmış açıkları kullanır.

**Nasıl kullanılır?** **Güncellemeler**. SysNet günde bir kez kontrol eder ve bekleyen güvenlik güncellemesi varsa haber verir. **Hepsini kur** ya da **Yalnızca güvenlik** (Fedora) şifreni ister ve `dnf` veya `apt` komutunu çalıştırır; SysNet'i kapatsan da kurulum sürer. Windows'ta programları `winget` ile kurar, Windows'un kendi güncellemeleri için Windows Update'i açar. Sen tıklamadan hiçbir şey kurulmaz. SysNet'in yeni sürümü çıktığında yalnızca haber verilir ve indirme sayfası açılır.

## Sıkılaştırma

![Sıkılaştırma](assets/hardening.tr.png)

**Nedir?** Varsayılan olarak açık bırakılan zayıf noktaları kapatan ayarların listesi (hardening): Linux'ta yaklaşık 20, Windows'ta 18 madde. Kendi puanı vardır.

**Ne işe yarar?** Bir saldırıyı daha başlamadan zorlaştırır.

**Nasıl kullanılır?** **Sistemi sıkılaştır**. Her madde ne işe yaradığını ve hangi durumda sorun çıkarabileceğini yazar. İşaretleyip **Uygula**'ya bas. İşareti kaldırırsan ayar eski hâline döner. Senin karar vermen gerekenler, örneğin SSH'ye şifresiz giriş, kopyalayabileceğin bir komut olarak gösterilir.

- **Linux:** çekirdek bilgileri, eBPF, başka programların belleğini okuma, bağlantı dosyalarıyla yapılan hileler, ağdan gelen yönlendirmeler, ev klasörü ve anahtar izinleri, SSH, otomatik güncelleme, gereksiz servisler, işlemci açıkları, otomatik oturum açma, DNS, USBGuard.
- **Windows:** Kullanıcı Hesabı Denetimi, SMB 1, Uzak Masaüstü, otomatik çalıştırma, LLMNR, saklanan şifrelerin korunması, bellek bütünlüğü, PowerShell kaydı, güvenlik duvarı, SmartScreen, dosya uzantıları. Windows, tüm bilgisayarı etkileyen her değişiklikten önce sana sorar.

## Yedekleme: sistem imajı, dosyalar, Drive, sunucu, USB

![Yedekleme](assets/backup.tr.png)

**Nedir?** Bir kez plan oluşturduktan sonra kendiliğinden çalışan yedekleme. Açık olup olmadığını **Güvenlik** penceresinin en üstünde görürsün.

**Ne işe yarar?** Bozulan diske, çalınan bilgisayara, fidye yazılımına ve yanlışlıkla sildiğin dosyalara karşı seni korur.

**Nasıl kullanılır?** Menü → **Dosyalarını yedekle** → **Yeni plan**. Planın önündeki kutucukla onu açıp kapatabilirsin.

![Yedekleme planı](assets/backup-plan.tr.png)

| Neyi? | Ne elde edersin? |
|---|---|
| **1. Sistemin tam imajı** | Linux'ta, USB bellekten başlatılan ve boş bir diske bile her şeyi geri yükleyen tek bir ISO dosyası. Planı kaydettiğinde ilk imaj hemen hazırlanmaya başlar. Windows'ta ise Windows'un kendi sistem görüntüsü alınır. |
| **2. Tüm dosyalarım** | Ev klasörün; önbellekler ve çöp kutusu hariç |
| **3. Seçtiğim klasörler** | Yalnızca eklediğin klasörler |

| Yöntem | Ne için uygun? |
|---|---|
| **Akıllı** | Dosyalar için en iyi seçim: Yalnızca değişenler kopyalanır, eski sürümler saklanır ([restic](https://restic.net)) |
| **Her seferinde tek dosya** | ZIP ya da şifreli arşiv (`.tar.gz.gpg`, Linux) |
| **Birebir kopya** | USB diskte normal dosyalar. Değişen ve silinen dosyalar `older` klasörüne taşınır |

| Hedef | Bilmen gereken |
|---|---|
| **Yalnızca bu bilgisayar** | Linux'ta sistem imajı içindir, her zaman en yenisi saklanır. Dışarıda bir kopya olana kadar SysNet sarı bir not gösterir ve iki haftada bir hatırlatır. |
| **USB disk** | SysNet diskini tanır. Yedek zamanı geldiğinde disk takılı değilse takmanı ister, taktığında kendiliğinden başlar. |
| **SSH ile bağlanılan sunucu** | Şifreyle değil, SSH anahtarınla bağlanır. **Bağlantıyı test et** düğmesi sunucunun parmak izini gösterir ve bir kez onayını ister. |
| **Google Drive** | İzni tarayıcında verirsin. SysNet orada yalnızca kendi oluşturduğu dosyaları görebilir. |
| **Proton Drive** | [Proton'un kendi programıyla](https://developer.proton.me/drive-cli) çalışır; SysNet sana sorup indirir. Girişi tarayıcında yaparsın. Proton dosyaları senin bilgisayarında şifreler, kendisi de okuyamaz. |
| **Başka bir klasör** | Ağ diski, ikinci disk |

- **Sıklık:** sürekli (15 dakikada bir), her gün, her hafta veya her ay; istersen belirli bir saatte ya da yalnızca elle. Sistem imajı 12:30 civarında hazırlanır. Bilgisayar o saatte kapalıysa yedek, açıldığında alınır.
- **Saklanacaklar:** Başlangıçta 7 günlük, 4 haftalık ve 3 aylık yedek saklanır. İstersen **3 kopya** seçeneğini kullan: en yenisi, en çok bir haftalık olan ve en çok beş haftalık olan. Yeterince zaman geçtikten sonra en eskisi her zaman en az bir haftalıktır. **En fazla yer** ile GB sınırı koyabilirsin; sınır aşılırsa önce en eskiler silinir.
- **Ne kadar yer kaplar?** **Akıllı** yöntemde yalnızca değişenler saklandığı için on sürüm, tek bir sürümden pek fazla yer kaplamaz. **Her seferinde tek dosya** yönteminde her kopya tam boyutuyla yer kaplar.
- **Şifreleme** isteğe bağlıdır. Dosyalar bilgisayarından çıkmadan önce şifrelenir. Şifreyi bir yere yaz ve başka bir yerde sakla. **Şifre olmadan dosyaları hiç kimse geri getiremez.**
- **Geri yükleme:** **Geri yükle** sekmesinde bir tarih ve bir klasör seç. Hiçbir dosyanın üzerine yazılmaz.

<details><summary><b>Tüm sistemi ISO dosyasından geri yükleme (Linux)</b></summary>

1. ISO dosyasını USB belleğe yaz, örneğin Fedora Media Writer → **Select .iso file**. Bellekteki her şey silinir.
2. Bilgisayarı USB bellekten başlat ve ilk satırı seç: **Relax-and-Recover (BIOS or UEFI without Secure Boot)**. Secure Boot açıksa ikinci satırı seç. Hiçbir şey seçmezsen bilgisayar her zamanki gibi açılır.
3. `root` olarak giriş yap; şifre sorulmaz. `rear recover` yaz. **Bu komut bilgisayarın diskini siler** ve ardından sistemi geri yükler.
4. `reboot` yaz ve USB belleği çıkar.

ISO dosyasını [Relax-and-Recover](https://relax-and-recover.org) hazırlar. Bu bölümde her değişiklik yapıldığında GitHub tüm adımları baştan sona dener: Gerçek bir Fedora kendi imajını alır, imaj boş bir diskte başlatılır ve geri yüklenen sistemin aynı dosyalar ve paketlerle çalışması gerekir ([test](tests/image_vm.py)). Diskin şifreliyse geri yükleme sırasında yeni bir parola belirlemen istenir. Senin donanımın ise ayrı bir konu: Bilgisayarının USB bellekten açıldığını en az bir kez dene.

Şifrelenmemiş bir ISO, parola özetleri ve kayıtlı Wi-Fi şifreleri dahil sisteminin bildiği her şeyi içerir. Ev anahtarın gibi sakla. Şifrelediysen dosyanın adı `.iso.gpg` ile biter; önce başka bir bilgisayarda çözmen gerekir: `gpg -d -o system.iso DOSYA.iso.gpg`.

</details>

<details><summary><b>Dosyaları SysNet olmadan geri alma</b></summary>

- **Akıllı:** `restic -r KLASÖR snapshots`, ardından `restic -r KLASÖR restore latest --target geri`. Şifrelemeyi seçmediysen şifre `sysnet`'tir, çünkü restic her zaman bir şifre ister.
- **Şifreli arşiv:** `gpg -d DOSYA.tar.gz.gpg | tar xz`
- **ZIP ve birebir kopya:** Normal dosya gibi açılır.

</details>

<details><summary><b>Fidye yazılımı, Google Drive ve dikkat etmen gerekenler</b></summary>

- Bilgisayara sürekli takılı duran bir diski fidye yazılımı da şifreleyebilir. Haftada bir taktığın ikinci bir disk için ayrı bir plan oluştur.
- SysNet'in fidye yazılımı tuzağı alarm verdiğinde, sağlam kopyaların üzerine yazılmasın diye sen izin verene kadar tüm yedeklemeler durur.
- **Zararlı yazılımı haftalar sonra fark ettiysen** o gelmeden önceki bir kopyaya dön. Sistemi o tarihteki imajdan, belgelerini o tarihteki yedekten geri yükle; güvenmediğin programları geri yükleme. En eski kopyan ne kadar eskiyse o kadar iyi: En az bir aylık yedek sakla.
- **Disk şifrelemesi yedeğini şifrelemez.** Yalnızca bilgisayar kapalıyken diski korur. Diskten kopyaladığın dosya yeniden okunabilir hâle gelir. Bu yüzden Google Drive, sunucu ve evden çıkan USB diskler için **şifreleme** seçeneğini aç. Proton Drive istisnadır, dosyaları kendisi şifreler.
- **Bilgisayarında yer az mı?** İki plan oluştur: kişisel dosyaların hariç sistem imajı ve USB diske **Akıllı** yöntemle **Tüm dosyalarım**. İkincisi bu bilgisayarda neredeyse hiç yer kaplamaz ve ilk seferden sonra yalnızca değişenleri kopyalar.
- İmaj dosyaları büyüktür, ücretsiz bulut hesapları çoğu zaman yetmez. En kolayı exFAT veya ext4 biçimli bir USB disktir; FAT32, 4 GB'tan büyük dosyaları kabul etmez.
- Google Drive'a [rclone](https://rclone.org/drive/) ile bağlanılır. Kendi kimliğini (client ID) girmezsen rclone'un herkesle paylaşılan kimliği kullanılır; Google bu kimliği Nisan 2027'den itibaren çok yavaşlatacak. Kendi kimliğini almak ücretsizdir, nasıl yapılacağını [rclone.org](https://rclone.org/drive/#making-your-own-client-id) anlatır.
- Kotalı bir bağlantıdayken internet üzerinden yedekleme bekletilir. Pil %40'ın altındaysa tüm yedeklemeler bekler.
- Akıllı yedeklerin küçük bir bölümü ayda bir kez yeniden okunup doğrulanır.

</details>

## Önceki güne dönme: dün, geçen hafta, geçen ay

![Önceki güne dön](assets/snapshots.tr.png)

**Nedir?** Sistemin için bir zaman makinesi. SysNet sisteminin durumunu her gün kaydeder; btrfs sayesinde bu bir saniye sürer.

**Ne işe yarar?** Bir güncelleme, bir sürücü ya da yanlış bir kurulum sistemi bozduğunda veya günler önce yerleşmiş bir zararlı yazılım bulunduğunda sistemini eski hâline döndürürsün.

**Nasıl kullanılır?** Menü → **Önceki güne dön** → **Aç**. Gerektiğinde bir tarih seç, **Bu kayda dön**'e bas ve bilgisayarı yeniden başlat. Hepsi bir yeniden başlatma kadar sürer.

| | |
|---|---|
| **Eski hâline döner** | Programlar, güncellemeler, sürücüler, ayarlar, sistem şifreleri ve `/var` altındaki her şey (veritabanları, sanal makineler gibi) |
| **Olduğu gibi kalır** | `/home` içindeki kişisel dosyaların ve SysNet'in hazırladığı imajlar |
| **Saklanır** | 7 günlük, 4 haftalık ve 3 aylık kayıt; ayrıca SysNet ile kurulan güncellemelerden önceki son 3 kayıt. Elle aldığın kayıtlar sen silene kadar kalır. |

- **Fikrini mi değiştirdin?** Ayrıldığın sistem de saklanır (**geri dönmeden önce**). Onu seçip geri gelebilirsin.
- **Sistem hiç açılmıyor mu?** Bilgisayar açılırken Esc'e bas ya da Shift'i basılı tut. Menüde **SysNet: system of 2027-01-02 12:00** gibi satırlar göreceksin. Seçtiğin kayıtta her şey yolundaysa SysNet'i aç ve kalıcı olarak o kayda dön.
- **Ne kadar yer kaplar?** Başta hiç, sonrasında yalnızca değişenler kadar. Boş alan 20 GB'ın altına düşerse (küçük disklerde onda birin altına) en eski kayıtlar kendiliğinden silinir.

<details><summary><b>Neleri yapamaz?</b></summary>

- **Yedeğin yerini tutmaz.** Kayıtlar aynı diskte durur. Disk bozulursa ya da root yetkisi alan bir saldırgan silerse hepsi gider. Yedek almaya devam et.
- **Zararlı yazılım `/home` içinde de olabilir,** örneğin masaüstünün otomatik başlatma klasöründe. Önceki güne dönmek oraya dokunmaz. Döndükten sonra **Kendiliğinden başlayanlar**'a bak. Şüphen sürüyorsa dosyalarını o tarihten önceki bir yedekten geri yükle.
- **Alt bölümlere ayrılmış btrfs gerekir;** Fedora'nın standart kurulumu böyledir. Snapper kullanan sistemlerde (openSUSE) benzer bir özellik zaten vardır, SysNet onlara dokunmaz.
- **Nasıl test ediliyor?** GitHub'da gerçek bir Fedora yeni bir çekirdek kurar, eskisini kaybeder, bilerek bozulur ve önceki güne döner; ardından eskisi gibi çalışması gerekir. Açılış menüsünden dönme de denenir ([test](tests/snap_vm.py)).

</details>

---

# Sistem

Menü → **İşlemler** ya da paneldeki **Sistem** satırına tıkla.

## İşlemler ve canlı görünüm

![Sistem penceresi](assets/system.tr.png)

**Nedir?** btop tarzında bir görev yöneticisi: sıcaklıklarıyla birlikte tüm çekirdekler, bellek, disk, pil ve çalışan programlar.

**Ne işe yarar?** Fanın neden hızlandığını bulur, takılan programı kapatırsın.

**Nasıl kullanılır?** Arama yap, sıralamak için sütun başlığına tıkla, istersen programa göre grupla. Çift tıklayınca işlemin ne olduğunu görürsün, sağ tıklayınca internetini kesebilirsin. **İşlemi sonlandır** programdan kapanmasını ister, **Zorla sonlandır** hemen kapatır. Bilgisayarın çalışması için gereken işlemleri SysNet kapatmaz.

<details><summary><b>Pil sağlığı ve ortalama yük</b></summary>

- **Pil sağlığı**, pilin yeniyken aldığı şarjın yüzde kaçını hâlâ alabildiğini gösterir. %80 ve üzeri iyidir, %60'ın altı yıpranmış demektir. Pil çok sayıda döngüye rağmen yeni gibi olduğunu bildiriyorsa SysNet buna inanmaz ve **Pil sağlığı belirsiz** yazar. SysNet açıkken pili bir kez tam doluyken %20'nin altına kadar kullanırsan, verdiği enerjiyi ölçüp gerçek sağlığını gösterir.
- **Ortalama yük**, son 1, 5 ve 15 dakikada aynı anda kaç işin işlemci beklediğini gösterir. Çekirdek sayısından düşükse sorun yoktur.

</details>

## Son dakika: Bilgisayarı ne yavaşlatıyor?

![Canlı grafikler](assets/live.tr.png)

**Nedir?** Son 60 saniyeyi gösteren dört grafik: işlemci, disk, ağ ve bellek. Her birinin altında en çok kullanan programlar yazar. Windows Kaynak İzleyicisi'nin gösterdiklerini gösterir, üstüne ne anlama geldiğini de söyler.

**Ne işe yarar?** "Bilgisayar şu an neden yavaş?" En üstteki cümle bunu yanıtlar. Örneğin diskin yetişemediğini söyler ve programın adını verir.

**Nasıl kullanılır?** **Canlı** sekmesini aç. Mor çizgi, işlemcinin en yüksek hızının yüzde kaçında çalıştığını gösterir. Mavi okuma ve indirme, turuncu yazma ve yüklemedir.

| Terim | Anlamı | Ne zaman önemli? |
|---|---|---|
| Disk meşgul | Diskin zamanın yüzde kaçında çalıştığı | Sürekli %90'ın üzerindeyse programlar diski bekliyordur |
| Sayfa hatası | Aranan veri bellekte yoktu, diskten okundu | Saniyede yüzlerceyse ve bellek %80'den fazla doluysa RAM yetmiyordur ya da çok fazla program açıktır |
| Hat dolu | Trafiğin, sözleşmendeki ya da her zamanki hızına oranı | Sürekli %100'e yakınsa internetteki her şey yavaşlar |

İşlem listesinde de **Okuma** ve **Yazma** sütunları vardır. Linux bu değerleri yalnızca senin programların için gösterir; sistemin kullandığı "Sistem ve diğerleri" satırında toplanır. Windows'ta bu değerlere ağ ve diğer cihazlar da dahildir.

## Bu dosyayı kim kullanıyor?

![Dosya arama](assets/files.tr.png)

**Nedir?** Bir dosyayı veya klasörü açık tutan programları bulur.

**Ne işe yarar?** "Dosya kullanımda" uyarısı alıyorsan ya da USB belleği çıkaramıyorsan hangi programın engellediğini burada görürsün.

**Nasıl kullanılır?** **Dosya ara** sekmesinde bir dosya veya klasör seç ya da Linux'ta adının bir bölümünü yaz. Önce programı normal şekilde kapatmayı dene; olmazsa buradan sonlandır. Başka kullanıcıların programları görünmez, sayfa kaç tanesine bakılamadığını yazar.

## Sıcaklık, CPU, RAM ve fan geçmişi

![Sıcaklık raporu](assets/heat.tr.png)

**Nedir?** 24 saatlik, haftalık, aylık veya yıllık dört grafik. Her birinde ortalama ve en yüksek değeri, hangi aralıkta ne kadar süre kalındığını görürsün.

**Ne işe yarar?** "Dün saat 15'te bilgisayarı ne ısıttı?" sorusunu yanıtlar. **Grafikte bir noktaya tıkla**, sağda o sırada çalışan programlar listelensin. Hiçbir yere tıklamazsan tüm dönemin en çok yoran programları görünür.

![CPU kullanımı](assets/cpu.tr.png)

- **Hem sıcak hem yoğunsa** nedeni bir programdır. **Boştayken bile sıcaksa** toz birikmiş ya da hava delikleri kapanmış olabilir.
- **RAM** sık sık %90'ı geçiyorsa bilgisayar verileri diske taşımak zorunda kalır ve yavaşlar.

![RAM](assets/memory.tr.png)

- **Fan:** SysNet fanın hızını yalnızca gösterir, değiştirmez. İşlemci sıcakken fan dönmüyorsa bunu belirtir. Bazı dizüstüler fan hızını bildirmez.

![Fan](assets/fan.tr.png)

**Raporu kopyala** düz metin verir. **Raporu kaydet…** dört değeri ve en çok yoran programları CSV veya JSON dosyasına yazar. SysNet yalnızca açıkken ölçer. Windows'ta sıcaklık ve fan hızı okunamaz.

**Sıcaklık uyarısı:** İşlemci 15 saniye boyunca 90 °C ve üzerinde kalırsa ya da 10 dakikalık ortalama 80 °C'yi geçerse bildirim gelir ve en çok yoran programın adını söyler. Sınırı değiştirmek için: **Ayarlar** → **Sıcaklık uyarısı**.

## Güç: işlemci sınırı ve pil koruması

![İşlemci sınırı ve pil koruması](assets/limit.tr.png)

### İşlemci sınırı

**Nedir?** İşlemcinin çıkabileceği en yüksek hızı yüzde olarak belirler.

**Ne işe yarar?** Bilgisayar daha az ısınır, fan sessizleşir, pil daha uzun dayanır; çünkü en çok enerjiyi en yüksek hızlar harcar. İnternette gezerken, video izlerken veya yazı yazarken farkı pek hissetmezsin. Oyunlar ve video dışa aktarma daha uzun sürer.

**Nasıl kullanılır?** **−** ve **+** düğmeleriyle, kaydırıcıyla ya da hazır değerlerle sınırı seç ve **Uygula**'ya bas. Çok ısınan bir dizüstü için %70 iyi bir başlangıçtır. **Sınırı kaldır** yeniden %100'e çıkarır.

**Otomatik** seçeneği pildeyken ve fişe takılıyken ayrı sınırlar kullanır. Linux'ta sıcaklık 90 °C'ye ulaşınca üçüncü bir sınır devreye girer ve 75 °C'ye düşünce kalkar.

**Ayar kalıcıdır**: Bilgisayarı yeniden başlatsan da, paneli kapatsan da geçerli kalır. Intel işlemcili Linux'ta `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct` komutuyla aynı işi yapar; ama o komutun etkisi yeniden başlatınca kaybolur. Windows'ta etkin güç planındaki "En yüksek işlemci durumu" değerini değiştirir.

### Pil koruması

**Nedir?** Şarjı %60, 70, 80 veya 90'da durdurur.

**Ne işe yarar?** Lityum piller en çok sürekli dolu ve sıcak kaldıklarında yıpranır. Dizüstün genelde fişe takılıysa %80 iyi bir değerdir. Uzun bir yolculuktan önce **Tam doldur**'u seç.

**Nasıl kullanılır?** Aynı sayfadadır. Dizüstünün bunu desteklemesi gerekir; birçok ThinkPad ve ASUS modeli destekler. Desteklemiyorsa sayfada yazar. Windows'ta bunu yalnızca üreticinin kendi programı yapabilir.

## Diskler

![Diskler](assets/disks.tr.png)

**Nedir?** Disklerin kendi sağlıkları hakkında bildirdikleri (SMART) ve tahminen ne zaman dolacakları.

**Ne işe yarar?** Disk bozulmadan önce yedek alabilirsin. Bir disk arızalanmak üzere olduğunu bildirirse haberin olur.

**Nasıl kullanılır?** **Diskler** sekmesini aç. 5 günlük kayıt biriktikten sonra SysNet diskin ne zaman dolacağını tahmin eder. Bir disk hiç haber vermeden de bozulabilir, bu yüzden her durumda yedeğin olsun.

## Başlangıç

![Başlangıç](assets/start.tr.png)

**Nedir?** Bilgisayarın son açılışının ne kadar sürdüğü, hangi servisin ne kadar zaman aldığı ve oturum açınca hangi programların çalıştığı.

**Ne işe yarar?** Açılışı neyin yavaşlattığını bulur, gerekmeyenleri kapatırsın.

**Nasıl kullanılır?** Bir servis seç ve **Başlangıçta çalışmasın**'a bas. SysNet bunu yalnızca çalışmak, oturum açmak ve internete girmek için gerekmeyen, bilinen 13 servis için sunar ve her birinin ne işe yaradığını yazar. Hepsini aynı yerden yeniden açabilirsin. Windows'ta yalnızca oturum açınca çalışan programlar görünür.

---

## Haftalık özet

![Haftalık özet](assets/week.tr.png)

**Nedir?** Haftanın tek sayfalık özeti: sıcaklık, kullanım, veri, yeni programlar, olaylar ve güvenlik puanı. Dikkat etmen gerekenler en üsttedir.

**Nasıl kullanılır?** Menü → **Haftalık özet**. Haftada bir kez hazır olduğuna dair bildirim gelir. Kopyalayabilir ya da web sayfası olarak kaydedebilirsin; bu sayfa internetten hiçbir şey yüklemez.

## Yapay zekâyı güvenlik analistin yap

![Yapay zekâ güvenlik analisti](assets/ai.tr.png)

**Nedir?** Kendi API anahtarınla Claude veya ChatGPT'ye bağlanma. **Başlangıçta kapalıdır.**

**Ne işe yarar?** Neyin şüpheli olduğunu, nedenini ve ne yapman gerektiğini sade bir dille anlatır. Sen onaylarsan düzeltir.

**Nasıl kullanılır?**

1. Robot simgesine tıkla, Claude veya ChatGPT'yi seç ve **Anahtar al**'a bas. API kullanımı aboneliğinden ayrı ücretlendirilir.
2. Anahtarı yapıştır. Varsa masaüstünün anahtarlığına, yoksa yalnızca senin okuyabildiğin bir dosyaya kaydedilir.
3. **Ne gönderildiğini göster** ile bilgisayarından tam olarak ne çıkacağını oku. Ardından **Her şeyi şimdi incele**'ye bas.
4. İstersen **Kendiliğinden incelesin, sorun bulursa beni uyarsın** seçeneğini işaretle ve sıklığı belirle: saatte bir ile günde bir arasında. Pencere bunun ayda yaklaşık kaça mal olacağını gösterir.

Her sorun için önemini, yapay zekânın ne kadar emin olduğunu, nedenini, nereden anlaşıldığını, ATT&CK tekniğini ve yapman gereken adımları görürsün. Yapay zekâ ayrıca değişiklik önerebilir, örneğin bir adresi engellemek ya da güvenlik duvarını açmak. **Sen değişikliği işaretleyip Seçilenleri uygula'ya basmadan hiçbir şey yapılmaz.** SysNet yalnızca belirli türdeki değişiklikleri kabul eder ve yapay zekânın yazdığı komutları hiçbir zaman çalıştırmaz.

En üstte 0-100 arası bir **sistem notu** ve gerekçeleri, **Saldırı var mı?** sorusunun yanıtı ve güvenlik, hız ve kararlılık için **nelerin iyileştirilebileceği** yazar. Yapay zekâ bunun için alarmları, olay günlüğünü, erişimleri, diskleri, portları ve güncellemeleri okur. Her bölümün ayrı bir kutucuğu vardır; neleri göreceğine sen karar verirsin.

- **Bilgisayarından neler çıkar?** Son bir haftanın bağlantıları, programları, kendiliğinden başlayan kayıtları ve raporları; yani hangi sitelere girdiğin de. İşaretlediğin bölümlere göre alarmlar ve ilgili komutlar, açılan şifre dosyalarının adları, USB cihazları, kamera ve mikrofon kullanımı, girişler ve olay günlüğü kayıtları da gönderilir. Komutlardaki şifreler, kendi IP adresin, Wi-Fi adın, kullanıcı adın ve bilgisayar adın önceden karartılır. Dosya içerikleri hiçbir zaman gönderilmez.
- **Ne kadara mal olur?** Claude'un küçük modeliyle inceleme başına bir sentten az. Bilgisayar gece gündüz açık kalıp saatte bir incelerse ayda yaklaşık 5 dolar. Büyük modeller 20-40 kat daha pahalıdır.
- **Neleri yapamaz?** Ağ paketlerinin içeriğini göremez. Hem gereksiz yere alarm verebilir hem de gerçek bir sorunu kaçırabilir.

## Tüm bildirimler

| Ne zaman gelir? | Nereden kapatılır? |
|---|---|
| VPN 8 saniyeden uzun süre koptuğunda ve geri geldiğinde | **Ayarlar** → **VPN kopunca haber ver** |
| Tehlikeli bir adrese bağlanıldığında | **Ayarlar** → **Riskli adreslerde beni uyar** |
| Bir program internete ilk kez çıktığında | **Ayarlar** → **Yeni programları bana bildir** |
| Ev ağına yeni bir cihaz bağlandığında | **Ağımdaki cihazlar** |
| İnternet her zamankinden yavaş olduğunda | **Ayarlar** → **Otomatik hız testi** |
| İşlemci çok ısındığında | **Ayarlar** → **Sıcaklık uyarısı** |
| Kendiliğinden başlayan yeni veya değişmiş bir kayıt, kamera veya mikrofonun ilk kullanımı, yeni USB cihazı, art arda yanlış şifre, arızalanan disk, haftalık özet | **Ayarlar** → **Bildirimler** |
| Sızma belirtisi, beklenmedik bir programın şifre dosyası açması, alışılmadık bellek kullanımı, bekleyen güvenlik güncellemesi | **Ayarlar** → **Bildirimler** |
| Zararlı veya şüpheli dosya, temiz çıkan indirme, biten tarama, kendi kuralların | **Ayarlar** → **Bildirimler** |
| Yedek alınamadığında, disk beklendiğinde ya da senin tıklaman gerektiğinde | **Ayarlar** → **Bildirimler** |
| İşlemci 5 dakika boyunca yoğun çalıştığında | **Ayarlar** → **İşlemci uyarısı** |
| Yapay zekâ bir şey bulduğunda (yalnızca bağladıysan) | Yapay zekâ penceresinden |

## Linux ve Windows arasındaki farklar

| | Linux | Windows |
|---|---|---|
| Bağlantılar, geçmiş, beaconing, risk puanı | ✓ | ✓, veri miktarları olmadan |
| VPN ışığı, DNS testi, hız testi | ✓ | ✓ |
| İnterneti hızlandırma | ✓, en fazla 7 ayar | ✓, 2 ayar |
| Canlı grafikler, disk kullanımı, dosya arama | ✓ | ✓, dosya arama yalnızca tam yolla |
| Açık portlar ve port kapatma | ✓ | ✓ |
| Bağlantı başına gecikme ve kayıp | ✓ | – |
| Ayrıntılı görünüm, engelleme, kill switch, trafik raporu | ✓ | – |
| Tarayıcı kaydı | ✓ | ✓, elle kaydedilir |
| Güvenlik puanı, yeni programlar, ev ağı | ✓ | ✓, daha az kontrolle |
| Kendiliğinden başlayanlar, kamera ve mikrofon, USB | ✓ | ✓ |
| Girişler | ✓ | – |
| Sızma belirtilerine karşı alarmlar | ✓ | ✓, saniyede bir kontrol |
| Şifre dosyalarını kimin açtığı | ✓, ayrıntılı görünümle | – |
| Olay günlüğü | ✓ | ✓, "Security" yalnızca yöneticiyle |
| Güncelleme kurma | ✓ Fedora, Ubuntu, Debian, Flatpak | ✓ programlar; Windows'un kendisi kendi ayarlarından |
| Virüs koruması | ✓ ClamAV ile | ✓ Defender ya da kurulu antivirüsle |
| Sandbox | ✓ otomatik, ne yaptığını raporlar | Windows Sandbox'ı açar, sen izlersin |
| Kendi kuralların | ✓ | ✓; "Security" günlüğü yalnızca yöneticiyle |
| Sıkılaştırma | ✓ | ✓ |
| Dosya yedekleme | ✓ | ✓, şifreleme yalnızca **Akıllı** yöntemle |
| Sistemin tam imajı | ✓ açılabilir tek ISO, Fedora'da test edildi | Windows'un kendi sistem görüntüsü, sen başlatırsın |
| Önceki güne dönme | ✓ btrfs'te, Fedora'nın standart kurulumunda | Sistem Geri Yükleme'yi açar |
| İşlemler, CPU ve RAM geçmişi, diskler | ✓ | ✓ |
| Sıcaklık ve fan | ✓, bilgisayar bildiriyorsa | – |
| İşlemci sınırı | ✓ | ✓ |
| Pil koruması | ✓, dizüstü destekliyorsa | – |
| Başlangıç | ✓ | oturum açınca çalışan programlar |
| Haftalık özet, yapay zekâ | ✓ | ✓ |

## Şifremi ne zaman, neden ister?

SysNet'in penceresi senin yetkilerinle çalışır. Linux'ta yalnızca sistemde bir şey değişecekse şifren istenir:

| Ne için? | Ne yapılır? |
|---|---|
| Ayrıntılı görünüm | `sysnet-view` servisi sana hangi bağlantının hangi programa ait olduğunu, hangi komutların saldırgan komutlarına benzediğini ve şifre dosyalarını hangi programın açtığını bildirir. |
| Engelleme, kill switch, kapatılan portlar | Güvenlik duvarında SysNet'e ait ayrı bir tablo, `/etc/hosts` dosyasında SysNet'e ait satırlar |
| İşlemci sınırı, pil koruması | `/sys` içinde tek bir sayı; her açılışta yeniden yazılır |
| İnterneti hızlandırma | Çekirdeğin ve NetworkManager'ın birkaç ayarı. Eski değerler saklanır ve geri yüklenebilir |
| Otomatik sınır | Ağa erişimi olmayan `sysnet-power` servisi |
| Bir servisi başlangıçtan çıkarma | Bilinen 13 servisten biri için `systemctl disable` ile aynı işlem |
| Sisteme ait bir işlemi sonlandırma | Yalnızca o işlem |
| Güncelleme kurma | `dnf upgrade` veya `apt-get upgrade`, başka bir şey değil |
| ClamAV kurma | Dağıtımının `clamav` ve `clamav-freshclam` paketleri ve virüs imzalarını yenileyen servis |
| Sandbox programlarını kurma | `bubblewrap`, `strace`, `iproute` ve `nftables` paketleri. Sandbox'ın kendisi root yetkisi kullanmaz |
| Sıkılaştırma | Yaklaşık 20 çekirdek ayarı; her açılışta yeniden yazılır. Eski değerler saklanır ve geri yüklenebilir |
| Yedekleme programlarını kurma | `restic`, `rclone` ve `gnupg` paketleri. Sistem imajı için `rear` ve ISO hazırlamaya yarayan araçlar |
| Sistem imajı | `sysnet-image` servisi ve zamanlayıcısı ISO dosyasını `/var/lib/sysnet-image` içinde hazırlar ve senin kullanıcına verir |
| Önceki güne dönme | `sysnet-snapshot` servisi ve zamanlayıcısı her gün sistemin btrfs anlık görüntüsünü yalnızca root'un ulaşabildiği bir yere alır ve açılış menüsüne en fazla 3 satır ekler |

`bash install.sh --uninstall` bunların hepsini geri alır.

## Terimler ne anlama geliyor?

| Terim | Kısaca |
|---|---|
| IP adresi | Bir bilgisayarı ağda tanımlayan numara. **Genel** adresini siteler, **yerel** adresini yalnızca ev ağındakiler görür. |
| VPN | Başka bir bilgisayara giden şifreli tünel. Siteler senin adresin yerine onun adresini görür. |
| DNS | İnternetin telefon rehberi: Site adının IP adresini bulur. |
| Ping, paket kaybı | Küçük bir paketin gidip gelme süresi ve hiç ulaşmayan paketlerin oranı. |
| Port | Bir bilgisayardaki numaralı bağlantı noktası. 443, şifreli web trafiği içindir. |
| TCP, UDP, QUIC | Veri gönderme yöntemleri. QUIC, YouTube gibi sitelerin kullandığı hızlı web protokolüdür. |
| Kill switch | VPN koparsa interneti keser. |
| Beaconing | Bir programın sunucusuna düzenli aralıklarla bağlanması. |
| Kalıcılık (persistence) | Zararlı yazılımın, bilgisayar yeniden başlayınca da çalışmak için bıraktığı iz. |
| MITRE ATT&CK | Saldırı tekniklerinin herkese açık, numaralı listesi. |
| BadUSB | Kendini klavye gibi tanıtan USB cihazı. |
| SUID | Kim çalıştırırsa çalıştırsın, sahibinin (çoğu zaman root'un) yetkisiyle çalışan program. |
| SMART | Diskin kendi sağlığı hakkında verdiği bilgiler. |
| Root | Linux'un yönetici hesabı. |
| IoC | Sızma belirtisi: Saldırganların genellikle geride bıraktığı iz. |
| C2 | Saldırganların ele geçirdikleri bilgisayarları yönettiği komuta sunucusu. |
| Reverse shell | Kendiliğinden dışarıya bağlanan komut satırı. Karşı taraftaki kişi bilgisayarında komut çalıştırabilir. |
| Recon (keşif) | Saldırganın sistemi tanıması: Ben kimim, burada neler çalışıyor, nereye geçebilirim? |
| Exfiltration | Çalınan verilerin bilgisayardan dışarı çıkarılması. |
| Karantina | Tehlikeli dosyaların saklandığı kilitli yer. Oradaki hiçbir dosya çalışamaz. |
| Sandbox | Bir programın, bilgisayara zarar veremeden çalıştırılıp izlendiği yalıtılmış ortam. |
| Parmak izi (SHA-256) | Yalnızca tek bir dosyaya ait olan sayı. Dosyanın içeriği hakkında bilgi vermez. |
| Sıkılaştırma (hardening) | Gereksiz özellikleri kapatıp saldırılabilecek noktaları azaltmak. |

## İyi bir sistemde değerler nasıl olmalı?

Bunlar resmî standartlar değil, pratikte işe yarayan değerlerdir:

| | İyi | İdare eder | İncelenmeli |
|---|---|---|---|
| Ping | 30 ms altı | 30–80 ms | 100 ms üstü |
| Paket kaybı | %0 | Kısa süreli, %1 altı | Sürekli %1 ve üstü |
| Hat doluyken artan ping | 30 ms altı | 30–100 ms | 100 ms üstü |
| Kabloyla indirme hızı | Sözleşmenin %90'ı ve üstü | %70–90 | %50 altı |
| VPN ile hız | VPN'siz hızın %80'i ve üstü | %50–80 | %50 altı |
| Yoğun çalışan işlemci | 80 °C altı | 80–90 °C | Uzun süre 90 °C üstü |
| Pil sağlığı | %80 ve üstü | %60–80 | %60 altı |

- **VPN açık, ışık yeşil, DNS testi "sızıntı yok", kill switch açık.** VPN oturum açınca kendiliğinden başlasın.
- **Modemin güncel olsun**; WPA3 veya WPA2 kullansın ve yönetici şifresini değiştir.
- Önemli bilgisayarını **kabloyla** bağla; olmuyorsa 5 veya 6 GHz Wi-Fi kullan.
- **Yedek al.** Hiçbir sağlık raporu yedeğin yerini tutmaz. Eski bir kural: üç kopya, iki farklı disk, biri evin dışında.
- **Tarayıcının "güvenli DNS" ayarına dikkat et.** VPN'inin DNS'ini devre dışı bırakabilir; tarayıcı kaydı bunu gösterir.

## Gizlilik

Hesap yok, telemetri yok, reklam yok. Tüm veriler senin bilgisayarında, yalnızca senin okuyabileceğin şekilde durur: Linux'ta `~/.local/share/sysnet-data`, Windows'ta `%LOCALAPPDATA%\sysnet-data`.

| Ne? | Ne kadar saklanır? |
|---|---|
| Bağlantılar, trafik, çalışan programlar | 90 gün |
| Sıcaklık, CPU, RAM, fan | 13 ay |
| Güvenlik takibi olayları | en fazla 400 gün |
| Alarmlar, şifre dosyalarına erişim | 120 gün |
| İncelenen dosyalar, karantina | son 1.500 dosya; karantina 90 gün, değiştirilebilir |

**Ayarlar** → **Geçmişi tut** seçeneğini kapatırsan kayıt tutulmaz. Her pencere kendi kayıtlarını silebilir. Engellerin ve sınırların `/var/lib/sysnet` içinde durur; burayı bilgisayardaki her kullanıcı okuyabilir.

<details><summary><b>IP adresini gören servisler (her site gibi)</b></summary>

| Servis | Neden? |
|---|---|
| `api.ipify.org` (veya `checkip.amazonaws.com`, `icanhazip.com`) | genel IP adresin |
| `ipwho.is` (veya `ipinfo.io`) | o adresin ve DNS sunucunun konumu ve sağlayıcısı |
| `whoami.ds.akahelp.net` | DNS testi |
| `1.1.1.1` | ping |
| kendi DNS sunucun | adreslerin adları, popüler sitelerden oluşan sabit bir liste, ağ sahipleri (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | kara listeler, komuta sunucuları ve bilinen zararlı yazılımlar; günde bir |
| `speed.cloudflare.com` | hız testi |
| `api.github.com` | SysNet'in yeni sürümü var mı; günde bir |
| dağıtımının, Flatpak'ın, `winget`'in veya Microsoft'un sunucuları | bekleyen güncellemeler; günde bir |
| `www.virustotal.com` | yalnızca anahtar girdiysen: yeni dosyaların parmak izi ve izin verdiysen tanınmayan programlar |
| Google (`googleapis.com`), kendi sunucun | yalnızca yedekleme planında seçtiysen |
| `proton.me` ve Proton'un sunucuları | yalnızca Proton Drive'a bağlandıysan |
| `api.anthropic.com` veya `api.openai.com` | yalnızca yapay zekâ bağladıysan |

Sandbox'ta çalıştırılan programlar bu listede yer almaz, çünkü internete çıkamazlar.

</details>

## Sınırlar

- SysNet, başka tarayıcıları kullanan bir virüs korumasıdır, tam kapsamlı bir güvenlik paketi değildir. Çekirdek sürücüsü, web filtresi ve virüs laboratuvarı yoktur. Root yetkisi alan bir zararlı yazılım SysNet'ten tamamen gizlenebilir. Microsoft Defender'ı açık bırak.
- Sandbox ayrı bir bilgisayar değildir; çekirdeği bu bilgisayarla paylaşır. Orada sakin duran bir program temiz olduğunu kanıtlamaz.
- Yedekleme yalnızca SysNet açıkken ve bilgisayar uyanıkken çalışır. Linux'taki sistem imajının kendi zamanlayıcısı vardır. Google Drive ve Proton Drive gerçek hesaplarla henüz denenmedi. Windows sistem görüntüsü yalnızca otomatik testlerin ulaşabildiği ölçüde denendi.
- İki kontrol arasında başlayıp biten bir şey gözden kaçabilir. Bağlantılar 3-10 saniyede, USB ve kamera 5 saniyede, kendiliğinden başlayanlar ve girişler 5 dakikada bir (Windows'ta 15) kontrol edilir.
- Başka kullanıcıların kamerayı kullanan programları görünmez. Programlar ses servisine adlarını kendileri bildirir; SysNet mümkün olduğunda çalışan dosyayı kontrol eder.
- Modemde kurulu bir VPN ya da kendi ağ bağdaştırıcısı olmayan IPsec tanınmaz.
- Engelleme ve kill switch için nftables ve systemd, program engelleme için ayrıca cgroup v2 gerekir (Fedora, Ubuntu 22.04+, Debian 11+).
- Bir IP adresinin konumu her zaman bir tahmindir.
- Hız testi en yakın Cloudflare sunucusuna giden yolu ölçer. SysNet'in Cloudflare ile bir bağı yoktur.

## SysNet kendini nasıl koruyor?

- **Az yetki.** Yalnızca küçük parçalar root yetkisiyle çalışır ve her birine en az yetki verilir. Ağdan bağlantı kabul eden hiçbir parçası yoktur.
- **Her şeye kuşkuyla yaklaşır.** Bir program sahte bir adın ya da başka bir dosyanın yolunun arkasına gizlenemez. Bir sunucu kendine öylece Google diyemez.
- **Metin her zaman metin olarak gösterilir.** Program, cihaz ve sunucu adları hiçbir zaman HTML olarak işlenmez.
- **Yalnızca bilinen dosyalar kurulur.** Kurulum, her kütüphaneyi sağlama değeriyle karşılaştırır. Windows dosyası GitHub'da bu kaynak koddan üretilir.
- **Bilerek saldırılır.** Her değişiklikte 500'den fazla otomatik test çalışır. Sahte adlar, bozuk dosyalar, root yetkili parçaya gönderilen anlamsız komutlar ve sandbox'tan kaçma denemeleri de bunların arasındadır.

Ayrıntılar ve güvenlik açığı bildirmek için: [SECURITY.md](SECURITY.md).

## Geliştiriciler için

```bash
pip install . pytest && pytest        # tüm testler
sysnet --speed-test                   # terminalde hız testi
QT_QPA_PLATFORM=offscreen python assets/screenshot.py   # tüm görselleri yeniden çizer
```

Metinler `sysnet/i18n.py`, root yetkili parça `sysnet/block.py`, virüs koruması `shield.py`, `scan.py`, `engines.py` ve `vault.py`, sandbox `box.py` ve `cell.py`, kurallar `rules.py`, sıkılaştırma `harden.py`, güvenlik takibi `sysnet/persist.py`, `usb.py`, `eyes.py` ve `logins.py` dosyalarındadır. Tüm görsellerde örnek veriler kullanılmıştır.

Claude ile vibe-coding yöntemiyle yazıldı. Bayraklar: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Ülkeler: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), Haziran 2026 verileri. Bilinen zararlı yazılımlar: Florian Roth'un [signature-base](https://github.com/Neo23x0/signature-base) listesi (Detection Rule License 1.1), her gün indirilir. SysNet MIT lisansıyla dağıtılır.
