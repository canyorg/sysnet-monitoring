<img src="assets/icon.svg" alt="SysNet Monitoring logosu" width="96">

# SysNet Monitoring

[English](README.md) · **Türkçe** · [Deutsch](README.de.md) · [Русский](README.ru.md)

**Bilgisayarın kiminle konuşuyor, bu tehlikeli mi, onu ne ısıtıyor, sana sormadan bir şey mi yerleşti, az önce indirdiğin dosya temiz mi?** SysNet Monitoring bunları masaüstündeki küçük bir panelden yanıtlar. Linux ve Windows için, ücretsiz, hesapsız; her şey senin bilgisayarında kalır.

![Kapalı panel, açık panel ve menü](assets/screenshot.tr.png)

**[Windows için indir](https://github.com/canyorg/sysnet-monitoring/releases/latest)** · [Linux'a kur](#kurulum) · [Neler yapabilir?](#tek-bakışta-her-şey) · [Sorumun cevabı hangi pencerede?](#sorumun-cevabı-hangi-pencerede)

## İçindekiler

- [Tek bakışta her şey](#tek-bakışta-her-şey)
- [Kurulum](#kurulum)
- [İlk beş dakika](#i̇lk-beş-dakika)
- [Panel](#panel)
- [Sorumun cevabı hangi pencerede?](#sorumun-cevabı-hangi-pencerede)
- **Ağ**
  - [Bağlantılar: kim kiminle konuşuyor](#bağlantılar-kim-kiminle-konuşuyor)
  - [Geçmiş ve en çok bağlanılanlar](#geçmiş-ve-en-çok-bağlanılanlar)
  - [Beaconing: düzenli haber verenler](#beaconing-düzenli-haber-verenler)
  - [Açık kapılar (portlar)](#açık-kapılar-portlar)
  - [Risk puanı](#risk-puanı)
  - [Tam görünüm (root yetkisi)](#tam-görünüm-root-yetkisi)
  - [Adres, site ve program bloklama](#adres-site-ve-program-bloklama)
  - [VPN ışığı ve DNS testi](#vpn-ışığı-ve-dns-testi)
  - [Hız testi, rapor ve öneriler](#hız-testi-rapor-ve-öneriler)
  - [İnterneti hızlandır](#i̇nterneti-hızlandır)
  - [Trafik raporu](#trafik-raporu)
  - [Tarayıcı kaydı](#tarayıcı-kaydı)
- **Güvenlik**
  - [Güvenlik puanı](#güvenlik-puanı)
  - [Kill switch](#kill-switch)
  - [Yeni programlar](#yeni-programlar)
  - [Ev ağı](#ev-ağı)
  - [Güvenlik izleme: otomatik başlayanlar, kamera, USB, girişler](#güvenlik-izleme-otomatik-başlayanlar-kamera-usb-girişler)
  - [Virüs koruması: indirilenler, tarama, karantina](#virüs-koruması-indirilenler-tarama-karantina)
  - [Alarmlar: sızma işaretleri](#alarmlar-sızma-işaretleri)
  - [Erişimler: hangi program neye erişti](#erişimler-hangi-program-neye-erişti)
  - [Olay günlüğü](#olay-günlüğü)
  - [Kendi alarm kurallarım](#kendi-alarm-kurallarım)
  - [Güncellemeler](#güncellemeler)
  - [Sıkılaştırma](#sıkılaştırma)
  - [Yedekleme: sistem imajı, dosyalar, Drive, sunucu, USB](#yedekleme-sistem-imajı-dosyalar-drive-sunucu-usb)
  - [Zamanda geri dön: dün, geçen hafta, geçen ay](#zamanda-geri-dön-dün-geçen-hafta-geçen-ay)
- **Sistem**
  - [Prosesler ve canlı görünüm](#prosesler-ve-canlı-görünüm)
  - [Son dakika: bilgisayarı ne zorluyor?](#son-dakika-bilgisayarı-ne-zorluyor)
  - [Bu dosyayı kim kullanıyor?](#bu-dosyayı-kim-kullanıyor)
  - [Sıcaklık, CPU, RAM ve fan geçmişi](#sıcaklık-cpu-ram-ve-fan-geçmişi)
  - [Güç: işlemci sınırı ve pil koruması](#güç-işlemci-sınırı-ve-pil-koruması)
  - [Diskler](#diskler)
  - [Açılış](#açılış)
- [Haftalık özet](#haftalık-özet)
- [Yapay zekâyı analistin olarak bağla](#yapay-zekâyı-analistin-olarak-bağla)
- [Bütün bildirimler](#bütün-bildirimler)
- [Linux ve Windows farkı](#linux-ve-windows-farkı)
- [Ne için şifre ister, neden?](#ne-için-şifre-ister-neden)
- [Kelimeler ne demek?](#kelimeler-ne-demek)
- [İyi bir sistem nasıl olmalı?](#i̇yi-bir-sistem-nasıl-olmalı)
- [Gizlilik](#gizlilik)
- [Sınırlar](#sınırlar)
- [SysNet kendini nasıl korur?](#sysnet-kendini-nasıl-korur)
- [Geliştiriciler için](#geliştiriciler-için)

## Tek bakışta her şey

| Alan | Neler var |
|---|---|
| **Ağ** | Her bağlantı; programı, sitesi, ülkesi ve 1-10 arası risk puanıyla · 90 günlük geçmiş · beaconing araması · bağlantı başına gecikme ve kayıp · açık kapılar · VPN ışığı, DNS sızıntı testi ve kill switch · raporlu hız testi · interneti hızlandıran ayarlar · kime ne kadar veri gittiği · adres, site ve program bloklama |
| **Güvenlik** | 100 üzerinden puan ve düzeltmeler · kendiliğinden başlayanlar, MITRE ATT&CK numarasıyla · kamerayı ve mikrofonu kimin kullandığı · USB geçmişi ve sahte klavye uyarısı · yanlış şifreler ve SSH girişleri · yeni programlar · ev ağındaki cihazlar · **sızma işaretleri için alarmlar**: uzaktan yönetilen kabuk, saldırgan komutları, komuta sunucuları, 4444 gibi portlar · şifre dosyalarını hangi programın açtığı · açıklamalı olay günlüğü · güncellemeleri kurma · **virüs koruması**: her indirme önce kapalı bir klasörde incelenir, ClamAV veya Defender, kendi anahtarınla VirusTotal, karantina, fidye yazılımı tuzağı · kendi alarm kuralların · geri alınabilir sıkılaştırma · istersen **yedekleme**: tüm sistemin açılabilir imajı, tüm dosyalar veya seçtiğin klasörler; USB diske, sunucuya veya Google Drive'a, şifreli · **zamanda geri dönme**: tek tıkla dünkü, geçen haftaki veya geçen ayki sistem |
| **Sistem** | Disk kullanımıyla prosesler · bilgisayarı neyin zorladığını söyleyen canlı grafikler · dosyayı kimin kullandığı · 24 saatten bir yıla sıcaklık, CPU, RAM ve fan grafikleri; her noktanın arkasındaki programlarla · işlemci sınırı, istersen otomatik · pil koruması · disk sağlığı · açılışı neyin yavaşlattığı |
| **Özet** | Tek sayfalık haftalık özet · istersen kendi anahtarınla her saat sisteme not veren ve günlüklerde saldırı arayan yapay zekâ analisti |

## Kurulum

**Windows:** [Son sürümden](https://github.com/canyorg/sysnet-monitoring/releases/latest) `SysNetMonitoring.exe` dosyasını indir ve aç. Dosya imzalı olmadığı için SmartScreen uyarabilir: **Ek bilgi** → **Yine de çalıştır**. Gerçek dosya olduğundan emin olmak için yanındaki `SHA256SUMS.txt` ile karşılaştır.

**Fedora, Ubuntu, Debian:**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

| Yapmak istediğin | Nasıl |
|---|---|
| Linux'ta güncellemek | `cd ~/sysnet-monitoring && git pull && bash install.sh` |
| Windows'ta güncellemek | SysNet'i kapat, dosyayı yenisiyle değiştir |
| Linux'ta kaldırmak | `bash install.sh --uninstall`; bloklar, sınırlar ve servisler de geri alınır |

## İlk beş dakika

1. **Bir kez VPN kapalıyken aç.** SysNet böylece kendi sağlayıcını öğrenir ve DNS sızıntısını sonra tanıyabilir.
2. **Tam görünüme evet de** (Linux). Şifreni bir kez ister, sonra her bağlantının bir adı olur.
3. **Menü → Güvenlik**'i aç ve kırmızı olanları düzelt.
4. **VPN'i aç** ve ışığın yeşile dönüp dönmediğine bak.
5. **Çalışmaya bırak.** Grafikler, geçmiş ve bilinen programlar kendiliğinden dolar. Güvenlik izleme ilk bakışta yalnızca öğrenir.
6. **Virüs tarayıcısını kur** (Linux): Menü → **Virüs koruması** → **ClamAV'ı kur**. VirusTotal da istersen oradaki **Ayarlar** bölümüne ücretsiz anahtarını gir.
7. **Yedekleme planı yap**: Menü → **Yedekleme** → **Yeni plan**. Sen yapana kadar hiçbir şey yedeklenmez.

## Panel

![Numaralı açık panel](assets/panel.tr.png)

| No. | Ne görürsün | Tıklayınca ne olur |
|---|---|---|
| 1 | Sitelerin gördüğü genel IP adresin | Kopyalanır |
| 2 | ↻ Yeni IP | Kabuğundaki `newip` alias'ını, yoksa NordVPN veya Mullvad'ın komutunu çalıştırır. Başka komut: **Ayarlar** → **Yeni IP komutu** |
| 3 | Robot | Yapay zekâ penceresini açar |
| 4 | **Menü** | Bütün özellikler. Panelin herhangi bir yerine sağ tıklamak da aynısını yapar. |
| 5 | VPN ışığı: yeşil açık, kırmızı kapalı; kill switch açıkken çevresinde halka olur | |
| 6 | Küçük ok | Ayrıntıları açar veya kapatır |
| 7 | Son hız testi | Testi başlatır (yaklaşık 17 saniye), ikinci tıklama durdurur |
| 8 | En çok trafik yapan program | Onu sistem penceresinde gösterir |
| 9 | En çok indirdiğin (↓) ve en çok yüklediğin (↑) sunucu | Bağlantıları açar |
| 10 | Yerel IP'n ve Wi-Fi adı | Ev ağındaki cihazları gösterir |
| 11 | İşlemci, sıcaklık, bellek, pil (`+` şarj oluyor, `=` prizde) | Sistem penceresini açar |
| 12 | Son 30 saniyenin trafiği: mavi gelen, turuncu giden | |

Diğer satırlar: **Konum** ve **ISP** sitelerin gördüğüdür, VPN açıkken VPN'in ağıdır. **DNS** sisteminde ayarlı sunucudur, **Test** gerçekte kimin yanıtladığını söyler. **Veri** bugün ve bu ay kullandığındır.

Paneli sürükleyerek taşıyabilirsin. Ekranını paylaşmadan önce: Menü → **IP'yi gizle**. Dil, bildirimler ve açılışta başlatma da menüde.

## Sorumun cevabı hangi pencerede?

| Öğrenmek istediğin | Buraya bak |
|---|---|
| VPN'im açık mı, DNS sızıntısı var mı? | Panel: VPN ışığı ve **Test** |
| Şu an hangi program kiminle konuşuyor? | **Bağlantılar** → **Şu an** |
| Dün gece saat 3'te ne oldu? | **Bağlantılar** → **Geçmiş** |
| Düzenli olarak dışarıya haber veren bir zararlı var mı? | **Bağlantılar** → **Düzenli (beaconing)** |
| Otomatik başlatmaya bir şey mi yerleşti? | **Güvenlik izleme** |
| Kameramı veya mikrofonumu kim kullandı? | **Güvenlik izleme** → **Kamera ve mikrofon** |
| Tuhaf bir USB cihazı takıldı mı? | **Güvenlik izleme** → **USB** |
| Biri şifremi mi deniyor? | **Güvenlik izleme** → **Girişler** |
| Biri bilgisayarıma sızdı mı? | **Alarmlar ve günlükler** → **Alarmlar** |
| Kayıtlı şifrelerimi hangi program okuyor? | **Alarmlar ve günlükler** → **Erişimler** |
| Sistem günlükleri ne diyor, ne anlama geliyor? | **Alarmlar ve günlükler** → **Olay günlüğü** |
| Güvenlik güncellemem eksik mi? | **Güvenlik** → **Güncellemeler** |
| İndirdiğim dosya temiz mi? | **Virüs koruması** → **Dosyalar** |
| Bilgisayarımda zararlı yazılım var mı? | **Virüs koruması** → **Tarama** |
| Şu olunca bana haber ver | **Alarmlar ve günlükler** → **Kurallarım** |
| Hangi kapıları daha kapatabilirim? | **Güvenlik** → **Sıkılaştırma** |
| Bir felaketten sonra dosyalarımı nasıl geri alırım? | **Yedekleme** |
| Güncelleme sistemi bozdu, düne nasıl dönerim? | **Yedekleme** → **Düne dön** |
| Ne kadar korunuyorum? | **Güvenlik** |
| Ev ağımda kim var? | **LAN** satırı |
| İnternet paketimi ne bitirdi? | **Trafik raporu** |
| İnternet neden yavaş? | **Bağlantı raporu** ve **Hız raporu** |
| İnterneti nasıl hızlandırırım? | **İnterneti hızlandır** |
| Bilgisayar şu an neden yavaş? | **Sistem ve prosesler** → **Canlı** |
| Diski hangi program kullanıyor? | **Sistem ve prosesler** → **Canlı** ya da **Okuma** ve **Yazma** sütunları |
| Ağdakiler hangi programlarıma ulaşabilir? | **Bağlantılar** → **Açık kapılar** |
| Bu dosyayı neden silemiyorum, USB neden çıkmıyor? | **Sistem ve prosesler** → **Dosya ara** |
| Saat 15'te bilgisayarı ne ısıttı? | **Sistem ve prosesler** → **Sıcaklık**, sonra o noktaya tıkla |
| Nasıl daha serin ve sessiz yaparım? | **Sistem ve prosesler** → **Güç** |
| Diskim bozuluyor mu, doluyor mu? | **Sistem ve prosesler** → **Diskler** |
| Bilgisayar neden yavaş açılıyor? | **Sistem ve prosesler** → **Açılış** |
| Bu hafta ne oldu? | **Haftalık özet** |
| Bütün bunlar benim için ne anlama geliyor? | Robot: **Yapay zeka bağla** |

**Bilgisayarda bir tuhaflık var, ne yapayım?**

1. **Alarmlar ve günlükler** → **Alarmlar**: kırmızı bir şey var mı? Her alarm, saldırı değilse ne olabileceğini de söyler.
2. **Güvenlik izleme** → **Kendiliğinden başlayanlar**: yeni veya sıra dışı bir şey var mı?
3. **Bağlantılar** → **Şu an**: kırmızı satırlar en üsttedir. Tanımadığına çift tıkla.
4. **Düzenli (beaconing)**: "Şüpheli" ile "kurulu bir pakete ait değil" birlikteyse en güçlü işaret budur.
5. Sağ tık → **programını blokla**. Onu hemen durdurur, hiçbir şeyi silmez (Linux).
6. Emin değil misin? Yapay zekâya baktır ya da geçmişi JSON olarak kaydedip bilen birine göster.

---

# Ağ

## Bağlantılar: kim kiminle konuşuyor

![Bağlantılar penceresi](assets/connections.tr.png)

**Nedir?** Açık olan bütün bağlantıların canlı listesi: program, site, IP, port, ülke, risk, gelen ve giden veri.

**Ne işe yarar?** Verinin kime gittiğini görürsün, tanımadığın bir programı bulursun ve her şeyin gerçekten VPN'den geçtiğini kontrol edersin.

**Nasıl kullanılır?** ↓ veya ↑ satırına tıkla ya da Menü → **Bağlantılar**. Bir satıra **çift tıkla**, "Bu ne?" açılır: dosya, paket, servis, kullanıcı ve kendin kontrol etmen için komut. Bloklamak için **sağ tıkla**.

![Bu ne? penceresi](assets/details.tr.png)

<details><summary><b>Satırlar nasıl okunur?</b></summary>

- **Siteler adreslerinden tanınır.** Pek çoğu Cloudflare veya Amazon arkasındadır. SysNet yaklaşık 400 popüler adresle karşılaştırır, böylece `chatgpt.com (Cloudflare)` görürsün. Diğerleri "site bilinmiyor (Cloudflare)" diye çıkar.
- **Ülke**, adresin kayıtlı olduğu yerdir. Tablo uygulamanın içindedir, internette sorgu yapılmaz. Cloudflare, Google gibi firmalar aynı adresi bütün dünyada kullanır, yani sunucu çok daha yakında olabilir.
- **Port 443** normal şifreli web trafiğidir, 22 SSH, 53 DNS'tir.
- **Gecikme** ve **Kayıp** (Linux), bu sunucuya gidiş dönüşün ne kadar sürdüğünü ve kaç paketin yeniden gönderildiğini söyler. 150 ms veya %2'den sonra sarı olur. Yalnızca bir sunucu yavaşsa sorun oradadır, senin hattında değil.
- **"(sistem)"** sistem servisidir, örneğin `nordvpnd (sistem)` NordVPN'in kendisidir. **"Çekirdek ya da yeni kapandı"**: satırın programı artık yoktur.
- **"VPN/proxy"** (198.18.x.x) bilgisayarının içindeki sanal bir adrestir.
- **Altta soluk yazılanlar** VPN'den geçmez: tünelin kendisi ve ev ağın. Sarı **"VPN DIŞINDAN"** VPN'i kullanmıyor demektir, ona bak.

</details>

## Geçmiş ve en çok bağlanılanlar

![Bağlantı geçmişi](assets/past.tr.png)

**Nedir?** Son 90 günün bütün bağlantılarının günlüğü: tarih, süre, program, hedef ve veri miktarı.

**Ne işe yarar?** "Bilgisayarım dün gece ne yaptı?" ve "en çok hangi sitelere bağlanıyorum?" sorularını yanıtlar.

**Nasıl kullanılır?** Bağlantılar penceresindeki **Geçmiş** ve **En çok bağlanılanlar** sekmeleri. Son 1 saat, 24 saat, 7 gün, 30 gün veya tümünü seç; site, IP, program veya port ara. **JSON indir** seçtiğin dönemi kaydeder, örneğin bir SIEM veya kendi betiğin için.

![En çok bağlanılan siteler ve adresler](assets/top.tr.png)

## Beaconing: düzenli haber verenler

![Düzenli bağlantılar](assets/beacons.tr.png)

**Nedir?** Aynı adrese hep aynı aralıkla tekrar tekrar bağlanan programları arar.

**Ne işe yarar?** Zararlı yazılım çoğu zaman sunucusuna düzenli aralıklarla komut sorar. Bu ritim onu ele verir.

**Nasıl kullanılır?** **Düzenli (beaconing)** sekmesi. Her program için aralığı, ne kadar düzenli olduğunu, son 60 bağlantının resmini ve lehine ya da aleyhine olanları görürsün: kara liste, paketsiz program, bilinmeyen site, alışılmadık port.

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

E-posta, sohbet, bildirim ve güncellemeler de düzenlidir, yani ritim tek başına bir şey kanıtlamaz; "büyük ihtimalle normal" de garanti değildir. En az 11 bağlantı gerekir ve 25 saniyeden kısa aralıklar sürekli trafikten ayırt edilemez. Simülasyonlarda, aralığı %20'ye kadar oynayanlar neredeyse her seferinde bulundu, rastgele trafik ise en fazla 100'de 2 kez düzenli sanıldı. Aralık yarı yarıya oynuyorsa 30 veya daha fazla bağlantı gerekir.

</details>

## Açık kapılar (portlar)

![Açık kapılar](assets/ports.tr.png)

**Nedir?** Başkalarının bağlanmasını bekleyen programların listesi ve onlara kimin ulaşabildiği: ağdakiler mi, yalnızca bu bilgisayar mı.

**Ne işe yarar?** Ağa açık her port saldırgan için bir kapıdır. Gerekmeyen kapıları burada görürsün.

**Nasıl kullanılır?** **Bağlantılar** → **Açık kapılar**. Yeşil yalnızca bu bilgisayar, sarı ağdakiler, kırmızı ise Redis veya MongoDB gibi çoğu zaman şifre istemeyen bir servis demektir. Hangi program olduğunu görmek için satıra çift tıkla. Güvenlik duvarın bir kapıyı dışarıya yine de kapatıyor olabilir; SysNet programların ne sunduğunu gösterir.

## Risk puanı

**Nedir?** Her adres için yeşilden kırmızıya, 1 ile 10 arasında bir puan.

**Ne işe yarar?** IP adreslerinden hiç anlamasan bile neye bakman gerektiğini tek bakışta gösterir.

| Puan | Anlamı |
|---|---|
| 1–3, yeşil | Aleyhine bilinen bir şey yok. Bilinmeyen sahip, şifresiz ve alışılmadık port birer puan ekler. |
| 4–6, sarı | Bir veya iki kara listede. Çoğu zaman yanlış alarmdır. |
| 7–10, kırmızı | Üç ve daha fazla kara listede ya da suçluların yönettiği bir ağda. Satır en üste çıkar, bildirim gelir. |

**Nasıl kullanılır?** Nedenini görmek için fareyi puanın üstüne getir. [IPsum](https://github.com/stamparm/ipsum) ve [Spamhaus DROP](https://www.spamhaus.org/drop/) listeleri günde bir indirilir ve karşılaştırma **senin bilgisayarında** yapılır; hangi adresleri kullandığını kimse öğrenmez. 1 puan güvenli olduğunu, kırmızı da virüs olduğunu kanıtlamaz: önce programa bak.

## Tam görünüm (root yetkisi)

**Nedir?** Linux'ta yalnızca yöneticinin görebildiklerini görme izni.

**Ne işe yarar?** Her satırın bir adı olur. Bu izin olmadan bazı sistem servisleri belirsiz kalır ve insan boşuna paniğe kapılır. QUIC (YouTube, Google) de adres adres sayılır. Ayrıca SysNet bir an süren komutları ve şifre dosyalarını kimin açtığını da böyle fark eder.

**Nasıl kullanılır?** SysNet ilk açılışta sorar; şifreni **bir kez** gir. Sonra değiştirmek için: Menü → **Tam görünüm**. Pencerenin kendisi asla root olarak çalışmaz. Bunu küçük bir servis yapar; yalnızca sana yanıt verir ve komut kabul etmez.

## Adres, site ve program bloklama

![Blokla penceresi](assets/block.tr.png)

**Nedir?** Bir adresi, siteyi veya programın tamamını internetten kesen bir anahtar; 15 dakikadan 7 güne kadar ya da süresiz. Yalnızca Linux.

**Ne işe yarar?** Şüpheli bir şeyi hemen durdurur veya ders çalışırken dikkatini dağıtan siteleri kapatır.

**Nasıl kullanılır?** Bağlantılarda bir satıra sağ tıkla ya da Menü → **Blokla** de ve bir IP, aralık (`203.0.113.0/24`) veya site yaz. Süreyi sonradan **Süreyi değiştir** ile değiştirebilirsin.

- **IP adresleri** iki yönde bloklanır, VPN açıkken de. Tek bir adres birçok siteye hizmet edebilir; adres Cloudflare'in, Google'ın ya da senin VPN veya DNS'ininse SysNet önce uyarır.
- **Siteler** adlarıyla `/etc/hosts` üzerinden, `www.` ve `m.` ile birlikte bloklanır. IP'sini değil adını yaz.
- **Programlar** hiçbir adresten internete çıkamaz, başlattıkları da çıkamaz.
- **Süre zamanında biter**, SysNet kapalı olsa bile; yeniden başlatınca da blok sürer. Son blok bitince geride bir şey kalmaz.
- **Yardımcıdır, kilit değildir.** Yönetici şifresini bilen kaldırabilir; kendi proxy'si olan bir tarayıcı site blokunu aşabilir.

## VPN ışığı ve DNS testi

**Nedir?** Işık, trafiğinin VPN'den geçip geçmediğini gösterir. DNS testi, `example.com` gibi adları senin için kimin adrese çevirdiğini bulur.

**Ne işe yarar?** Yanıtlayan kişi girdiğin her siteyi görür. VPN açıkken kendi sağlayıcın yanıtlıyorsa buna **DNS sızıntısı** denir.

**Nasıl kullanılır?** İkisi de kendiliğinden çalışır. Menü → **DNS testini çalıştır** hemen başlatır.

| Sonuç | Anlamı |
|---|---|
| Yalnızca isim | VPN yok. Sorguları bu firma yanıtlıyor. |
| Sızıntı yok | Sorguları VPN'in yanıtlıyor. |
| Kontrol et | Başka biri yanıtlıyor, örneğin Google. Sen seçtiysen sorun yok. |
| **SIZINTI** | VPN açık ama sorguları kendi internet sağlayıcın yanıtlıyor. |

## Hız testi, rapor ve öneriler

![Hız raporu](assets/speeds.tr.png)

**Nedir?** İndirme, yükleme, ping ve yük altında ping testi; üç saatte bir kendiliğinden veya tek tıkla, geçmişiyle birlikte.

**Ne işe yarar?** Hattın yavaş olduğunu sağlayıcına kanıtlarsın; suçun VPN'de mi, Wi-Fi'da mı, akşam yoğunluğunda mı olduğunu görürsün.

**Nasıl kullanılır?** Paneldeki hız satırına tıkla. **Hız raporu** grafiği, VPN'li ve VPN'siz ortalamaları ve günün saatlerini gösterir; kopyala veya CSV olarak kaydet. **Ayarlar** → **Sözleşmedeki hızım** kısmına sözleşmedeki hızını yazarsan SysNet neyin "yavaş" olduğunu bilir.

![Bağlantı raporu](assets/report.tr.png)

Sonuç düşükse SysNet üç dakika sonra yeniden ölçer ve ancak hâlâ düşükse haber verir. **Bağlantı raporu** o zaman durumuna uyan öneriler gösterir: Wi-Fi bandı ve sinyali, güç tasarrufu, kablo, VPN, bufferbloat.

<details><summary><b>Ayrıntılar</b></summary>

- Otomatik test, hattı kimse kullanmıyorken başlar ve tarifeli bağlantıları atlar. Sıklığı veya kapatmak: **Ayarlar** → **Otomatik hız testi**.
- **Yük altında**, hat doluyken ölçülen pingdir. Normalden çok yüksekse evde biri bir şey indirdiğinde görüşmeler ve oyunlar takılır (bufferbloat).
- Sözleşme hızını girmediysen "düşük", her zamanki hızının yarısının altı demektir; yalnızca aynı şekilde yapılan testlerle karşılaştırılır.
- 100 Mbps'te bir test yaklaşık 100 MB indirir, üstüne yükleme gelir; hiçbir zaman 750 MB'ı pek aşmaz. Paketin sınırlıysa daha uzun aralık seç.

![Geçmiş penceresi](assets/history.tr.png)

</details>

## İnterneti hızlandır

![İnterneti hızlandır penceresi](assets/boost.tr.png)

**Nedir?** Bu bilgisayarda interneti yavaşlatabilen ayarlar; her birinin bir kutucuğu, açıklaması ve geri dönüşü var.

**Ne işe yarar?** Hattının zaten verdiği hızı alırsın. **Hiçbir ayar hattı sözleşmendeki hızın üstüne çıkarmaz.** En çok kazandıranlar çoğunlukla kablo, 5 GHz Wi-Fi ve yakındaki bir VPN sunucusudur.

**Nasıl kullanılır?** Menü → **İnterneti hızlandır**.

1. Önce bir hız testi yap ki karşılaştıracak bir şey olsun.
2. **Önerilenleri seç**'e, sonra **Uygula**'ya bas. SysNet yalnızca senin bilgisayarına uyanları önerir.
3. İki hız testi yap. **İşe yaradı mı?** bölümü öncesini ve sonrasını yüzdeyle gösterir, hızlandı mı yavaşladı mı söyler. Yalnızca aynı şekilde yapılan testler karşılaştırılır: VPN'li veya VPN'siz, Wi-Fi veya kablo.
4. Fark yok ya da yavaşladı mı? **Hepsini geri al** tam olarak önceki değerlere döner.

| Ayar | Ne yapar | Bilmen gereken |
|---|---|---|
| Wi-Fi güç tasarrufunu kapat | Wi-Fi çipi paketler arasında uyumaz | Linux laptoplarda çoğu zaman en çok kazandıran; biraz pil harcar |
| Bu Wi-Fi'da yalnızca 5 GHz kullan | Yavaş 2,4 GHz'e düşmez | Yalnızca bu ağ için; menzili daha kısa. Bağlanamazsa SysNet kendisi geri alır. |
| NordVPN'i NordLynx ile bağla | OpenVPN yerine WireGuard | Bir sonraki bağlanışta geçerli. Yalnızca Linux'ta NordVPN varsa |
| Güç tasarrufu modundan çık | Dengeli moda döner | Pil harcar |
| Hızlı hatlar için daha büyük tamponlar | Aynı anda daha çok veri yolda olabilir | Hızlı hatta ve uzak sunucularda işe yarar |
| Yüklemede BBR kullan | Gönderme hızını başka bir yolla ayarlar | Denemelik: Wi-Fi'da daha yavaş da olabilir |
| Fazla büyük paketlerden kaçın | Sayfalar takılınca Linux daha küçük paket dener | Denemelik, daha çok VPN'de |
| Windows tam hızda alabilsin | Auto-tuning'i yeniden açar | Yalnızca Windows; bazı hızlandırma programları kapatır |

Ayarlar yeniden başlatınca da kalır. Windows'ta iki ayar var: Wi-Fi güç tasarrufu ve auto-tuning.

<details><summary><b>Tam olarak ne değişiyor?</b></summary>

| Ayar | Nerede |
|---|---|
| Wi-Fi güç tasarrufu | `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` ve `iw dev … set power_save off`; Windows'ta etkin güç planı |
| 5 GHz | `nmcli connection modify … 802-11-wireless.band a` |
| NordLynx | `nordvpn set technology nordlynx` |
| Güç tasarrufu modu | masaüstü ayarlarındaki anahtarın aynısı |
| Tamponlar | `net.core.rmem_max`, `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`; değerler yalnızca yükseltilir, asla düşürülmez |
| BBR | `net.ipv4.tcp_congestion_control = bbr` |
| Paket boyu | `net.ipv4.tcp_mtu_probing = 1` |
| Auto-tuning | `netsh interface tcp set global autotuninglevel=normal` |

</details>

## Trafik raporu

![Trafik raporu](assets/traffic.tr.png)

**Nedir?** Verinin faturası: siteye, IP adresine, programa veya ülkeye göre. Yalnızca Linux.

**Ne işe yarar?** İnternet paketini neyin bitirdiğini ve bir programın gerekenden fazla yükleyip yüklemediğini görürsün.

**Nasıl kullanılır?** Menü → **Trafik raporu**. Dönemi ve gruplamayı seç, sütuna tıklayıp sırala, CSV olarak kaydet. TCP'yi çekirdek sayar, neredeyse kesindir. UDP/QUIC yalnızca tam görünümle adres adres sayılır.

## Tarayıcı kaydı

![Tarayıcı kaydı](assets/browser.tr.png)

**Nedir?** Brave, Chrome, Chromium, Edge veya Vivaldi'nin birkaç dakika boyunca kendi bağlantılarını kaydetmesi.

**Ne işe yarar?** Tahmin yerine tam siteyi öğrenirsin ve verini bir yere gönderen tarayıcı eklentilerini yakalarsın.

**Nasıl kullanılır?** Menü → **Tarayıcı kaydı** → **Kayıtla başlat** (Linux): tarayıcıyı ve 1-15 dakikayı seç. Elle, Windows'ta da: `brave://net-export` veya `chrome://net-export` aç, "Strip private information" seçili kalsın, kaydet; SysNet dosyayı indirilenlerde bulur. Her sunucuyu, onu yükleyen sayfayı, hangi eklentinin kiminle konuştuğunu ve tarayıcının DNS'ini atlayıp atlamadığını görürsün. Elle kaydettiğin dosyayı sonra sil: ziyaret ettiğin sayfaları içerir.

---

# Güvenlik

## Güvenlik puanı

![Güvenlik penceresi](assets/security.tr.png)

**Nedir?** En fazla 100 puanlık bir kontrol: güncellemeler, disk şifreleme, güvenlik duvarı, açık servisler, SELinux veya AppArmor, ekran kilidi, Wi-Fi şifrelemesi, DNS sızıntısı, kill switch ve daha fazlası.

**Ne işe yarar?** Neyin eksik olduğunu görür ve düzeltirsin.

**Nasıl kullanılır?** Menü → **Güvenlik**. Bir satır seç; neden önemli olduğunu ve ne yapman gerektiğini oku. Bazılarını SysNet **Şimdi düzelt** ile kendisi yapar. Yalnızca okuyabildiğini sayar, yüksek puan garanti değildir.

## Kill switch

**Nedir?** VPN düşünce programların interneti kesilir, VPN geri gelene kadar. Yalnızca Linux.

**Ne işe yarar?** Gerçek adresini birkaç saniyeliğine bile kimse görmez.

**Nasıl kullanılır?** VPN'i bağla, sonra Menü → **Kill switch**. VPN ışığının çevresindeki halka açık olduğunu gösterir. Yeniden başlatınca da geçerlidir. Ev ağı çalışmaya devam eder. Sanal makineler ve konteynerler kapsam dışıdır. **Otel veya kafe Wi-Fi'ında oturum açmadan önce kapat.**

## Yeni programlar

![İnternete çıkan programlar](assets/programs.tr.png)

**Nedir?** İnternete bir kez bile çıkmış bütün programların listesi; paketi, dosyası ve veri miktarıyla.

**Ne işe yarar?** Yeni bir şey internete çıkınca fark edersin.

**Nasıl kullanılır?** SysNet bir gün öğrenir, sonra her yeni programı haber verir. Liste **Güvenlik** → **Programlar**'da. "Paket yok", kendi indirdiğin bir şey olabilir; tanımıyorsan yakından bak.

## Ev ağı

![Ev ağındaki cihazlar](assets/network.tr.png)

**Nedir?** Ağındaki bütün cihazlar; yerel IP, işletim sistemi, üretici ve adla.

**Ne işe yarar?** Wi-Fi'ındaki yabancıyı fark edersin.

**Nasıl kullanılır?** **LAN** satırına tıkla. SysNet 15 dakikada bir bakar ve yeni cihazı haber verir. Yeni bir ağda önce senin olup olmadığını sorar, hayır dediğini asla taramaz. **Yalnızca kendi ağında kullan**, yurtta veya iş yerinde değil. İşletim sistemi dikkatli bir tahmindir; port taranmaz, giriş denenmez. NordVPN engelliyorsa: `nordvpn set lan-discovery on`.

## Güvenlik izleme: otomatik başlayanlar, kamera, USB, girişler

Menü → **Güvenlik izleme**. Saldırganların geride bıraktıklarını not eden dört liste. **İlk bakışta yalnızca öğrenir, sonra yeni olanı haber verir.** Her listenin kendi bildirim anahtarı vardır.

### Kendiliğinden başlayanlar

![Kendiliğinden başlayanlar](assets/autostarts.tr.png)

**Nedir?** Sen bir şey yapmadan başlayan her şey: otomatik başlatma dosyaları, systemd servis, zamanlayıcı ve soketleri, cron, `.bashrc` gibi kabuk dosyaları, SSH anahtarları, `ld.so.preload`, çekirdek modülleri, udev, PAM ve günde bir kez, herkes için root olarak çalışan programlar (SUID). Windows'ta Run anahtarları, başlangıç klasörü, servisler, zamanlanmış görevler ve Winlogon.

**Ne işe yarar?** Zararlı yazılım yeniden başlatınca da çalışmak için buralara bir şey bırakmak zorundadır. Güvenlikçiler buna kalıcılık (persistence) der.

**Nasıl kullanılır?** Yeni olanlar en üsttedir. **Sıra dışı**, `curl … | sh` gibi komutları veya `/tmp` içindeki dosyaları işaretler; ipucudur, kanıt değildir. Her satırda araştırabileceğin [MITRE ATT&CK](https://attack.mitre.org/) numarası vardır. Kayıt seninse **Bunları tanıyorum**'a bas. **Ne oldu** geçmişi gösterir.

Kurulu bir pakete ait olanlar için bildirim gelmez; ama dosya sonradan değiştirilmişse gelir. Yani `/etc/profile` içine eklenen bir satır veya `chmod u+s /usr/bin/bash` haber verilir.

### Kamera ve mikrofon

![Kamera ve mikrofon](assets/camera.tr.png)

**Nedir?** Hangi programın, ne zaman ve ne kadar kullandığı. SysNet ne kaydedildiğini asla görmez ve duymaz.

**Ne işe yarar?** Sana sormadan dinleyen bir programı fark edersin. Her programın ilk kullanımı haber verilir.

### USB

![USB cihazları](assets/usb.tr.png)

**Nedir?** Hangi cihazın ne zaman takıldığı.

**Ne işe yarar?** Bir bellek klavye gibi davranıp komut yazabilir (BadUSB). Bu yüzden klavye görünen yeni bir cihaz için açık bir uyarı gelir.

### Girişler

![Girişler](assets/logins.tr.png)

**Nedir?** Giriş ekranında, `sudo`'da ve SSH'de girilen yanlış şifreler ve bütün SSH girişleri. Yalnızca Linux.

**Ne işe yarar?** Biri şifre deniyorsa fark edersin. 10 dakikada 5 yanlış şifrede ve yeni bir adresten SSH ile girildiğinde bildirim gelir.

## Virüs koruması: indirilenler, tarama, karantina

![Virüs koruması](assets/protection.tr.png)

**Nedir?** Kendisi virüs laboratuvarı gibi davranmak yerine iyi tarayıcıları çalıştıran bir antivirüs: Linux'ta ClamAV, Windows'ta Microsoft Defender (ya da hangi antivirüs kuruluysa), bilinen zararlıların listesi, kendi analizi ve anahtar girersen VirusTotal.

**Ne işe yarar?** İndirdiğin dosya, sen açamadan önce incelenir.

**İndirilen dosyaya ne olur?**

1. Tamamlanır tamamlanmaz kapalı bir klasöre taşınır. Orada kimse çalıştıramaz.
2. SysNet onu ayrı bir proseste inceler; Linux'ta bubblewrap varsa ağı olmayan ve dosyalarını görmeyen bir odada. Sahte uzantı (`fatura.pdf.exe`), paketlenmiş kod, makrolar, saldırgan komutları, arşivlerin içindeki programlar ve çok daha fazlasına bakar.
3. Virüs tarayıcısı ve bilinen zararlılar listesi söz alır.
4. VirusTotal'e dosyanın parmak izi sorulur. Orada kimse tanımıyorsa ve izin verdiysen 100 MB'a kadar programlar, betikler ve arşivler yüklenir; VirusTotal bunları kendi sandbox'larında çalıştırır.
5. **Temiz:** eski adıyla İndirilenler'e döner, haber alırsın. **Şüpheli:** kararını bekler. **Zararlı:** karantinaya gider.

**Nasıl kullanılır?** Menü → **Virüs koruması**. **Tarama** sekmesinde hızlı tarama, tam tarama ve tek klasör veya dosya taraması var. **Karantina** sekmesinde dosyaları geri koyabilir ya da tamamen silebilirsin.

![Virüs koruması ayarları](assets/protection-settings.tr.png)

| Bunları da izler | Nasıl |
|---|---|
| Masaüstüne, geçici klasörlere ve otomatik başlatmaya gelen yeni programlar | 4 saniyede bir |
| Sistem klasörleri dışından başlayan programlar | 3 saniyede bir, her biri bir kez |
| USB bellekler | takılınca taranır |
| Fidye yazılımları | belgeler, resimler ve masaüstünde üç gizli tuzak dosyası; değiştiren alarmı çaldırır |
| Tüm bilgisayar | haftada bir, şarjdayken hızlı tarama |

**Müdahale, sen açana kadar kapalıdır.** O zamana kadar SysNet yalnızca haber verir; tek istisna, indirilenlerdeki bilinen zararlılardır, onlar karantinaya gider. **SysNet kendisi müdahale edebilsin** açıkken güçlü saldırı işaretlerinin (örneğin uzaktan yönetilen kabuk) arkasındaki programı durdurur ve dosyasını kilitler. Sistem programlarına ve masaüstüne asla dokunulmaz. Bir alarmda bunu elle de yapabilirsin: **Durdur, karantinaya al**.

<details><summary><b>VirusTotal: anahtar, sınırlar ve gizlilik</b></summary>

- [virustotal.com](https://www.virustotal.com/gui/my-apikey) üzerinde ücretsiz bir hesap gerekir. Ücretsiz anahtar kişisel kullanım içindir, dakikada 4 ve günde 500 sorguya izin verir; SysNet buna uyar.
- Anahtar masaüstünün anahtarlığında ya da yalnızca senin okuyabildiğin bir dosyada durur.
- **Yüklediğini başkaları görebilir:** VirusTotal dosyaları ortaklarıyla paylaşır. **Ayarlar** bölümünde üç ayrı düğme var: parmak izini sor, programları yükle, belgeleri yükle. Belgeler sen açana kadar kapalıdır. Dosyanın adı hiçbir zaman gönderilmez.
- Anahtar yoksa **VirusTotal'de aç** dosyanın sayfasını tarayıcıda gösterir.

</details>

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

- **ESET ya da Avast değildir.** SysNet'in virüs laboratuvarı ve çekirdekte sürücüsü yok. Yeni dosyayı açıldığı anda değil, saniyeler sonra fark eder; siteleri ve e-postayı süzmez. Windows'ta bunu Defender yapmaya devam eder, onu açık bırak.
- **Kapalı klasör ayrı bir bilgisayar değildir.** Bilinmeyen programlar ne yaptıklarını görmek için bilgisayarında çalıştırılmaz. Bunu yalnızca VirusTotal yapar.
- **Kendi analizi hiçbir dosyaya zararlı demez,** yalnızca "şüpheli" der. Hükmü tarayıcılar ve listeler verir.
- **Yanlış alarm olur,** en çok da küçük, imzasız programlarda. **Yine de bana ver** dersen hatırlar.
- ClamAV, `clamd` servisi çalışmıyorsa her bakışta yarım dakikaya kadar süre ve 1 GB'tan fazla bellek ister. E-posta ve bilinen zararlılarda iyidir, yepyeni olanlarda daha zayıftır.
- İndirilenler'deki bir belgeyi yeniden kaydedersen yerinde kalır.

</details>

## Alarmlar: sızma işaretleri

![Alarmlar](assets/alarms.tr.png)

**Nedir?** SysNet bilgisayarda olanları saldırganların bıraktığı izlerle, yani IoC'lerle (indicators of compromise) karşılaştırır ve seni uyarır.

**Ne işe yarar?** Sızmayı haftalar sonra değil, olurken öğrenirsin.

**Nasıl kullanılır?** Kendiliğinden çalışır. Menü → **Alarmlar ve günlükler**. Menü düğmesindeki kırmızı veya sarı nokta yeni bir şey olduğunu gösterir. Bir satırı seç; ne anlama geldiğini, saldırı değilse ne olabileceğini ve hangi programın başlattığını okursun. **Bunu tanıyorum** aynı şeyi bundan sonra susturur. **Adresi blokla** bağlantıyı keser (Linux).

| Neye uyarır | Örnekler |
|---|---|
| Uzaktan yönetilen kabuk | Ağ bağlantısına bağlı bir komut satırı (reverse shell) |
| Saldırgan komutları | `/etc/shadow` okumak, SUID program aramak, `curl … \| sh`, gizlenmiş PowerShell, güvenlik duvarını veya Defender'ı kapatmak, günlükleri ya da geri yükleme noktalarını silmek, arka planda mimikatz, linpeas, nmap |
| Etrafı kolaçan eden biri | `whoami`, `uname`, `ps`, `ip a`, `/etc/passwd` gibi komutlar; birkaç dakika içinde art arda ve senin yazmadıkların |
| Bağlantılar | Bilinen komuta sunucuları (C2), 4444, 1337 ve 31337 gibi portlar, madencilik havuzları, `/tmp` içinden internete çıkan program, saat gibi düzenli bağlantı (beaconing), alışılmadık biçimde bir saatte tek adrese 1 GB'tan fazla veri |
| Açık kapılar | Böyle bir portta başkalarını bekleyen program |
| Sahte programlar | Kendine `svchost` veya `kworker` diyen ama başka yerde duran ya da dosyası silinmiş program |
| Şifre hırsızları | Orada işi olmayan bir program kayıtlı tarayıcı şifrelerini, SSH anahtarlarını veya `/etc/shadow` dosyasını açarsa (Linux, tam görünümle) |
| Makine | 5 dakika %90 işlemci, her zamankinden çok daha fazla RAM kullanan program, neredeyse dolu RAM, 90 °C ve üstü |

**Kendi terminalinde yazdıkların yalnızca not edilir, uyarı gelmez.** Böylece nmap veya Metasploit ile rahatça çalışabilirsin. Onları da duymak istersen **Kendi terminalim için de uyar**'ı işaretle.

<details><summary><b>Ne kadar güvenebilirim?</b></summary>

- **Alarm yoksa güvendesin demek değildir.** Kurallar yaygın araçları ve alışkanlıkları bilir. Kendi aracını yazan ve SysNet'i tanıyan biri bunlardan kaçabilir.
- **Alarm da tek başına kanıt değildir.** Kurulumlar, yedekleme ve yöneticiler bazı aynı şeyleri yapar. Bu yüzden her alarm zararsız açıklamayı da yazar.
- **Linux'ta tam görünümle** çekirdek başlayan her programı SysNet'e bildirir; saniyenin binde biri süren komut bile fark edilir. Tam görünüm yoksa ve Windows'ta saniyede bir bakar, çok kısa olanları kaçırır.
- **Ne saklanır:** yalnızca bir kurala uyan komutlar, şifreleri karartılmış olarak. Diğerleri hemen unutulur.
- Komuta sunucusu listesi günde bir kez [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds)'ten gelir ve senin bilgisayarında karşılaştırılır.

</details>

## Erişimler: hangi program neye erişti

![Erişimler](assets/access.tr.png)

**Nedir?** Program başına bir satır: internette kaç yer ve ne kadar veri, kamera, mikrofon, konum (Windows), şifre ve anahtar dosyaları, kendiliğinden başlayıp başlamadığı. Altında seçtiğin programın geçmişi durur.

**Ne işe yarar?** "Bu program neden tarayıcı şifrelerimi okuyor?"

**Nasıl kullanılır?** **Alarmlar ve günlükler** → **Erişimler**. Olağan dışı olanlar en üsttedir. SysNet tarayıcı şifrelerini ve oturumlarını, SSH ve GPG anahtarlarını, şifre kasalarını, bulut ve Git erişimini, kripto cüzdanlarını ve `/etc/shadow` dosyasını izler. Dosyanın açıldığını görür, içinde ne olduğunu asla görmez. Linux'ta tam görünüm ister; Windows, dosyayı kimin açtığını sıradan kullanıcıya söylemez.

## Olay günlüğü

![Olay günlüğü](assets/events.tr.png)

**Nedir?** Sistemin kendi günlüğü; Windows Olay Görüntüleyicisi gibi ama okunabilir. Linux'ta systemd journal, Windows'ta olay günlüğü.

**Ne işe yarar?** Bir şeyin neden çalışmadığını bulur; yanlış şifreleri, yeni kullanıcıları, yeni servisleri, silinen günlükleri ve Microsoft Defender'ın bulduklarını görürsün.

**Nasıl kullanılır?** **Alarmlar ve günlükler** → **Olay günlüğü**. Güvenlik, hatalar, uyarılar veya hepsini ve dönemi seç. Yaklaşık 30 tür kayıt sade dille açıklanır; sarı olanlar saldırı izi olabilir. **Dosyaya kaydet** CSV yazar. Windows'ta "Security" günlüğü yönetici ister. Solda, Olay Görüntüleyicisi'ndeki gibi günlüğün bir bölümünü seçersin: güvenlik, çekirdek, hizmetler, güncellemeler, ağ, uzaktan erişim ve diğerleri. **Bu olunca alarm ver…** seçili kayıttan bir kural yapar.

## Kendi alarm kurallarım

![Kendi kurallarım](assets/rules.tr.png)

**Nedir?** Kendi "şu olunca haber ver" listen. İki kural baştan hazırdır: yeni kullanıcı oluşturuldu ve biri yönetici oldu.

**Ne işe yarar?** Yalnızca SysNet'in bildiklerini değil, senin için önemli olanı da duyarsın.

**Nasıl kullanılır?** **Alarmlar ve günlükler** → **Kurallarım** → **Yeni kural…** veya **Hazır kurallar…**. Olayı seç, içinde ne geçmesi gerektiğini ve ne kadar ciddi olduğunu yaz. `*` her şeyin yerine geçer, `|` "veya" demektir.

| Olay | Örnek |
|---|---|
| Yeni kullanıcı, yeni yönetici | SysNet kapalıyken eklenenler de |
| Yanlış şifre | 5 dakikada 3 kez |
| Sistem günlüğünde kayıt | `sshd*Accepted*` |
| Komut, program | `nmap *\|hydra *` |
| Bağlantı | Rusya'ya giden her bağlantı için `* RU` |
| Yeni açık port, otomatik başlatma, USB aygıtı, şifrelere erişim | |
| İşlemci, bellek, sıcaklık, disk | 10 dakika boyunca %95 üstü |
| Dosya veya klasör | `/etc/ssh` ya da siten: yeni, değişen, silinen |

**Ne yapılsın** yalnızca haber vermek olmayabilir: programı durdur, dosyasını kilitle ya da adresi bir gün engelle. Bunun için **SysNet kendisi müdahale edebilsin** açık olmalı; engelleme ayrıca şifreni sorar. Kuralı önce **Yalnızca haber ver** ile dene.

## Güncellemeler

![Güncellemeler](assets/updates.tr.png)

**Nedir?** Sistem, programlar ve SysNet için bekleyen güncellemelerin listesi.

**Ne işe yarar?** Saldırıların çoğu, güncellemesi çoktan çıkmış açıkları kullanır.

**Nasıl kullanılır?** **Güvenlik** → **Güncellemeler**. SysNet günde bir bakar, güvenlik güncellemesi bekliyorsa haber verir. **Hepsini kur** veya **Sadece güvenlik** (Fedora) şifreni sorar ve `dnf` ya da `apt` çalıştırır; SysNet'i kapatsan da sürer. Windows'ta programları `winget` ile kurar, Windows'un kendisi için Windows Update'i açar. Sen tıklamadan hiçbir şey kurulmaz. Yeni SysNet sürümü yalnızca haber verilir ve indirme sayfası açılır.

## Sıkılaştırma

![Sıkılaştırma](assets/hardening.tr.png)

**Nedir?** Normalde açık duran kapıları kapatan ayarların listesi (hardening): Linux'ta yaklaşık 20, Windows'ta 18 madde, kendi puanıyla.

**Ne işe yarar?** Saldırıyı daha olmadan zorlaştırır.

**Nasıl kullanılır?** **Güvenlik** → **Sıkılaştırma**. Her madde ne işe yaradığını ve neyin çalışmayabileceğini söyler. İşaretle ve **Uygula**'ya bas. İşareti kaldırırsan önceki hâline döner. Karar vermen gerekenler, örneğin şifresiz SSH, kopyalanacak komut olarak gelir.

- **Linux:** çekirdek bilgileri, eBPF, başka programların belleğini okuma, bağlantı hileleri, yönlendirilen trafik, ev klasörü ve anahtar izinleri, SSH, otomatik güncelleme, gereksiz hizmetler, işlemci açıkları, otomatik giriş, DNS, USBGuard.
- **Windows:** Kullanıcı Hesabı Denetimi, SMB 1, Uzak Masaüstü, otomatik çalıştırma, LLMNR, saklanan şifrelerin korunması, bellek bütünlüğü, PowerShell kaydı, güvenlik duvarı, SmartScreen, dosya uzantıları. Windows, tüm bilgisayarı etkileyen her değişiklikten önce sorar.

## Yedekleme: sistem imajı, dosyalar, Drive, sunucu, USB

![Yedekleme](assets/backup.tr.png)

**Nedir?** Bir plan yaptıktan sonra kendiliğinden çalışan yedekleme. Aktif olup olmadığını **Güvenlik** bölümünün en üstünde görürsün.

**Ne işe yarar?** Bozulan diske, çalınan laptopa, fidye yazılımına ve kendi yanlış tıklamana karşı.

**Nasıl kullanılır?** Menü → **Yedekleme** → **Yeni plan**. Planın önündeki tik onu açar ve kapatır.

![Yedekleme planı](assets/backup-plan.tr.png)

| Ne | Ne elde edersin |
|---|---|
| **1. Tüm sistemin imajı** | Linux: USB bellekten açılan ve boş diskte bile her şeyi geri getiren tek bir ISO. İlki planı kaydedince hemen başlar. Windows: Windows'un kendi sistem görüntüsü. |
| **2. Tüm dosyalarım** | ev klasörün; önbellekler ve çöp kutusu hariç |
| **3. Seçtiğim klasörler** | yalnızca eklediklerin |

| Nasıl | Ne için iyi |
|---|---|
| **Akıllı** | dosyalar için en iyi seçim: yalnızca değişenler gider, eski sürümler kalır ([restic](https://restic.net)) |
| **Her seferinde tek dosya** | ZIP veya şifreli arşiv (`.tar.gz.gpg`, Linux) |
| **Düz kopya, eşitleme gibi** | USB diskte sıradan dosyalar; değişen ve silinenler `older` klasörüne taşınır |

| Nereye | Bilmen gereken |
|---|---|
| **Yalnızca bu bilgisayar** | Linux'ta sistem imajı için: her zaman en yenisi durur. SysNet dışarıda bir kopya olana kadar sarı not gösterir ve iki haftada bir hatırlatır. |
| **USB disk** | SysNet diski tanır. Zamanı geldiğinde takılı değilse takmanı ister ve kendiliğinden başlar. |
| **SSH ile sunucu** | şifreyle değil SSH anahtarınla. **Bağlantıyı dene** sunucunun parmak izini gösterir ve bir kez sorar. |
| **Google Drive** | tarayıcıda izin verirsin. SysNet orada yalnızca kendi oluşturduğu dosyaları görebilir. |
| **Proton Drive** | [Proton'un kendi programıyla](https://developer.proton.me/drive-cli); SysNet sana sorup indirir. Girişi tarayıcıda yaparsın. Proton dosyaları senin bilgisayarında şifreler ve okuyamaz. |
| **Başka klasör** | ağ diski, ikinci disk |

- **Ne sıklıkta:** sürekli (15 dakikada bir), günlük, haftalık veya aylık; istersen belli bir saatte ya da yalnızca elle. Sistem imajı 12:30 civarında alınır. Bilgisayar o saatte kapalıysa yedek, açılınca alınır.
- **Sakla:** başta 7 günlük, 4 haftalık ve 3 aylık yedek. Ya da **3 kopya**: en yeni, en çok bir haftalık ve en çok beş haftalık; yeterince zaman geçince en eskisi her zaman en az bir haftalıktır. **En çok** ile GB sınırı koyarsın, önce en eskiler silinir.
- **Ne kadar yer?** **Akıllı** yöntemde on sürüm bir sürümden pek fazla yer tutmaz, çünkü yalnızca değişenler saklanır. **Her seferinde tek dosya** yönteminde her kopya tam yer kaplar.
- **Şifreleme** senin seçimin. Dosyalar bilgisayarından çıkmadan önce şifrelenir. Şifreyi bir yere yaz ve başka yerde sakla: **onsuz dosyaları kimse geri getiremez.**
- **Geri alma:** **Geri yükle** sekmesinde bir gün ve bir klasör seç. Hiçbir şeyin üzerine yazılmaz.

<details><summary><b>Tüm sistemi ISO'dan geri getirme (Linux)</b></summary>

1. ISO'yu USB belleğe yaz, örneğin Fedora Media Writer → **Select .iso file**. Bellekteki her şey silinir.
2. Bilgisayarı bellekten başlat ve ilk satırı seç: **Relax-and-Recover (BIOS or UEFI without Secure Boot)**. Secure Boot açıksa ikinci satırı seç. Hiçbir şey seçmezsen bilgisayar her zamanki gibi açılır.
3. `root` olarak gir, şifre sorulmaz. `rear recover` yaz. **Bu, bilgisayarın diskini siler**, sonra sistemi geri getirir.
4. `reboot` yaz ve belleği çıkar.

ISO, [Relax-and-Recover](https://relax-and-recover.org) ile yapılır. Bu bölüm her değiştiğinde GitHub bütün yolu dener: gerçek bir Fedora kendi imajını alır, imaj boş bir diskte açılır ve kopyanın aynı dosya ve paketlerle çalışması gerekir ([test](tests/image_vm.py)). Şifreli disk yolda senden yeni bir parola ister. Kendi donanımın ayrı konu: bilgisayarın bellekten açıldığını en az bir kez dene.

Şifresiz ISO, sistemin bildiği her şeyi içerir; parola hash'leri ve kayıtlı Wi-Fi'ler dahil. Ev anahtarın gibi sakla. Şifreliyse dosya `.iso.gpg` olur; önce başka bir bilgisayarda çöz: `gpg -d -o system.iso DOSYA.iso.gpg`.

</details>

<details><summary><b>Dosyaları SysNet olmadan geri alma</b></summary>

- **Akıllı:** `restic -r KLASÖR snapshots`, sonra `restic -r KLASÖR restore latest --target geri`. Şifresiz planın şifresi `sysnet`tir, çünkü restic her zaman bir şifre ister.
- **Şifreli arşiv:** `gpg -d DOSYA.tar.gz.gpg | tar xz`
- **ZIP ve düz kopya:** normal dosya gibi aç.

</details>

<details><summary><b>Fidye yazılımı, Google Drive ve diğer tuzaklar</b></summary>

- Sürekli takılı duran diski fidye yazılımı da şifreleyebilir. Haftada bir taktığın ikinci bir disk için de plan yap.
- SysNet'in fidye yazılımı tuzağı alarm verince, iyi kopyalar bozulmasın diye sen izin verene kadar bütün yedeklemeler durur.
- **Haftalar sonra fark edilen zararlı:** o gelmeden önceki kopyaya dön. Sistemi o imajdan, belgelerini o günden geri al; güvenmediğin programları geri alma. En eski kopyan ne kadar eskiyse o kadar iyi: en az bir ay sakla.
- **Disk şifrelemesi yedeği şifrelemez.** Bilgisayar kapalıyken diski korur. Oradan kopyalanan dosya yeniden okunabilir hâldedir; bu yüzden Google Drive, sunucu ve evden çıkan USB disk için **şifrele** seçeneğini aç. Proton Drive istisnadır, kendisi şifreler.
- **Bilgisayarda yer az mı?** İki plan yap: kişisel dosyaların olmadan imaj ve **Akıllı** yöntemle USB diske **Tüm dosyalarım**. İkincisi burada neredeyse hiç yer istemez ve ilk seferden sonra yalnızca değişenleri gönderir.
- İmajlar büyüktür. Ücretsiz hesaplar çoğu zaman yetmez; en kolay yer exFAT veya ext4 biçimli bir USB disktir, çünkü FAT32 4 GB'tan büyük dosya almaz.
- Google Drive'a [rclone](https://rclone.org/drive/) ile bağlanılır. Kendi ID'n yoksa rclone'un ortak ID'si kullanılır; Google onu Nisan 2027'den itibaren çok yavaşlatacak. Kendi ID'ni almak ücretsizdir, [rclone.org](https://rclone.org/drive/#making-your-own-client-id) anlatıyor.
- Kotalı bağlantıdayken internet üzerinden yedekleme bekler; pil %40'ın altındayken hepsi bekler.
- Akıllı yedeğin küçük bir bölümü ayda bir yeniden okunup kontrol edilir.

</details>

## Zamanda geri dön: dün, geçen hafta, geçen ay

![Düne dön](assets/snapshots.tr.png)

**Nedir?** Sistem için zaman makinesi. SysNet her gün sistemin durumunu hatırlar; btrfs ile bu bir saniye sürer.

**Ne işe yarar?** Bir güncelleme, sürücü veya yanlış bir indirme bir şeyi bozduğunda ya da günler önce yerleşmiş bir zararlı bulunduğunda.

**Nasıl kullanılır?** Menü → **Yedekleme** → **Düne dön** → **Aç**. Gerektiğinde bir gün seç, **Bu güne dön**'e bas ve yeniden başlat. Bir yeniden başlatma kadar sürer.

| | |
|---|---|
| **Geri döner** | programlar, güncellemeler, sürücüler, ayarlar, sistem parolaları ve `/var` altındaki her şey (veritabanları, sanal makineler gibi) |
| **Olduğu gibi kalır** | `/home` içindeki kişisel dosyaların ve SysNet'in aldığı imajlar |
| **Saklanır** | 7 gün, 4 hafta ve 3 ay; ayrıca SysNet ile kurulan güncellemelerden önceki son 3 durum. Elle kaydettiğin sen silene kadar kalır. |

- **Vazgeçtin mi?** Bıraktığın sistem de saklanır (**geri dönmeden önce**). Onu seçip geri gelirsin.
- **Sistem hiç açılmıyor mu?** Bilgisayar açılırken Esc'e bas veya Shift'i basılı tut. Menüde **SysNet: system of 2027-01-02 12:00** gibi satırlar vardır. O gün sorunsuzsa SysNet'i aç ve kalıcı olarak ona dön.
- **Yer:** başta hiç, sonra yalnızca değişenler kadar. Boş yer 20 GB'ın altına inince (küçük disklerde onda biri) en eskiler kendiliğinden silinir.

<details><summary><b>Neyi yapamaz?</b></summary>

- **Yedek değildir.** Her şey aynı diskte durur. Disk bozulursa veya root yetkili bir saldırgan silerse gider. Yedeklerini bırakma.
- **Zararlı `/home` içinde de olabilir,** örneğin masaüstünün otomatik başlatmasında. Geri dönmek ona dokunmaz. Sonra **Güvenlik izleme** → **Kendiliğinden başlayanlar**'a bak; şüphen varsa dosyalarını o günden önceki yedekten al.
- **Bölümlü btrfs ister;** Fedora böyle kurar. Snapper kullanan sistemlerde (openSUSE) benzeri zaten vardır, onlara dokunmaz.
- **Nasıl test ediliyor?** GitHub'da gerçek bir Fedora yeni çekirdek alır, eskisini kaybeder, bilerek bozulur, geri döner ve eskisi gibi çalışması gerekir; açılış menüsünden de denenir ([test](tests/snap_vm.py)).

</details>

---

# Sistem

Menü → **Sistem ve prosesler** ya da **Sistem** satırına tıkla.

## Prosesler ve canlı görünüm

![Sistem penceresi](assets/system.tr.png)

**Nedir?** btop tarzı bir görev yöneticisi: sıcaklığıyla her çekirdek, bellek, disk, pil ve bütün programlar.

**Ne işe yarar?** Fanın neden bağırdığını bulur, takılan programı kapatırsın.

**Nasıl kullanılır?** Ara, sütuna tıklayıp sırala, programa göre grupla. Çift tıklama ne olduğunu gösterir, sağ tık internetini keser. **Prosesi kapat** nazikçe ister, **Zorla kapat** beklemez. Bilgisayarın çalışması için gerekenleri SysNet kapatmaz.

<details><summary><b>Pil ve yük ortalaması</b></summary>

- **Sağlık**, pilin yeniyken aldığı şarjın yüzde kaçını hâlâ alabildiğidir. %80 ve üstü iyi, %60 altı yıpranmıştır. Pil çok döngüye rağmen yeni gibi olduğunu söylüyorsa SysNet inanmaz ve **Sağlık belirsiz** yazar. SysNet açıkken bir kez doluyken %20'nin altına kadar kullan: verdiği enerjiyi ölçüp gerçek sağlığı gösterir.
- **Yük ortalaması**, son 1, 5 ve 15 dakikada kaç işin aynı anda çalışmak istediğidir. Çekirdek sayısının altındaysa sorun yoktur.

</details>

## Son dakika: bilgisayarı ne zorluyor?

![Canlı grafikler](assets/live.tr.png)

**Nedir?** Son 60 saniyenin dört grafiği: işlemci, disk, ağ ve bellek; her birinde en çok kullanan programlar. Windows Kaynak İzleyicisi'nin gösterdiklerini gösterir, üstüne ne anlama geldiğini söyler.

**Ne işe yarar?** "Şu an neden yavaş?" En üstteki cümle yanıtlar, örneğin diskin yetişemediğini söyler ve programın adını verir.

**Nasıl kullanılır?** **Canlı** sekmesi. Mor çizgi, işlemcinin en yüksek hızına göre yüzde kaçta çalıştığıdır. Mavi okuma ve indirme, turuncu yazma ve yüklemedir.

| Kelime | Anlamı | Ne zaman bakmalı |
|---|---|---|
| Disk meşgul | Diskin zamanının ne kadarında işi vardı | Sürekli %90'ın üstündeyse: programlar bekliyor |
| Katı hata | Aranan şey bellekte yoktu, diskten alındı | Saniyede yüzlerce ve bellek %80'in üstündeyse: RAM yetmiyor ya da çok program açık |
| Hat dolu | Trafiğin sözleşmene veya her zamanki hız testine oranı | Sürekli %100'e yakınsa: internetteki her şey yavaşlar |

Proses listesinde de **Okuma** ve **Yazma** sütunları var. Linux'ta yalnızca kendi programların için dolar; sistemin yaptıkları "Sistem ve diğerleri" olarak görünür. Windows'ta ağ ve diğer cihazlar da dahildir.

## Bu dosyayı kim kullanıyor?

![Dosya arama](assets/files.tr.png)

**Nedir?** Bir dosyayı veya klasörü açık tutan programları bulur.

**Ne işe yarar?** "Dosya kullanımda" deniyor ya da USB bellek çıkarılamıyorsa kimin tuttuğunu burada görürsün.

**Nasıl kullanılır?** **Dosya ara** sekmesi. Dosya veya klasör seç ya da Linux'ta adın bir parçasını yaz. Programı normal yoldan kapat; olmazsa buradan bitir. Başka kullanıcıların programları görünmez, sayfa kaç tane olduğunu söyler.

## Sıcaklık, CPU, RAM ve fan geçmişi

![Sıcaklık raporu](assets/heat.tr.png)

**Nedir?** 24 saat, hafta, ay veya yıl için dört grafik; her birinde ortalama, en yüksek değer ve hangi aralıkta ne kadar çalıştığı.

**Ne işe yarar?** "Dün saat 15'te bilgisayarı ne ısıttı?" sorusunu yanıtlar. **Grafikte herhangi bir noktaya tıkla**, sağda o an hangi programların çalıştığını görürsün. Tıklamazsan bütün dönemin en çok yoranları çıkar.

![CPU kullanımı](assets/cpu.tr.png)

- **Sıcak ve yoğun** ise bir program akla gelir. **Boştayken sıcak** ise toz veya kapanmış fan.
- **RAM** sık sık %90'ın üstündeyse bilgisayar takas kullanmak zorunda kalır ve yavaşlar.

![RAM](assets/memory.tr.png)

- **Fan:** SysNet hızını gösterir, asla ayarlamaz. İşlemci sıcakken fan duruyorsa bunu söyler. Bazı laptoplar hızı bildirmez.

![Fan](assets/fan.tr.png)

**Raporu kopyala** metin verir, **Raporu kaydet…** dört değerin ve en çok yoran programların bulunduğu CSV veya JSON dosyası. SysNet yalnızca açıkken ölçer. Windows'ta sıcaklık ve fan okunamaz.

**Sıcaklık alarmı:** İşlemci 15 saniye boyunca 90 °C veya üstünde ya da 10 dakika boyunca ortalama 80 °C veya üstünde kalırsa bildirim en çok yoran programı söyler. Değiştirmek için: **Ayarlar** → **Sıcaklık alarmı**.

## Güç: işlemci sınırı ve pil koruması

![İşlemci sınırı ve pil koruması](assets/limit.tr.png)

### İşlemci sınırı

**Nedir?** İşlemcinin çıkabileceği en yüksek hız, tam hızının yüzdesi olarak.

**Ne işe yarar?** Bilgisayar daha az ısınır, fan daha sessiz çalışır, pil daha uzun gider, çünkü en çok elektriği en yüksek hızlar harcar. İnternet, video ve yazı işlerinde farkı pek anlamazsın; oyun ve video dışa aktarma daha uzun sürer.

**Nasıl kullanılır?** **−**, **+**, kaydırıcı veya bir düğmeyle değeri seç ve **Uygula**'ya bas. Çok ısınan bir laptop için %70 iyi bir başlangıçtır. **Sınırı kaldır** %100'e döndürür.

**Otomatik**, pilde ve fişte ayrı sınır kullanır. Linux'ta 90 °C'de üçüncü bir sınır başlar ve işlemci 75 °C'ye inince biter.

**Kalıcıdır**, yeniden başlatınca ve panel kapalıyken de geçerlidir. Intel işlemcili Linux'ta `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct` ile aynı işi yapar; o komut tek başına yeniden başlatmada kaybolur. Windows'ta etkin güç planındaki "En yüksek işlemci durumu"nu değiştirir.

### Pil koruması

**Nedir?** Şarj %60, 70, 80 veya 90'da durur.

**Ne işe yarar?** Lityum pil, sürekli dolu ve sıcak dururken en hızlı yıpranır. Laptopun çoğunlukla fişteyse %80 iyi bir değerdir. Uzun yolculuktan önce **Tam doldur**'u seç.

**Nasıl kullanılır?** Aynı sayfada. Laptopun desteklemesi gerekir, birçok ThinkPad ve ASUS modeli destekler; desteklemiyorsa sayfa bunu söyler. Windows'ta bunu yalnızca üreticinin kendi programı yapabilir.

## Diskler

![Diskler](assets/disks.tr.png)

**Nedir?** Disklerin kendi sağlıkları hakkında söyledikleri (SMART) ve ne zaman dolacakları.

**Ne işe yarar?** Disk bozulmadan önce yedek alırsın. Bir disk bozulduğunu bildirince haber gelir.

**Nasıl kullanılır?** **Diskler** sekmesi. 5 günlük kayıttan sonra SysNet diskin ne zaman dolacağını tahmin eder. Disk haber vermeden de bozulabilir, yani her durumda yedeğin olsun.

## Açılış

![Açılış](assets/start.tr.png)

**Nedir?** Son açılışın ne kadar sürdüğü, hangi servisin ne kadar zaman aldığı ve oturum açınca hangi programların başladığı.

**Ne işe yarar?** Açılışı neyin yavaşlattığını bulur, gerekmeyeni kapatırsın.

**Nasıl kullanılır?** Bir servis seç ve **Açılışta başlatma**'ya bas. SysNet bunu yalnızca çalışmak, oturum açmak ve internete girmek için gerekmeyen 13 bilinen serviste sunar ve her birini açıklar. Hepsi aynı yerden geri açılır. Windows'ta yalnızca oturum açınca başlayan programlar görünür.

---

## Haftalık özet

![Haftalık özet](assets/week.tr.png)

**Nedir?** Haftan tek sayfada: sıcaklık, kullanım, veri, yeni programlar, olaylar ve güvenlik puanı; bakmaya değer olanlar en üstte.

**Nasıl kullanılır?** Menü → **Haftalık özet**. Haftada bir hazır olduğuna dair bildirim gelir. Kopyala veya internetten hiçbir şey yüklemeyen bir web sayfası olarak kaydet.

## Yapay zekâyı analistin olarak bağla

![Yapay zekâ güvenlik analisti](assets/ai.tr.png)

**Nedir?** Kendi API anahtarınla Claude veya ChatGPT bağlantısı. **Başlangıçta kapalıdır.**

**Ne işe yarar?** Neyin şüpheli olduğunu, nedenini ve ne yapman gerektiğini sade bir dille anlatır, onayından sonra düzeltir.

**Nasıl kullanılır?**

1. Robota tıkla, Claude veya ChatGPT'yi seç ve **Anahtar al**'a bas. API kullanımı abonelikten ayrı ücretlendirilir.
2. Anahtarı yapıştır. Varsa anahtarlığına, yoksa yalnızca senin okuyabildiğin bir dosyaya kaydedilir.
3. **Gönderileni göster** ile bilgisayarından tam olarak ne çıkacağını oku. Sonra **Şimdi her şeyi incele**.
4. İstersen **Otomatik incele ve beni uyar**'ı işaretle ve aralığı seç: saatte birden günde bire kadar. Pencere bunun ayda yaklaşık ne tuttuğunu gösterir.

Her sorunu önem derecesi, ne kadar emin olduğu, nedeni, dayanağı, ATT&CK tekniği ve adımlarıyla görürsün. Altında yapay zekâ değişiklik önerebilir, örneğin bir adresi bloklamak veya güvenlik duvarını açmak. **Sen bir değişikliği işaretleyip Seçilenleri uygula'ya basmadan hiçbir şey olmaz.** SysNet yalnızca birkaç tür değişikliği kabul eder ve yapay zekânın yazdığı komutları asla çalıştırmaz.

En üstte nedenleriyle birlikte 0-100 arası bir **sistem notu**, **Saldırı var mı?** sorusunun cevabı ve güvenlik, hız ve kararlılık için **iyileştirme önerileri** durur. Bunun için alarmları, olay günlüğünü, erişimleri, diskleri, portları ve güncellemeleri okur. Her bölümün kendi işareti vardır; neyi göreceğine sen karar verirsin.

- **Bilgisayarından ne çıkar:** son haftanın bağlantıları, programları, otomatik başlayanları ve raporları, yani hangi siteleri kullandığın da. İşaretlilerle birlikte alarmlar ve komutları, açılan şifre dosyalarının adları, USB cihazları, kamera ve mikrofon kullanımı, girişler ve olay günlüğü kayıtları. Komutlardaki şifreler, kendi IP'n, Wi-Fi adın, kullanıcı ve bilgisayar adın karartılır; dosya içerikleri asla gitmez. Yapay zekâyı 4. sürümden önce bağladıysan SysNet önce sana sorar.
- **Ne kadar tutar:** Claude'un küçük modeliyle inceleme başına bir sentten az; bilgisayar gece gündüz açık kalıp saatte bir bakarsa ayda 5 dolar civarı. Büyük modeller 20-40 kat daha pahalıdır.
- **Ne yapamaz:** paketlerin içeriğini görmez ve iki yönde de yanılabilir.

## Bütün bildirimler

| Ne zaman | Nereden kapatılır |
|---|---|
| VPN 8 saniyeden uzun düştüğünde ve geri geldiğinde | **Ayarlar** → **VPN düşünce bildir** |
| Tehlikeli bir adrese bağlanıldığında | **Ayarlar** → **Riskli adreslerde uyar** |
| Bir program internete ilk kez çıktığında | **Ayarlar** → **Yeni program çıkınca bildir** |
| Ev ağında yeni bir cihaz olduğunda | **Güvenlik** → **Ev ağım** |
| İnternet her zamankinden yavaş olduğunda | **Ayarlar** → **Otomatik hız testi** |
| İşlemci çok ısındığında | **Ayarlar** → **Sıcaklık alarmı** |
| Yeni veya değişen otomatik başlatma, ilk kez kamera veya mikrofon, yeni USB cihazı, çok sayıda yanlış şifre, bozulan disk, haftalık özet | **Ayarlar** → **İzleme bildirimleri** |
| Sızma işareti, garip bir programın şifre dosyası açması, olağan dışı RAM kullanımı, bekleyen güvenlik güncellemesi | **Ayarlar** → **İzleme bildirimleri** |
| Zararlı veya şüpheli dosya, temiz indirme, biten tarama, kendi kuralların | **Ayarlar** → **İzleme bildirimleri** |
| Yedekleme başarısız oldu, diskini bekliyor veya tıklamanı istiyor | **Ayarlar** → **İzleme bildirimleri** |
| İşlemci 5 dakika yoğun olduğunda | **Ayarlar** → **İşlemci alarmı** |
| Yapay zekâ bir şey bulduğunda (yalnızca bağlıysa) | Yapay zekâ penceresinde |

## Linux ve Windows farkı

| | Linux | Windows |
|---|---|---|
| Bağlantılar, geçmiş, beaconing, risk puanı | ✓ | ✓, veri miktarı olmadan |
| VPN ışığı, DNS testi, hız testi | ✓ | ✓ |
| İnterneti hızlandırma | ✓, en çok 7 ayar | ✓, 2 ayar |
| Canlı grafikler, disk kullanımı, dosya araması | ✓ | ✓, dosya araması yalnızca yolla |
| Açık kapılar | ✓ | ✓ |
| Bağlantı başına gecikme ve kayıp | ✓ | – |
| Tam görünüm, bloklama, kill switch, trafik raporu | ✓ | – |
| Tarayıcı kaydı | ✓ | ✓, elle kaydedilir |
| Güvenlik puanı, yeni programlar, ev ağı | ✓ | ✓, daha az kontrol |
| Otomatik başlayanlar, kamera ve mikrofon, USB | ✓ | ✓ |
| Girişler | ✓ | – |
| Sızma işaretleri için alarmlar | ✓ | ✓, saniyede bir bakar |
| Şifre dosyalarını kim açtı | ✓, tam görünümle | – |
| Olay günlüğü | ✓ | ✓, "Security" yalnızca yöneticiyle |
| Güncelleme kurma | ✓ Fedora, Ubuntu, Debian, Flatpak | ✓ programlar; Windows'un kendisi ayarlarından |
| Virüs koruması | ✓ ClamAV ile | ✓ Defender veya kurulu antivirüsle |
| Kendi kuralların | ✓ | ✓; "Security" günlüğü yalnızca yöneticiyle |
| Sıkılaştırma | ✓ | ✓ |
| Dosya yedekleme | ✓ | ✓, şifreleme **Akıllı** ile |
| Tüm sistemin imajı | ✓ açılabilir tek ISO, Fedora'da test edildi | Windows'un kendi sistem görüntüsü, sen başlatırsın |
| Eski bir günün sistemine dönme | ✓ btrfs'te, Fedora'nın kurduğu düzende | Sistem Geri Yükleme'yi açar |
| Prosesler, CPU ve RAM geçmişi, diskler | ✓ | ✓ |
| Sıcaklık ve fan | ✓, bilgisayar bildiriyorsa | – |
| İşlemci sınırı | ✓ | ✓ |
| Pil koruması | ✓, laptop destekliyorsa | – |
| Açılış | ✓ | oturum açınca başlayan programlar |
| Haftalık özet, yapay zekâ | ✓ | ✓ |

## Ne için şifre ister, neden?

Pencere senin yetkinle çalışır. Linux'ta yalnızca sistemde bir şey değişecekse şifre ister:

| Ne | O zaman ne olur |
|---|---|
| Tam görünüm | `sysnet-view` servisi kullanıcına hangi bağlantının hangi programa ait olduğunu, hangi komutların saldırgan komutuna benzediğini ve şifre dosyalarını hangi programın açtığını söyler. |
| Bloklama, kill switch | Güvenlik duvarında kendi tabloları, `/etc/hosts` içinde kendi satırları |
| İşlemci sınırı, pil koruması | `/sys` içinde tek bir sayı, her açılışta yeniden yazılır |
| İnterneti hızlandırma | Çekirdeğin ve NetworkManager'ın birkaç ayarı; eski değerler saklanır ve geri gelir |
| Otomatik sınır | Ağ erişimi olmayan `sysnet-power` servisi |
| Bir servisi açılışta başlatmamak | 13 bilinen servisten biri için `systemctl disable` ile aynı |
| Sistemin bir prosesini kapatmak | Yalnızca o proses |
| Güncelleme kurmak | `dnf upgrade` veya `apt-get upgrade`, başka bir şey değil |
| ClamAV kurmak | Dağıtımının `clamav` ve `clamav-freshclam` paketleri ve imzaları yenileyen servis |
| Sıkılaştırma | Çekirdeğin yaklaşık 20 ayarı, her açılışta yeniden yazılır; eski değerler saklanır ve geri gelir |
| Yedekleme programlarını kurma | `restic`, `rclone` ve `gnupg` paketleri; sistem imajı için `rear` ve ISO için gereken araçlar |
| Sistem imajı | `sysnet-image` servisi ve zamanlayıcısı ISO'yu `/var/lib/sysnet-image` içinde hazırlar ve senin kullanıcına verir |
| Düne dön | `sysnet-snapshot` servisi ve zamanlayıcısı her gün sistemin btrfs anlık görüntüsünü yalnızca root'un ulaşabildiği yere alır ve açılış menüsüne en çok 3 satır ekler |

`bash install.sh --uninstall` hepsini geri alır.

## Kelimeler ne demek?

| Kelime | Kısaca |
|---|---|
| IP adresi | Bir bilgisayarı ağda tanımlayan numara. **Genel** olanı siteler, **yerel** olanı yalnızca ev ağın görür. |
| VPN | Başka bir bilgisayara şifreli tünel. Siteler senin yerine onun adresini görür. |
| DNS | İnternetin telefon rehberi: adın adresini bulur. |
| Ping, paket kaybı | Küçük bir paketin gidiş dönüş süresi ve hiç ulaşmayan paketlerin oranı. |
| Port | Bilgisayardaki numaralı kapı. 443 şifreli web trafiğidir. |
| TCP, UDP, QUIC | Veri gönderme yolları. QUIC, örneğin YouTube'un kullandığı hızlı web protokolüdür. |
| Kill switch | VPN düşünce interneti keser. |
| Beaconing | Bir programın sunucuya düzenli aralıklarla haber vermesi. |
| Kalıcılık (persistence) | Zararlı yazılımın yeniden başlatınca da çalışmak için geride bıraktığı şey. |
| MITRE ATT&CK | Saldırı tekniklerinin numaralı, herkese açık kataloğu. |
| BadUSB | Klavye gibi davranan USB cihazı. |
| SUID | Kim başlatırsa başlatsın sahibinin, çoğu zaman root'un yetkisiyle çalışan program. |
| SMART | Diskin kendi sağlığı hakkında verdiği bilgi. |
| Root | Linux'un yönetici hesabı. |
| IoC | Sızma işareti: saldırganların genelde bıraktığı iz. |
| C2 | Saldırganların ele geçirdikleri bilgisayarları yönettiği komuta sunucusu. |
| Reverse shell | Kendiliğinden dışarı bağlanan komut satırı; başkası içine komut yazabilir. |
| Recon | Saldırganın keşfi: ben kimim, burada ne çalışıyor, nereye gidebilirim? |
| Exfiltration | Çalınan verinin bilgisayardan çıkması. |
| Karantina | Tehlikeli dosyalar için kilitli yer. İçindeki hiçbir şey çalışamaz. |
| Sandbox | Dosyanın zarar veremeden incelendiği kapalı oda. |
| Parmak izi (SHA-256) | Tam olarak bir dosyaya ait sayı. İçeriği hakkında bir şey söylemez. |
| Sıkılaştırma (hardening) | Gerekmeyeni kapatmak; saldırılacak yer azalır. |

## İyi bir sistem nasıl olmalı?

Standart değil, pratik değerlerdir:

| | İyi | İdare eder | İncele |
|---|---|---|---|
| Ping | 30 ms altı | 30–80 ms | 100 ms üstü |
| Paket kaybı | %0 | %1 altı, kısa süre | Sürekli %1 ve üstü |
| Yük altında eklenen ping | 30 ms altı | 30–100 ms | 100 ms üstü |
| Kabloyla indirme | Sözleşmenin %90'ı ve üstü | %70–90 | %50 altı |
| VPN ile hız | VPN'sizin %80'i ve üstü | %50–80 | %50 altı |
| Yük altında işlemci | 80 °C altı | 80–90 °C | Uzun süre 90 °C üstü |
| Pil sağlığı | %80 ve üstü | %60–80 | %60 altı |

- **VPN açık, ışık yeşil, DNS testi "sızıntı yok", kill switch açık.** VPN oturum açınca başlasın.
- **Router güncel olsun**, WPA3 veya WPA2 ve kendine ait yönetici şifresiyle.
- Önemli bilgisayar için **kablo**, yoksa 5 veya 6 GHz Wi-Fi.
- **Yedek.** Hiçbir sağlık raporu onun yerini tutmaz. Eski kural: üç kopya, iki farklı disk, biri evin dışında.
- **Tarayıcının "güvenli DNS"ine dikkat.** VPN'inin DNS'ini atlayabilir; tarayıcı kaydı bunu gösterir.

## Gizlilik

Hesap yok, telemetri yok, reklam yok. Her şey senin bilgisayarında, yalnızca senin okuyabileceğin şekilde durur: Linux `~/.local/share/sysnet-data`, Windows `%LOCALAPPDATA%\sysnet-data`.

| Ne | Ne kadar saklanır |
|---|---|
| Bağlantılar, trafik, çalışan programlar | 90 gün |
| Sıcaklık, CPU, RAM, fan | 13 ay |
| Güvenlik izleme olayları | en çok 400 gün |
| Alarmlar, şifre dosyalarına erişim | 120 gün |
| İncelenen dosyalar, karantina | son 1.500 dosya; karantina 90 gün, ayarlanabilir |

**Ayarlar** → **Geçmişi kaydet** kaydı kapatır, her pencere kendi kayıtlarını silebilir. Blokların ve sınırların `/var/lib/sysnet` içindedir; burayı bilgisayardaki her kullanıcı okuyabilir.

<details><summary><b>Her site gibi IP adresini gören servisler</b></summary>

| Servis | Neden |
|---|---|
| `api.ipify.org` (veya `checkip.amazonaws.com`, `icanhazip.com`) | genel adresin |
| `ipwho.is` (veya `ipinfo.io`) | o adresin ve DNS sunucunun yeri ve sağlayıcısı |
| `whoami.ds.akahelp.net` | DNS testi |
| `1.1.1.1` | ping |
| kendi DNS sunucun | adreslerin adları, sabit bir popüler site listesi, ağ sahipleri (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | kara listeler, komuta sunucuları ve bilinen zararlılar, günde bir |
| `speed.cloudflare.com` | hız testi |
| `api.github.com` | yeni SysNet var mı? günde bir |
| dağıtımının, Flatpak'ın, `winget`'in veya Microsoft'un sunucuları | bekleyen güncellemeler, günde bir |
| `www.virustotal.com` | yalnızca anahtarınla: yeni dosyaların parmak izi ve izin verirsen bilinmeyen programlar |
| Google (`googleapis.com`), kendi sunucun | yalnızca onun için yedekleme planı yaparsan |
| `proton.me` ve Proton sunucuları | yalnızca Proton Drive'a bağlanırsan |
| `api.anthropic.com` veya `api.openai.com` | yalnızca yapay zekâ bağlarsan |

</details>

## Sınırlar

- Ödünç tarayıcılarla çalışan bir antivirüstür, tam bir güvenlik paketi değildir: çekirdek sürücüsü, web filtresi ve virüs laboratuvarı yoktur. Root yetkili zararlı yazılım ondan tamamen gizlenebilir. Microsoft Defender'ı açık bırak.
- Yedekleme yalnızca SysNet açıkken ve bilgisayar uyanıkken çalışır. Linux'taki sistem imajının kendi zamanlayıcısı vardır. Google Drive ve Proton Drive gerçek hesapla denenmedi; Windows sistem görüntüsü de yalnızca otomatik testin yetişebildiği kadar denendi.
- İki bakış arasında gelip giden bir şey gözden kaçabilir. Bağlantılara 3-10 saniyede, USB ve kameraya 5 saniyede, otomatik başlayanlara ve girişlere 5 dakikada bir (Windows'ta 15) bakar.
- Başka kullanıcıların kamerayı kullanan programları görünmez; programlar ses servisine kendilerini kendileri tanıtır. SysNet yapabildiği yerde çalışan dosyayı kontrol eder.
- Router'daki VPN veya kendi bağdaştırıcısı olmayan IPsec tanınmaz.
- Bloklama ve kill switch nftables ve systemd, program bloklama ayrıca cgroup v2 ister (Fedora, Ubuntu 22.04+, Debian 11+).
- IP adresinin yeri bir tahmindir.
- Hız testi en yakın Cloudflare sunucusuna giden yolu ölçer. SysNet'in Cloudflare ile bağı yoktur.

## SysNet kendini nasıl korur?

- **Az yetki.** Yalnızca küçük parçalar root olarak çalışır, her biri olabildiğince az yetkiyle. Ağda hiçbir şey dinlemez.
- **Doğuştan şüpheci.** Bir program sahte adın veya başka bir dosyanın yolunun arkasına saklanamaz, bir sunucu kendine öylece Google diyemez.
- **Metin metin kalır.** Program, cihaz ve sunucu adları asla HTML olarak gösterilmez.
- **Yalnızca bilinen dosyalar.** Kurulum her kütüphaneyi sağlama toplamıyla karşılaştırır. Windows dosyası GitHub'da bu kaynaktan üretilir.
- **Bilerek saldırılır.** Her değişiklikte 440'tan fazla otomatik test çalışır; sahte adlar, bozuk dosyalar ve root parçasına anlamsız komutlar da bunların içinde.

Ayrıntılar ve sorun bildirmek için: [SECURITY.md](SECURITY.md).

## Geliştiriciler için

```bash
pip install . pytest && pytest        # bütün testler
sysnet --speed-test                   # terminalde hız testi
QT_QPA_PLATFORM=offscreen python assets/screenshot.py   # bütün görselleri yeniden çizer
```

Metinler `sysnet/i18n.py`, root parçası `sysnet/block.py`, virüs koruması `shield.py`, `scan.py`, `engines.py` ve `vault.py`, kurallar `rules.py`, sıkılaştırma `harden.py`, güvenlik izleme `sysnet/persist.py`, `usb.py`, `eyes.py` ve `logins.py` dosyalarındadır. Bütün görseller örnek veri gösterir.

Claude ile vibe-coding yapılarak yazıldı. Bayraklar: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Ülkeler: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), Haziran 2026 itibarıyla. Bilinen zararlılar: Florian Roth'un [signature-base](https://github.com/Neo23x0/signature-base) listesi (Detection Rule License 1.1), her gün indirilir. SysNet MIT lisanslıdır.
