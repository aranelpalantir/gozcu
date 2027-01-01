# Gözcü — Windows ağ ve sistem izleme paneli

> Eski adı SysDash. Dosya adları (`sysdash.py`) ve güvenlik duvarındaki kural grubu/adları (`SysDash Engel - …`) mevcut kurallar bozulmasın diye aynı bırakıldı.

![Gözcü](gozcu.svg)

**Türkçe** · [English](README.en.md)

Bilgisayarda o an ne olup bittiğini (işlemler, ağ trafiği, DNS, güvenlik duvarı) tek ekranda gösteren yerel bir Windows paneli.
Sunucu yalnızca `127.0.0.1` üzerinde çalışır ve varsayılan olarak hiçbir veri dışarı gönderilmez. İnternete yalnızca sizin açtığınız
ya da başlattığınız şeyler çıkar: **Telegram bildirimleri** (yalnızca kendi botunuza gider), **güncelleme denetimi** (GitHub'ın herkese açık
sürüm listesi okunur; varsayılan kapalı), **IP veritabanını indir** ve **üretici listesini indir** düğmeleri (db-ip.com, ieee.org) ve **adres inceleme**deki çevrimiçi sorgular (yalnızca bastığınız sorgu) ve **güncel olmayan program denetimi** (`winget`, yalnızca “Güncellemeleri denetle”ye bastığınızda). Çevrimdışı IP veritabanı kullanır; sorgular internete çıkmaz.

> **Durum: beta.** Yönetici gerektiren bazı özellikler (ülke engelleme, açılışta başlatma, yedekten geri yükleme) sınırlı test edildi.
> Hata ya da güvenlik açığı bildirmek için bkz. [SECURITY.md](SECURITY.md).

> **Uyarı:** Panel güvenlik duvarı kuralları ekler/siler, interneti kesebilir ve işlem sonlandırabilir. Yalnızca kendi bilgisayarınızda,
> ne yaptığınızı bilerek kullanın. Riskli işlemlerden önce otomatik güvenlik duvarı yedeği alınır. Yazılım garantisiz sunulur (MIT).

## Çalıştırma

- `start.bat` → normal kullanıcı olarak başlatır, tarayıcıda `http://127.0.0.1:8799` açılır.
- `start-admin.bat` → yönetici olarak başlatır (önerilir).
- Ya da: `python sysdash.py`

Gereksinim: Windows 10/11, 64-bit Python 3.10+ ve `psutil` (`start.bat` eksikse kendisi kurar). Ağ izleme, güvenlik duvarı ve açılışta başlatma yönetici ister.
Port 8799 doluysa sıradaki boş port kullanılır; `SYSDASH_PORT` ortam değişkeniyle değiştirilebilir.

## Hazır .exe (Python gerekmez)

[Releases](https://github.com/aranelpalantir/gozcu/releases) sayfasından `Gozcu.exe` dosyasını indirip çift tıklayın; tarayıcıda panel açılır (konsol penceresi yoktur).

- **Yönetici modu:** ağ izleme, güvenlik duvarı ve açılışta başlatma için yönetici gerekir. `Gozcu.exe`'ye sağ tıklayıp *Yönetici olarak çalıştır* deyin ya da panelde sol alttaki *Yönetici olarak yeniden başlat* düğmesini kullanın.
- **Verileriniz:** ayarlar, yedekler ve geçmiş `%LOCALAPPDATA%\Gozcu` klasöründe durur. IP veritabanı için `geodata` klasörünü bu klasöre ya da `Gozcu.exe`'nin yanına koyun (`geodata/README.md`).
- **Kapatmak için:** panelde sol alttaki *Gözcü'yü kapat* ya da tepsi simgesine sağ tıklayıp *Gözcü'yü kapat*.
- **Nereye koymalı:** yönetici olarak çalıştıracaksanız `Gozcu.exe`'yi yalnızca yöneticilerin yazabildiği bir klasöre koyun (ör. `C:\Program Files\Gozcu\`);
  herkesin yazabildiği bir klasörde durursa başka bir program dosyayı değiştirip yönetici yetkisi kazanabilir (Güvenlik Kontrolü bunu bildirir).
- **Güvenli klasöre taşı / kurulum:** Gözcü yönetici olarak çalışırken `Gozcu.exe` herkesin yazabildiği bir yerdeyse Güvenlik Kontrolü'ndeki *Gözcü'nün kurulu olduğu klasör* maddesinde **Güvenli klasöre taşı** düğmesi çıkar (komut satırından aynı iş: `Gozcu.exe --install`, yönetici onayı ister). Yapılanlar: `Gozcu.exe` `%ProgramFiles%\Gozcu\` klasörüne kopyalanır; **önce** klasörün izinleri sıkılaştırılır (sahibi Yöneticiler; Yöneticiler ve SYSTEM tam yetki; standart kullanıcılar yalnızca okuyup çalıştırabilir, yazamaz), sonra dosya kopyalanıp SHA-256 ile doğrulanır; izinler uygulanamazsa ya da sonradan hâlâ zayıf görünürse kurulum durur. “Açılışta başlat” **zaten açıksa** yeni yola taşınır (kapalıysa açılmaz). Çalışan Gözcü kapanır, yenisi aynı portta başlar. **Eski dosya silinmez**; yeri ekranda ve olay günlüğünde söylenir, silmek size kalır. Kurulumdan sonra panelden kendini güncelleme yeni konumda da çalışır (Program Files'a yazmak için Gözcü'nün yönetici olması gerekir; değilse panel bunu söyler). Veriler (`%LOCALAPPDATA%\Gozcu`) olduğu yerde kalır.
- **Geçici klasör notu:** tek dosyalık exe açılırken kendini kullanıcının geçici klasörüne (`%TEMP%\_MEI…`) çıkarır; bu klasör kullanıcının yazabildiği bir yerdir ve exe'nin kendi klasörü kadar korumalı değildir. PyInstaller'ın `--runtime-tmpdir` seçeneğiyle sabit bir klasöre çıkarma değerlendirildi (derleme yapılmadı) ama **uygulanmadı**: klasör herkesin yazabildiği bir yerse hiçbir şey kazandırmaz, yalnızca yöneticilerin yazabildiği bir yerse (ör. Program Files) standart kullanıcı Gözcü'yü hiç açamaz ve aynı anda birden çok kopya çakışır. Gerçek çözüm, exe'yi tek klasöre (onedir) çevirip Program Files'tan çalıştırmaktır; bu ayrı bir iştir.
- **Windows SmartScreen / antivirüs uyarısı:** exe dijital olarak **imzalı değildir**, bu yüzden SmartScreen "Windows bilgisayarınızı korudu" diyebilir (*Daha fazla bilgi → Yine de çalıştır*), bazı antivirüsler de (PyInstaller ile paketlenen, güvenlik duvarı/ağ izleyen programlarda sık görülen) yanlış alarm verebilir. Emin olmak için `Gozcu.exe.sha256` ile karşılaştırın ya da kodu inceleyip kendiniz derleyin: `build.ps1` (64-bit Python gerekir; çıktı `dist\Gozcu.exe`). Sürüm dosyaları GitHub Actions ile bu depodaki koddan derlenir.

## Sekmeler

| Sekme | İçerik |
|---|---|
| Genel Bakış | CPU / bellek / ağ / disk grafikleri, en çok kaynak kullananlar, çekirdekler, diskler, son uyarılar |
| İşlemler | Tüm işlemler; CPU, bellek, disk G/Ç, bağlantı sayısı, dinlediği portlar, dijital imza durumu. Tıklayınca: komut satırı, üst işlem zinciri, SHA-256, açık dosyalar, sonlandırma, internetini engelleme |
| Ağ Bağlantıları | Tüm TCP/UDP bağlantıları: yön (gelen/giden/dinleyen), uzak IP + ters DNS adı, adres türü (internet/yerel ağ), işaretler, tek tıkla IP engelleme |
| Açık Portlar | Dinleyen portlar; riskli port veritabanı (SMB, RDP, RPC, NetBIOS, Telnet, VNC, WinRM, arka kapı portları…), dış ağa açık mı, güvenlik duvarı izin veriyor mu → risk seviyesi |
| Canlı Akış | Panel açıkken: başlayan/biten işlemler, yeni gelen/giden bağlantılar, açılan/kapanan portlar, uyarılar. Güvenlik duvarı logu (izin verilen/engellenen paketler) |
| Güvenlik Duvarı | Profil durumları, aktif ağ, loglamayı aç/kapat, tüm kurallar (filtreli; yerel ve uzak adres sütunlarıyla), hızlı engelleme (IP / program / port), Gözcü kuralları (yön, eylem, port, adres, oluşturulma tarihi; ada tıklayınca tabloda açılır, silme) |
| Ağ | Ağ arayüzleri ve trafikleri, en çok bağlanılan internet adresleri, yerel ağdaki cihazlar (ARP), DNS sunucuları |
| Başlangıç & Servisler | Registry Run anahtarları, başlangıç klasörleri, Winlogon değişiklikleri, Microsoft dışı zamanlanmış görevler, servisler |
| Disk & Büyük Dosyalar | Disk doluluğu; seçilen klasörde en büyük dosyalar, klasör ve dosya türü bazında boyut dağılımı |
| Güvenlik Kontrolü | Antivirüs, güvenlik duvarı, RDP, UAC, SMBv1, proxy, hosts dosyası, paylaşımlar, kullanıcı hesapları, riskli portlar → puan |

## Ek özellikler

- **Olay dosyası** (Canlı Akış → Uyarı geçmişi → *Programa göre grupla*): aynı programa (ad + exe yolu) ait uyarılar tek satırda toplanır (uyarı sayısı, türler, ilk / son görülme). *Olay dosyası* çekmecesi o programın uyarılarını zaman sırasıyla, programın imzasını ve SHA-256'sını, üst işlem zincirini, bağlandığı adresleri (ülke / kuruluş), dokunduğu kalıcılık kayıtlarını (başlangıç öğesi, zamanlanmış görev, servis) ve ilgili olayları gösterir. **Rapor olarak indir** tek dosyalık, kendi kendine yeten bir HTML üretir (tarayıcıda oluşturulur; tüm değerler kaçışlıdır, sayfada betik çalışmaz). Yeni bir izleme yoktur: veri `alerts.jsonl`, olay listesi ve işlem bilgisinden gelir. Uyarı kayıtlarına bundan sonra exe yolu da yazılır; eski kayıtlar aynı ada ait tek bir yol varsa o olaya katılır, aksi halde yalnızca ada göre ayrı kalır. Rapor bu bilgisayardaki yolları ve adresleri içerir: paylaşmadan önce gözden geçirin.
- **Tarayıcı uzantısı denetimi** (Başlangıç & Servisler → Tarayıcı uzantıları): Chrome, Edge ve Brave'in her profilindeki uzantılar `Secure Preferences` / `Preferences` ve `Extensions` klasöründeki manifestlerden **salt okunur** okunur (internete çıkmaz): ad (`_locales` üzerinden çözülür), sürüm, kimlik, etkin mi, kaynak (mağaza / mağaza dışı / elle yüklenmiş paketlenmemiş / başka bir programın kurduğu / kurum ilkesi) ve izinler. **Geniş izinler** işaretlenir: tüm sitelere erişim (`<all_urls>`, `*://*/*`), tüm sitelerde içerik betiği, `webRequest`, `cookies`, `nativeMessaging`, `debugger`, `proxy`, `management`. Anlık görüntü karşılaştırılır (kalıcılık izlemesi gibi): **yeni eklenen** uzantı, mağaza dışıysa ya da geniş izni varsa uyarı (ikisi birlikte: yüksek), zararsız mağaza uzantısıysa yalnızca olay üretir; **izinleri genişleyen** uzantı geniş izin kazandıysa uyarı üretir. İlk çalıştırma sessiz referanstır; Gözcü kapalıyken yapılan değişiklikler sonraki açılışta bildirilir. Gözcü uzantıyı kaldırmaz: *Tarayıcıda yönet* düğmesi `chrome://extensions/?id=…` (Edge / Brave için `edge://`, `brave://`) adresini kopyalar, adres çubuğuna yapıştırırsınız. Firefox desteklenmiyor.
- **Güncel olmayan programlar** (Başlangıç & Servisler → Yüklü programlar): *Güncellemeleri denetle* Windows'un kendi paket yöneticisi `winget`'in `upgrade` çıktısını okuyup güncellemesi bekleyen programları (kimlik, sürüm, yeni sürüm) listeler. Denetim yalnızca düğmeye basınca çalışır; winget bu sırada internete çıkar. Program başına *Güncelle* onay penceresinde tam komutu (`winget upgrade --id <kimlik> --exact`) gösterir; kimlik winget'in kendi çıktısından alınır, biçimi doğrulanır ve yalnızca son denetimde listelenmiş paketler güncellenebilir. winget kurulu değilse kart bunu söyler. **Güvenlik:** winget kullanıcı başına kurulur ve kullanıcının yazabildiği bir yoldadır; Gözcü yönetici olarak çalışırken böyle bir dosyayı yükseltilmiş çalıştırmak yetki yükselmesi olurdu. Bu yüzden yöneticiyken yalnızca yazılabilir olmayan bir kopya (Program Files\WindowsApps altındaki paket) kullanılır; bulunamazsa hiçbir şey çalıştırılmaz, komut gösterilir ve kendi terminalinizde çalıştırmanız istenir.
- **Tek tıkla sertleştirme** (Güvenlik Kontrolü): yalnızca güvenle ve geri alınabilir biçimde düzeltilebilen maddelerde **Düzelt** düğmesi vardır: kapalı güvenlik duvarı profilleri, kapalı güvenlik duvarı günlüğü, açık SMBv1, NLA'sız Uzak Masaüstü ve tanımlı sistem proxy'si. Her düzeltme yönetici ister, onay penceresinde tam olarak neyin değişeceğini söyler, olay günlüğüne yazılır ve değişiklikten önceki değer `harden_undo.json`'a kaydedilir; **Geri al** düğmesi o değeri geri yazar. Diğer maddeler (antivirüs, UAC, hesaplar, paylaşımlar…) bilerek otomatik düzeltilmez. Proxy ayarı oturum açmış kullanıcıya aittir.
- **Komut paleti (`Ctrl+K`)**: sayfalara git, işlem ara (ad / PID / yol) ve aç, IP yazıp engelle, hızlı eylemler çalıştır. `/` sayfadaki arama kutusuna odaklanır, `Alt+1…0` sayfalar arasında geçer.
- **Açık / koyu tema** (üst çubuktaki ☀/☾) ve **masaüstü + sesli bildirim** (yeni uyarılarda; yüksek öncelikte ses çalar).
- **İşlem ağacı**: İşlemler sekmesinde “Ağaç görünümü”. İşlem ayrıntısında **askıya al / devam ettir** ve **öncelik değiştirme**; kritik sistem işlemleri (csrss, lsass…) sonlandırmaya/askıya almaya karşı korunur.
- **Bağlantı haritası** (Ağ sekmesi): hangi program hangi internet adresine bağlı, üzerine gelince ilişkiler vurgulanır.
- **Disk haritası** (treemap): tarama sonucunu alan olarak gösterir; kareye tıklayıp alt klasöre inebilir, “↑ Üst klasör” ile geri çıkabilirsiniz.
- **Değişiklik tespiti** (Güvenlik Kontrolü): “Şimdiki durumu referans al” → sonradan eklenen/silinen/değişen başlangıç öğeleri, görevler, servisler, dinleyen portlar, ağ cihazları ve gelen izin kuralları listelenir (`baseline.json` olarak yerelde saklanır).
- **CSV dışa aktarma**: tablo araç çubuklarındaki “⬇ CSV” (filtrelenmiş kayıtlar, Excel uyumlu; `=`, `+`, `-`, `@` ile başlayan hücreler formül olarak çalışmaz).
- **Uzun süreli kaynak geçmişi** (Genel Bakış → *Grafik aralığı*): CPU, bellek ve ağ grafikleri canlı (6 dk) yanında **1 saat / 24 saat / 7 gün** gösterir.
  Dakikalık ortalamalar `reshist.jsonl` dosyasında 7 gün tutulur; Gözcü yeniden başlasa da geçmiş kalır. CPU için dakikadaki en yüksek değer ayrıca çizilir.
- **Program bazlı geçmiş**: aynı aralık seçiliyken *Bu aralıkta en çok CPU kullanan programlar* kartı çıkar: program başına ortalama CPU, en yüksek
  dakika ve saati, en yüksek bellek ve zaman içindeki CPU grafiği (“dün gece CPU'yu kim kullandı?”). Aynı adlı işlemler tek program sayılır;
  her dakikanın yalnızca en çok kaynak kullanan programları `prochist.jsonl` dosyasında 7 gün saklanır.
- **Ayarlar** (sol alttaki ⚙): CPU / bellek / disk / sıcaklık uyarı eşikleri ve eşiğin üzerinde kalma süresi panelden değiştirilir (`settings.json`).
- **Sürüm ve güncelleme denetimi** (yalnızca `Gozcu.exe`; kaynak koddan çalışan kopyada yalnızca sürüm görünür): sol altta kurulu sürüm görünür; *güncelleme var mı?* bağlantısı GitHub'daki sürümlere bakar. Ayarlar'dan günde bir
  otomatik denetim açılabilir (varsayılan kapalı). Hiçbir şey kendiliğinden indirilmez ya da kurulmaz. Yeni sürüm varsa sürüm sayfasının bağlantısı ve
  **indir ve kur** çıkar: onaylarsanız yeni `Gozcu.exe` GitHub sürümünden indirilir, sürümdeki SHA-256 özetiyle karşılaştırılır, çalışan dosyanın yerine konur
  ve Gözcü aynı portta, aynı yetkiyle yeniden başlar (eski dosya bir sonraki açılışa kadar `Gozcu.exe.old` olarak kalır). Exe'nin bulunduğu klasöre
  yazılamıyorsa Gözcü'yü yönetici olarak çalıştırın. Exe imzasız olduğundan özet denetimi yalnızca indirmenin bozulmadığını gösterir.
- **Fidye yazılımı erken uyarısı:** Belgeler, Masaüstü, Resimler, Videolar, Müzik ve İndirilenler (OneDrive'a taşınmışsa oradaki yerleri) Windows'un
  klasör değişikliği bildirimiyle izlenir; dosya içeriği okunmaz. Bir dakikada belgelerin uzantısının topluca değişmesi, klasörlere fidye notu
  bırakılması ya da belgeler silinirken tanımadık uzantılı kopyaların oluşması yüksek öncelikli uyarı üretir; toplu değişiklik uyarı üretir.
  Olası sorumlu işlem (dosyaları tutan ya da en çok disk kullanan) uyarıda gösterilir. Ayarlar'dan isteğe bağlı otomatik askıya alma açılabilir
  (varsayılan kapalı; Dosya Gezgini, svchost ve eşitleme programları hiçbir zaman otomatik askıya alınmaz).
  **Tuzak (yem) dosyalar** (Ayarlar'dan açılır; varsayılan kapalı): izlenen her kişisel klasörün köküne gizli + sistem öznitelikli iki zararsız belge
  konur (`!!_gozcu-yem-bas.docx` sıralamada en başa, `zzzz_gozcu-yem-son.xlsx` en sona düşer; içlerinde Gözcü'ye ait olduğunu söyleyen düz metin
  vardır). Hiçbir kullanıcı bunlarla uğraşmaz, klasörleri adıyla sırayla gezen fidye yazılımı ise onları da şifreler: biri **değiştirilirse,
  yeniden adlandırılırsa ya da silinirse** tek başına yüksek öncelikli uyarı üretilir (Gözcü kapalıyken olanlar da açılışta bildirilir). Yemlerin
  *okunması* (yedekleme / eşitleme programları kopyalayabilir) uyarı üretmez; yalnızca içerik karması, ad ya da varlık değişimi izlenir. Yemler
  kayıt dosyasında (`decoys.json`) tutulur; kapatınca Gözcü **yalnızca kendi kaydındaki, adı kalıba uyan, izlenen klasörün kökündeki ve içeriği hâlâ
  kendi yazdığı** dosyaları siler. Otomatik askıya alma kuralı değişmez (yalnızca dosyaları açık tutan ve geçerli imzası olmayan işlem askıya
  alınır); yem yalnızca uyarıyı ve sorumlu işlem aramasını güçlendirir.
- **Güvenilir kök sertifika izleme:** bilgisayarın güvendiği kök sertifikalara yeni bir tane eklenirse uyarı (şifreli trafiğin araya girilerek
  okunmasının en net belirtisi). Kullanıcı deposuna eklenen kök yüksek önceliklidir; bilinen ürünler (Fiddler, Burp, kurum trafik denetimi,
  antivirüs web koruması, Superfish…) adıyla belirtilir. Windows'un kendiliğinden indirdiği kökler izlenmez.
- **Oturum açma denemeleri** (yönetici gerekir): aynı kaynaktan 10 dakikada 5+ başarısız oturum açma (internetten geliyorsa yüksek öncelik),
  birçok kaynaktan toplu deneme ve internetteki bir adresten Uzak Masaüstü ile başarılı oturum uyarı üretir.
  Uyarıda oturum türü ve denemeyi yapan süreç yazar; son 24 saatin denemeleri Güvenlik Kontrolü'nde listelenir.
- **USB:** daha önce hiç görülmemiş bir klavye takılınca uyarı (klavye taklidi yapan “BadUSB” cihazlarına karşı); USB bellek takma / çıkarma
  olay olarak kaydedilir. Uzak Masaüstü'nün sanal klavyesi sayılmaz.
- **Silinemeyen dosya ya da klasör** (Disk sekmesi): “dosya kullanımda” hatası veren öğeyi hangi programın tuttuğu Windows'un kendi arayüzüyle
  (Restart Manager) bulunur; programlar onayınızla kapatılır ve öğe Geri Dönüşüm Kutusu'na taşınır. Bir Windows servisi tutuyorsa
  “Yeniden başlatınca sil” (yönetici; kalıcıdır). Windows klasörleri, sürücü kökleri ve kullanıcı klasörünün kendisi reddedilir; dosya sahipliğini
  zorla alma yoktur. Klasör içindeki bağlantı noktalarının (junction, ör. `node_modules` bağlantıları) yalnızca kendisi silinir, gösterdikleri yere dokunulmaz. Geri Dönüşüm Kutusu olmayan sürücülerde (USB bellek, ağ) Gözcü silmez.
- **Yüklü programlar** (Başlangıç & Servisler sekmesi): sürüm, yayımcı, kurulma tarihi, boyut; “son 7 günde kurulanlar” süzgeci. Kaldır,
  programın kendi kaldırıcısını başlatır (çalıştırılacak komut önce gösterilir). Yeni kurulan ya da kaldırılan programlar olay olarak kaydedilir.
- **Yerel ağ** (Ağ sekmesi):
  - *Cihaz envanteri:* ağdaki cihazlar kalıcı olarak hatırlanır; üretici adı (çevrimdışı IEEE listesi), ağdaki adı, ilk/son görülme, kendi etiketiniz ve
    “Bildiğim cihaz” işareti. Daha önce hiç görülmemiş bir cihaz uyarı üretir (Gözcü kapalıyken gelenler dahil).
  - *Ağ geçidi taklidi (ARP zehirlenmesi):* yönlendiricinin MAC adresi bu ağda ilk görülenden başka bir adrese geçerse yüksek öncelikli uyarı; aynı MAC başka
    bir adreste de görünürse ayrıca uyarı. Kafe ve otel ağlarında trafiğin başka bir cihaz üzerinden geçirilmesini yakalar.
  - *Yönlendiricide internete açılmış portlar (UPnP):* ağdaki cihazların yönlendiriciye sormadan internete açtığı portlar 15 dakikada bir okunur;
    yeni açılan port uyarı üretir. Yalnızca varsayılan ağ geçidinden gelen UPnP yanıtı yönlendirici sayılır ve yalnızca onunla konuşulur;
    her yönlendiricinin kayıtları ayrı hatırlanır.
  - *Ağı tara* ve *Portlarına bak* yalnızca siz bastığınızda, yalnızca kendi yerel ağınızda çalışır: alt ağdaki adreslere ARP isteği gönderilir, seçilen
    cihazda yaygın portlar (Telnet, SMB, RDP, VNC, kamera akışı, MQTT, yazıcı…) denenir ve riskliler işaretlenir. Windows'un “Ortak” saydığı ağlarda
    ancak siz “Bu benim ağım” derseniz çalışır; bu onay ağ adına ve yönlendiricinin MAC adresine bağlıdır. İş yerinde ya da başkasının ağında
    tarama yapmayın. İnternetteki adresler hiçbir zaman taranmaz.
  - *Wi-Fi güvenliği* (Güvenlik Kontrolü): bağlı olduğunuz ağ şifresiz, WEP ya da eski WPA/TKIP kullanıyorsa uyarır.
- **Adres inceleme** (“bu IP / alan adı ne?”): bağlantı, trafik, DNS ve ağ tablolarındaki adreslere tıklayınca ya da komut paletine (`Ctrl+K`) IP / alan adı
  yazınca açılır. *Çevrimdışı:* ülke ve kuruluş, bilinen adlar, çözüldüğü adresler, hangi programların bağlandığı ve ne kadar veri aktarıldığı, engelli olup
  olmadığı (güvenlik duvarı kuralı / hosts), ilgili uyarılar, tek tıkla engelle. *Çevrimiçi (yalnızca düğmesine basınca, tek tek):* kayıt bilgisi
  (RDAP; birkaç günlük alan adı işaretlenir), DNS kayıtları, 443 portundaki sertifika (kime verilmiş, kim imzalamış, süresi, bu ad için mi; zincir
  Windows'un doğrulayıcısıyla denetlenir), ping ve rota izleme; ayrıca VirusTotal / AbuseIPDB / urlscan bağlantıları. Her çevrimiçi sorgu adresi bir
  sunucuya ya da hedefin kendisine gösterdiği için hiçbiri kendiliğinden çalışmaz. İnternetteki adreslere port taraması bilerek yoktur.
- **PIN ile panel kilidi** (sol alttaki 🔒 PIN): açıldığında panel, tüm veriler ve tüm eylemler PIN girilmeden kullanılamaz. Denetim tarayıcıda değil
  Gözcü'nün kendisinde yapılır: kilitliyken panelin sayfası bile gönderilmez, bu yüzden tarayıcının geliştirici araçlarıyla (F12) atlatılamaz.
  PIN'in kendisi değil tuzlanmış özeti saklanır; oturum çerezi JavaScript'ten okunamaz; belirlediğiniz süre işlem yapılmazsa panel kendiliğinden kilitlenir;
  yanlış denemelerde bekleme süresi katlanarak artar ve yüksek öncelikli uyarı üretilir. PIN açıkken tepsi simgesinden doğrudan kapatılamaz.
  Yönetici olarak çalışan `Gozcu.exe` özeti yalnızca yöneticilerin erişebildiği `%ProgramData%\Gozcu` klasöründe tutar; klasörün izinleri her
  açılışta yeniden yazılıp doğrulanır, doğrulanamazsa panel kilitli kalır. Unutursanız yönetici
  komut satırında `Gozcu.exe --reset-pin`. Sınır: yönetici yetkisiyle çalışan bir program Gözcü'yü yine sonlandırabilir.
- **Sistem tepsisi simgesi**: Gözcü çalışırken saatin yanında simgesi durur. Sol tık paneli açar, üzerine gelince aktif uyarı sayısı görünür,
  sağ tık menüsünde *Paneli aç* ve *Gözcü'yü kapat* vardır. `--no-tray` argümanı ya da `GOZCU_NO_TRAY` ortam değişkeniyle kapatılır.
- **Kalıcılık izleme**: yeni bir başlangıç öğesi, Microsoft dışı zamanlanmış görev ya da servis eklendiğinde (ya da komutu değiştiğinde) kendiliğinden uyarı verir;
  Gözcü kapalıyken yapılan değişiklikler bir sonraki açılışta bildirilir. Yalnızca sürüm numarası değişen kayıtlar (güncellemeler), tek seferlik `RunOnce`
  kayıtları ve kullanıcı başına servislerin oturum sonekleri uyarı üretmez; şüpheli klasörden çalışan ya da şüpheli komut içeren kayıt yüksek önceliklidir.
- **Gizli kalıcılık** (Başlangıç & Servisler → Gizli kalıcılık): başlangıç listelerinde görünmeyen ama kendiliğinden kod çalıştırabilen yerler salt okunur
  listelenir: bir program açılınca ya da kapanınca başkasını çalıştıran kayıtlar (`Image File Execution Options` / `SilentProcessExit`), programlara yüklenen
  DLL'ler (`AppInit_DLLs`, `AppCertDlls`) ve komut ya da betik çalıştıran WMI olay abonelikleri. Aynı yerde **Microsoft Defender dışlamaları** (yönetici gerekir)
  ve kapatılmış gerçek zamanlı koruma da görünür. Yeni ya da değişen kayıt uyarı üretir; ilk çalıştırma sessiz referanstır, bu yüzden listeye bir kez kendiniz
  bakın. Kilit ekranı araçlarına (`sethc.exe`, `utilman.exe`…) konan yönlendirme, betik çalıştıran WMI aboneliği ve bütün bir sürücünün dışlanması yüksek
  önceliklidir. WMI abonelikleri 15 dakikada bir, diğerleri 3 dakikada bir okunur. Gözcü, klasör / dosya
  dışlamaları dışında bu kayıtları silmez.
- **Defender dışlaması ekle / kaldır** (aynı sekme; yönetici gerekir): *Gözat* ile seçilen ya da yolu yazılan bir dosya ya da klasör, onay penceresinden sonra süresiz ya da **1 / 4 / 24 saatliğine**
  dışlanır; süresi dolanı Gözcü kaldırır (kapalıysa ya da yönetici değilse, yönetici modundaki ilk çalışmasında). Bütün sürücü, Windows, program ve kullanıcı
  klasörlerinin kökü, Temp, İndirilenler, Ortak ve başlangıç klasörleri, ağ yolları ve joker karakterler reddedilir; uzantı ve işlem dışlaması yoktur.
  Sonuç Defender'ın listesinden doğrulanır, her işlem olay günlüğüne yazılır. İlkeyle gelen dışlamalar yalnızca gösterilir. Telegram'dan yapılamaz.
- **Alan adı engelleme (hosts)** (Güvenlik Duvarı sekmesi ve DNS sorguları tablosundaki *Engelle*): güvenlik duvarı alan adıyla engelleyemediği için ad
  hosts dosyasına `# Gozcu` etiketiyle yazılır ve tek tıkla kaldırılır. Dosyadaki diğer kayıtlar listelenir; internetteki başka bir adrese yönlendiren ya da
  güvenlik/güncelleme sitelerini kesen satırlar işaretlenir ve silinmeden devre dışı bırakılabilir. Dosyaya Gözcü dışında kayıt eklenirse uyarı verilir.
  Her değişiklikten önce `backups/` klasörüne yedek alınır. Genel bir hosts düzenleyicisi değildir; güvenli DNS (DoH) kullanan tarayıcılarda etkisizdir.
- **IP veritabanını panelden indir** (Ağ sekmesi): DB-IP Lite ülke/kuruluş dosyalarının en yenisini tek tıkla indirir ve yeniden başlatmadan yükler.
- **Isı ve güç** (Genel Bakış): 20 sn'de bir işlemcinin gerçek performansı, frekansı, donanım yazılımının koyduğu **performans sınırı**, ACPI sıcaklığı (bilgisayar bildiriyorsa) ve pil durumu.
  Sınırın olağan değeri son ölçümlerden çıkarılır; **sabit** düşük sınır (güç profili/BIOS) ile o değerin altına inen **gerçek kısılma** ve yük altında yavaşlama ayrı gösterilir.
  Ölçümler `thermal.jsonl` dosyasına her seferinde diske zorlanarak yazılır (7 gün), böylece **ani kapanmadan önceki son durum** görülebilir. *Ani kapanmalar* kartı olay günlüğündeki son 14 günün beklenmeyen kapanmalarını, kapanmadan önceki son ölçümle eşleştirerek listeler.
  Yönetici gerekmez (Windows performans sayaçları). Not: çoğu laptop gerçek işlemci sıcaklığını Windows'a bildirmez; bu durumda kart bunu açıkça yazar, kısılma ve ani kapanma takibi yine çalışır.

## Akıllı analiz

- **Risk skoru (0-100)** her işlem için: taklit/şüpheli klasör, imza durumu, şüpheli porta bağlantı, dışa açık port, şüpheli komut satırı gibi işaretlerin ağırlıklı toplamı. İşlemler sekmesinde “Risk” sütunu; sütunun üzerine gelince gerekçeler görünür. İşlem ayrıntısında gerekçeler ve **“Bu ne?”** açıklaması (≈80 tanınan işlem için Türkçe açıklama) yer alır.
- **Komut satırı analizi**: kodlanmış PowerShell, indir-ve-çalıştır, certutil/mshta/regsvr32 kötüye kullanımı, yedek/olay günlüğü silme, Office → cmd/PowerShell zinciri gibi kalıplar uyarı üretir.
- **Beacon tespiti**: bir program aynı internet adresine düzenli aralıklarla (≥8 kez, ±%15) yeniden bağlanıyorsa uyarı verilir (komuta-kontrol davranışına benzer; senkronizasyon da olabilir).
  Tarayıcılar ve geçerli imzalı programlar (canlı tutma bağlantıları) atlanır; betik çalıştırıcıları (python, powershell, node, wscript…) imzalı olsa da izlenir.
- **Akıllı içgörüler + uygulama grupları** (Genel Bakış): sorunları düz Türkçe cümlelerle özetler; aynı programın tüm işlemlerini (ör. Chrome × 11) toplayıp gösterir.
- **Temizlik önerileri** (Disk sekmesi): geçici dosyalar, tarayıcı/npm/pip önbellekleri, çökme dökümleri, Windows Update indirmeleri. Yalnızca sabit, bilinen klasörler; “Temizle” 1 günden eski dosyaları siler.

## Otomatik uyarılar

Eşikler varsayılan değerlerdir; CPU / bellek / disk / sıcaklık eşikleri **Ayarlar**'dan değiştirilebilir.

- CPU 30 sn boyunca %90 üzerinde / bellek %92 üzerinde (en çok kullanan işlemle birlikte)
- Olası bellek sızıntısı (bir işlemin belleği en az ~20 dk boyunca sürekli büyüyor, +300 MB ve %50; sanal makine / bellek sıkıştırma işlemleri hariç)
- Disk %95 üzerinde dolu
- Isı ve güç: sıcaklık 2 dk 88°C / 1 dk 95°C üzerinde (bilgisayar bildiriyorsa), performans sınırı 2 dk boyunca olağan değerinin altına iniyor (gerçek kısılma), yüksek yükte (%70+) performans 2 dk %70'in altında, Windows pasif soğutma uyguluyor.
  Yükten bağımsız **sabit** düşük sınır (üreticinin güç profili / BIOS ayarı) uyarı üretmez; kartta açıklanır.
- Beklenmeyen kapanma (Kernel-Power 41): bir sonraki açılışta, kapanmadan önceki son ölçümle birlikte (yüksek öncelik)
- Yerel ağda yeni cihaz göründü (rastgele MAC kullanıyorsa belirtilir; ilk 3 dk referans toplanır; Hyper-V/WSL/Docker sanal ağı — `00-15-5D` MAC, vEthernet — sayılmaz)

- Dış ağa açık yeni bir portun dinlenmeye başlaması
- Bilinen şüpheli uzak portlara bağlantı (4444 Metasploit, 6667 IRC, Tor, 31337…)
- İnternetten gelen bağlantılar (Tailscale / CGNAT `100.64.0.0/10` adresleri internet değil, yerel ağ sayılır)
- Gelen izin kuralı eklendi/değişti (yalnızca programın sürümlü yolu değişen kural — ör. WindowsApps güncellemesi — uyarı değil bilgi olayıdır)
- Çok uzun alan adı sorgusu (DNS tünelleme belirtisi; Azure Front Door, Cloud Run, AWS, Akamai gibi bulut adresleri hariç)
- Temp / Downloads / Public gibi klasörlerden çalışıp internete bağlanan programlar
- İmzasız veya imzası bozuk programların internete bağlanması
- İlk kez internete çıkan program (ad + imzalayan; imzasızsa ad + yol). İmzası henüz doğrulanamamış programlar için karar verilmez (kontrol birkaç kez yeniden denenir);
  yol ve addaki sürüm numaraları yok sayılır, böylece güncellemeler "yeni program" sayılmaz
- Sistem işlemi taklidi (ör. `C:\Windows\System32` dışında çalışan `svchost.exe`)

## Yönetici gerektirenler

Güvenlik duvarı logunu okumak, loglamayı açmak, kural eklemek/silmek ve bazı sistem işlemlerinin yolunu görmek.
Panel normal kullanıcıyla da çalışır; sol alttaki **“Yönetici olarak yeniden başlat”** düğmesiyle yükseltilebilir.

## Bilinen sınırlar

- Paket içeriği (payload) görülmez; ağ trafiği Windows ETW'den üst veri olarak okunur (yönetici gerekir). TLS SNI ve ham paket yakalama için Npcap gerekir, şu an yoktur.
- Canlı Akış yalnızca panel açıkken olan olayları görür; geçmişe dönük kayıt için güvenlik duvarı loglamasını açın.

## Ağ özellikleri (yönetici gerekir)

- **Canlı Akış → Ağ trafiği:** işlem ve bağlantı başına gelen/giden bayt, son aktarımlar, tek tıkla işlem/IP engelleme.
- **Trafik geçmişi:** günlük/işlem bazlı toplamlar `nettraffic.json` içinde 60 gün tutulur. Dosya diske zorlanarak yazılır ve bir önceki hali
  `nettraffic.json.bak` olarak saklanır; ani kapanmada bozulursa Gözcü yedekten devam eder (bozuk dosya `nettraffic.json.bozuk` olarak bırakılır).
- **DNS sorguları:** hangi işlem hangi alan adını çözdü; DGA / tünelleme / çok sayıda başarısız sorgu uyarıları.
- **İnterneti kes:** üst çubuktaki düğme tüm internet erişimini güvenlik duvarı kuralıyla keser (yerel ağ etkilenmez), isteğe bağlı otomatik geri açma süresiyle.
- **Ülke / kuruluş (ASN):** `geodata/` klasöründeki çevrimdışı veritabanından. Veri: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0
  (`dbip-country-lite-*.csv.gz`, `dbip-asn-lite-*.csv.gz`; yeni ay dosyalarını aynı klasöre koyunca en yenisi kullanılır).

## Güvenlik duvarı araçları ve bildirimler (yönetici gerekir)

- **Kural sağlığı:** geniş izinler, şüpheli klasördeki programlara izin, dinleyen riskli portlar, ölü/yinelenen/çakışan kurallar; kural başına *Devre dışı bırak* ve *Adresi sınırla* (ör. RDP'yi yalnızca Tailscale aralığına).
- **Yedekle / geri yükle:** `netsh advfirewall export/import` ile tüm ilke `backups/` klasörüne alınır; riskli işlemlerden önce otomatik yedek.
- **Değişiklik izleme:** profil kapatılması, varsayılan gelen eylemin değişmesi, yeni gelen izin kuralı, silinen engeller (panel kapalıyken olanlar dahil) uyarı üretir.
- **İnterneti kes / ülke engelle / program engelle:** tek tıkla ve geri alınabilir.
- **Telegram bildirimleri:** üst çubuktaki *✈ Telegram*; bot token'ı Windows DPAPI ile şifreli saklanır, hız sınırı vardır. Sohbet kimliğini
  kendiniz yazmazsanız Gözcü yalnızca botunuza birebir sohbette panelde gösterilen eşleme koduyla (`/start 123456`) yazılan mesajın sohbetini kaydeder.
- **Telegram'dan uzaktan müdahale** (Telegram penceresinde ayrı bir onay kutusu; **varsayılan kapalı**): açıksa uyarı mesajlarının altına satır içi düğmeler eklenir: *İnterneti kes (15 dk)*, *İşlemi askıya al* (uyarıda işlem varsa) ve *Sustur*. Basışlar Telegram'ın `getUpdates` uzun yoklamasıyla alınır (yalnızca bu seçenek açıkken Gözcü Telegram'ı sürekli yoklar). Güvenlik kuralları: yalnızca **kayıtlı sohbetten** (özel sohbette ayrıca kayıtlı kişiden) gelen basışlar kabul edilir; her düğmenin verisi o uyarıya özel, sunucuda tutulan, **tek kullanımlık, 30 dakikada süresi dolan rastgele bir belirteçtir** (pid ya da komut düğmeye yazılmaz, bu yüzden düğme verisi sahtelenip başka bir işleme yönlendirilemez); askıya alma, pid'nin hâlâ **aynı işlem** olduğunu (oluşturulma zamanı + ad) doğrular ve korumalı sistem işlemlerine dokunmaz; saatte en çok **5** uzaktan eylem yapılır; her eylem olay günlüğüne yazılır ve sonucu Telegram'a yanıtlanır. İnterneti kesmek Telegram'ın kendi bağlantısını da keseceği için eylem önce duyurulur ve 15 dakika sonra kendiliğinden açılır (panelden daha erken de açılır; yönetici gerekir). Sonlandırma, kural silme, PIN ya da ayar değiştirme gibi eylemler uzaktan **sunulmaz**. Uyarı: Telegram hesabınıza ya da telefonunuza erişen biri bu düğmelere basabilir; bunu kabul etmiyorsanız açmayın. Bot belirteci saklama biçimi değişmedi (DPAPI).
- **Günlük Telegram özeti:** aynı pencerede bir saat (0–23) seçerseniz günde bir kez tek mesaj gelir: son 24 saatin uyarıları, sistemde ne değişti
  (yeni program, yeni cihaz, yeni başlangıç/görev/servis kaydı, hosts ve güvenlik duvarı değişiklikleri), CPU/bellek, dolmak üzere olan diskler ve
  en çok veri kullanan programlar. Bilgisayar o saatte kapalıysa özet aynı gün Gözcü açıldığında gönderilir. *Özeti şimdi gönder* ile denenebilir.
- **Uyarıları yönetme:** her uyarının yanında *Sustur* (1 gün, 7 gün ya da süresiz; işlem + tür bazlı, sertifika / cihaz / adres uyarılarında yalnızca o konu; orta öncelikliyi susturmak yüksek öncelikliyi kapatmaz; *Susturulanlar* listesinden geri alınır; Telegram'a da gitmez), kalıcı **Uyarı geçmişi** (`alerts.jsonl`).
- **Süreli program engelleme:** bir programın internetini 15 dk / 1 saat / 4 saat ya da süresiz kesin; süre dolunca kendiliğinden kalkar.
- **Açılışta başlat:** sol alttaki düğme, oturum açılınca arka planda yönetici yetkisiyle başlatan bir zamanlanmış görev (`Gozcu`) oluşturur.

## Yerel veri dosyaları (depoya girmez)

`telegram.json`, `nettraffic.json`, `baseline.json`, `fw_snapshot.json`, `suppress.json`, `alerts.jsonl`, `timed_blocks.json`, `defender_timed.json`, `thermal.jsonl`, `thermal_state.json`, `reshist.jsonl`, `prochist.jsonl`, `settings.json`, `persist_snapshot.json`, `harden_undo.json`, `decoys.json`, `pin.json`, `summary_state.json`, `lan_devices.json`, `usb_devices.json`, `gozcu.log` ve `backups/` kişisel veri içerir; `.gitignore` ile dışarıda tutulur.
Hepsi yalnızca bu bilgisayarda durur. İndirdiğiniz IP veritabanları için `geodata/README.md`'ye bakın.

## Geliştirme ve testler

```powershell
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests
```

Testler ağa ya da sisteme dokunmayan mantığı sınar (adres sınıflama, güvenlik duvarı kapsamı, komut satırı kuralları, uyarı tekilleştirme,
ayarlar, kaynak geçmişi, güncelleme ve IP veritabanı indirme — sahte ağ yanıtlarıyla). Her gönderimde GitHub Actions'ta çalışır (`.github/workflows/test.yml`).
`dev.bat`, kurulu Gözcü ile çakışmadan 8899 portunda bir geliştirme kopyası başlatır.

## Lisans

MIT. IP verisi: DB-IP (CC BY 4.0).
