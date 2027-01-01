# Sürüm notları

Her sürümün başlığı etiket adıyla aynıdır (`## v0.5.0`); GitHub sürüm sayfasındaki notlar bu dosyadaki ilgili bölümden alınır.

## v0.8.1

Önemli uyarıların kaybolabildiği yerler kapatıldı.

### Düzeltildi

- **Süreli internet kesme kalıcı olabiliyordu**: açılma zamanı yalnızca bellekte duruyordu; kesinti sürerken Gözcü ya da bilgisayar yeniden başlarsa internet kendiliğinden açılmıyordu. Artık zaman diske yazılıyor, süre dolunca kuralın gerçekten silindiği doğrulanıyor, silinemezse yeniden deneniyor ve uyarı veriliyor. Açmak için Gözcü'nün yönetici olarak çalışması gerekir.
- **“Sustur” fazlasını kapatıyordu**: kök sertifika, USB, yerel ağ, hosts, UPnP ve oturum açma uyarılarından birini susturmak o türün tamamını süresiz kapatıyordu. Artık yalnızca o sertifika, cihaz, adres ya da kayıt susturuluyor. Orta öncelikli bir uyarıyı susturmak aynı türün yüksek öncelikli uyarısını (ör. fidye yazılımı şüphesi) kapatmıyor.
- **Güvenlik duvarı ikinci kez kapatılınca uyarı gelmiyordu**: aynı değişiklik Gözcü açık kaldığı sürece bir kez bildiriliyordu. Artık her kapatılışında uyarı geliyor; yönlendiricide (UPnP) yeniden açılan aynı port için 12 saatte bir.
- **Telegram'da önemli uyarı düşebiliyordu**: 10 dakikalık mesaj sınırını sıradan uyarılar doldurursa yüksek öncelikli uyarı gönderilmiyordu. Artık yüksek önceliklilerin ayrı payı var. Sınıra takılan ya da bağlantı yokken oluşan uyarılar bekletiliyor ve sonra saatleriyle birlikte toplu gönderiliyor; çok birikirse ya da 6 saatten eskiyse sıradan uyarılar yalnızca sayı olarak yazılıyor.
- **Değiştirilen program “imzalı” kalabiliyordu**: imza sonucu dosya değişse bile aynı kalıyordu. Artık dosyanın boyutu ya da tarihi değiştiyse imza yeniden denetleniyor.
- **Açık kalan panel, Gözcü yeniden başlayınca yeni uyarıları göstermiyordu**; duraklatılan panelde de uyarılar ve bildirimler duruyordu. Duraklatma artık yalnızca sayfayı donduruyor.
- **Aramalar İ harfini bulamıyordu**: “imzasız” yazınca “İmzasız” geçen kayıtlar çıkmıyordu.

### İyileştirildi

- Susturma artık 1 gün, 7 gün ya da süresiz olabiliyor; Telegram'daki *Sustur* düğmesi 1 gün geçerli. Susturulan uyarılar Uyarı geçmişi'nde “susturuldu” işaretiyle görünüyor.
- Önceki sürümlerde konan susturmalar aynen geçerli kalır ve o türdeki her şeyi kapatmayı sürdürür. Varsa Gözcü bir kez uyarır; *Susturulanlar* listesinden gözden geçirin.
- Sürüm derlemesi testler geçmeden ve etiket sürüm numarasıyla eşleşmeden yayımlanmıyor.

## v0.8.0

### Yeni

- **Gizli kalıcılık** (Başlangıç & Servisler → Gizli kalıcılık): zararlı yazılımların başlangıç listelerinde görünmeden kendini çalıştırmak için kullandığı yerler artık listeleniyor ve izleniyor:
  - bir program açılınca ya da kapanınca onun yerine başka bir programı çalıştıran kayıtlar (`Image File Execution Options`, `SilentProcessExit`),
  - başka programların içine yüklenen DLL'ler (`AppInit_DLLs`, `AppCertDlls`),
  - bir olay olduğunda komut ya da betik çalıştıran WMI abonelikleri.

  Yeni ya da değişen kayıt uyarı üretir; Gözcü kapalıyken eklenenler de sonraki açılışta bildirilir. Kilit ekranından açılabilen araçlara (`sethc.exe`, `utilman.exe`…) konan yönlendirmeler yüksek önceliklidir.
- **Microsoft Defender'ın kurcalanması**: Defender'a yeni bir dışlama (klasör, dosya türü ya da işlem) eklenirse ya da gerçek zamanlı koruma kapatılırsa uyarı. Bütün bir sürücünün, geçici klasörlerin ya da `.exe` gibi çalıştırılabilir bir türün dışlanması yüksek önceliklidir. Dışlamaları okumak yönetici ister.
- **Defender dışlaması ekle / kaldır** (Gizli kalıcılık sekmesi, yönetici gerekir): *Gözat* ile seçilen bir dosya ya da klasör onaydan sonra süresiz ya da 1 / 4 / 24 saatliğine dışlanabilir; süresi dolan dışlamayı Gözcü kendisi kaldırır. Listedeki şüpheli bir klasör ya da dosya dışlaması *Kaldır* ile silinir. Bütün sürücü, Windows, Temp, İndirilenler gibi yerler ile uzantı ve işlem dışlaması kabul edilmez. Sonuç Defender'ın listesinden doğrulanır ve olay günlüğüne yazılır.

İlk çalıştırma sessiz referanstır: güncellemeden önce var olan kayıtlar uyarı üretmez, bu yüzden listeye bir kez kendiniz bakın. Gözcü, klasör ve dosya dışlamaları dışında bu kayıtları yalnızca gösterir.

## v0.7.7

### Düzeltildi

- **Mağaza uygulaması yine “imzasız” görünebiliyordu**: Gözcü açıldıktan hemen sonra, imza denetimi henüz sıra gelmeden bir Microsoft Store uygulamasının işlem ayrıntısını açarsanız uygulama “İmzasız” olarak kaydediliyor, “imzasız program internete bağlanıyor” uyarısı ve risk skoru üretiyordu. Artık imzanın okunduğu her yerde gerçek paket klasöründeki programlar “Mağaza paketi” olarak kaydediliyor.
- **Fidye yazılımı şüphesinde Mağaza uygulamaları kendiliğinden askıya alınabiliyordu**: otomatik askıya alma imzalı programlara dokunmaz, ama Mağaza paketleri imzalı sayılmıyordu. Windows 11'de Not Defteri ve Paint de birer Mağaza paketidir; toplu bir dosya değişikliği sırasında bu dosyaları açık tutuyorlarsa askıya alınabilirlerdi. Artık gerçek paket klasöründeki programlar da imzalı programlar gibi atlanıyor; uyarı yine çıkar, işlemi kendiniz askıya alabilirsiniz.

## v0.7.6

### Düzeltildi

- **Yalnızca WSL'ye açık portlar herkese açık görünüyordu**: güvenlik duvarı kuralının yalnızca belirli ağ kartlarında geçerli olduğu okunmuyordu. Örneğin WSL'nin yalnızca kendi sanal ağ kartında açtığı DNS (UDP 53) kuralı, portu “internet dahil herkese açık” gösteriyordu. Artık yalnızca dışarıya çıkmayan kartlarla (WSL, Hyper-V sanal kartları) sınırlı kurallar “yalnızca arayüz: …” olarak sınırlı sayılıyor; internete çıkan kartınızı kapsayan kurallar eskisi gibi sayılıyor.
- **Mağaza uygulamaları şüpheli işlemler arasında çıkıyordu**: Microsoft Store uygulamalarında imza exe'nin içinde değil paketin kendisindedir; bu yüzden WhatsApp gibi uygulamalar “imzasız” görünüp risk skoru alıyordu. Artık gerçek paket klasöründeki programlar İmza sütununda “Mağaza paketi” olarak gösteriliyor ve imzasız sayılmıyor.

### Güvenlik

- **İmzasız program uyarısı atlatılabiliyordu**: yolunda “WindowsApps” geçen her program Mağaza uygulaması sayılıp imzasız program uyarılarından muaf tutuluyordu. Kullanıcının kendi klasöründeki `AppData\Local\Microsoft\WindowsApps` gibi herkesin yazabildiği bir yere konan imzasız bir program, internete bağlanırken uyarı üretmiyordu. Artık yalnızca yöneticiye ait gerçek paket klasörleri (`Program Files\WindowsApps`, `Windows\SystemApps`) sayılıyor ve bu klasörlerin yeri Windows'tan alınıyor.

## v0.7.5

### Düzeltildi

- **Yalnızca etki alanında geçerli kurallar portu açık gösteriyordu**: bir portun dışarıdan erişilebilir olup olmadığı hesaplanırken güvenlik duvarı kuralının hangi ağ profilinde (Etki alanı / Özel / Genel) geçerli olduğuna bakılmıyordu. Örneğin yalnızca Etki alanı profilindeki “Uzaktan Yardım (DCOM-Gelen)” kuralı, şirket ağına bağlı olmayan bir bilgisayarda 135 numaralı portu “internet dahil herkese açık” ve yüksek riskli gösteriyordu. Artık yalnızca bağlı ağlarınızın profillerinde geçerli kurallar sayılıyor; profiller okunamazsa eskisi gibi bütün kurallar sayılıyor.
- **Chrome'un parola denetimi parola denemesi gibi görünüyordu**: Chrome ve Edge, kayıtlı parolaları doldurmadan önce Windows hesabınızın parolası olup olmadığını boş parolayla dener; Windows bunu başarısız oturum açma olarak yazar ve Gözcü günde onlarca “yanlış parola” gösteriyordu. Program Files'taki gerçek Chrome ya da Edge'den gelen bu kayıtlar artık uyarı üretmiyor ve deneme sayısına katılmıyor; listede “Chrome parola denetimi” olarak görünmeye devam ediyor. Başka bir klasördeki chrome.exe ya da ağdan gelen denemeler eskisi gibi sayılıyor.

## v0.7.4

Güvenlik denetiminde bulunan sorunların düzeltmesi ve sertleştirmeler.

### Düzeltildi

- **“Yeniden başlatınca sil” bağlantı noktalarının içine giriyordu**: silinmek üzere seçilen klasörün içinde bir bağlantı noktası (junction; ör. `node_modules` bağlantıları) varsa, bağlantının gösterdiği klasörün içeriği de Windows açılırken siliniyordu. Artık bağlantının yalnızca kendisi silinir, gösterdiği yere dokunulmaz. Silinmek üzere seçilen yolun kendisi bir bağlantıysa da yalnızca bağlantı silinir.
- **Geçici dosya temizliği bağlantı noktalarını izliyordu**: Disk sekmesindeki temizlik, örneğin `C:\Windows\Temp` altına aynı bilgisayardaki başka bir hesabın koyduğu bir bağlantı üzerinden, Gözcü yönetici olarak çalışırken başka bir klasördeki eski dosyaları silebiliyordu. Artık bağlantıların içine girilmiyor ve yalnızca gerçekten temizlenen klasörün içinde kalan dosyalar siliniyor. Temizlik ekranındaki boyutlar da bağlantıların hedefini artık saymıyor.
- **PIN klasörünün izinleri**: yönetici olarak çalışan Gözcü PIN özetini `%ProgramData%\Gozcu` klasöründe tutar. Bu klasörü PIN konmadan önce başka bir standart hesap oluşturup kendine izin bırakmışsa bu izin kalıyordu; o hesap PIN dosyasını silerek PIN'i kapatabiliyordu. Artık klasörün izinleri her açılışta bütünüyle yeniden yazılıp (yalnızca Yöneticiler ve SYSTEM) geri okunarak doğrulanıyor. Doğrulanamazsa panel kilitli kalıyor ve nedeni gösteriliyor; PIN dosyasının silinmesi de yalnızca doğrulanmış klasörde PIN'i kaldırıyor. Klasörün yeri artık ortam değişkeninden değil Windows'tan alınıyor.
- **Telegram sohbeti yanlış kişiye bağlanabiliyordu**: sohbet kimliği boş bırakılınca Gözcü botun son gelen mesajının sohbetini kaydediyordu; bot adınızı bilen biri sizden önce yazarsa uyarılar ona gidebiliyordu. Artık Telegram penceresinde bir eşleme kodu gösteriliyor ve yalnızca botunuza birebir sohbette bu kodla (`/start 123456`) yazılan mesajın sohbeti kaydediliyor. Gruplar ve kanallar kabul edilmiyor; kod her eşlemeden sonra değişiyor.
- **UPnP denetimi sahte bir cihaza kanabiliyordu**: ağdaki herhangi bir cihaz kendini yönlendirici gibi tanıtırsa gerçek yönlendiricide yeni açılan portlar görünmüyordu. Artık yalnızca varsayılan ağ geçidinden gelen yanıt kabul ediliyor. Her yönlendiricinin kayıtları ayrı tutuluyor; başka bir ağa gidip dönünce aradaki yeni kayıtlar için de uyarı çıkıyor.
- **Başka bir program kendini “çalışan Gözcü” gibi gösterebiliyordu**: Gözcü açılırken aynı portlarda Gözcü gibi yanıt veren her program çalışan Gözcü sayılıyor ve Gözcü başlamıyordu. Artık portu dinleyen programın aynı hesapta çalışan Gözcü olduğu da denetleniyor; değilse uyarı veriliyor ve Gözcü başka bir portta normal başlıyor. Yeniden başlatmada eski port boşalmazsa da Gözcü sessizce kapanmıyor.

### Sertleştirme

- Fidye yazılımı uyarısında otomatik askıya alma, işlemi durdurmadan hemen önce bunun hâlâ seçilen işlem olduğunu ve sizin hesabınıza ait olduğunu doğruluyor.
- Yönetici olarak dokunulan sistem klasörleri (hosts dosyası, Windows geçici dosyaları, güvenlik duvarı logu) ortam değişkeninden değil Windows'tan alınıyor.
- CSV dışa aktarımında `=`, `+`, `-`, `@` ile başlayan hücreler Excel'de formül olarak çalışmıyor.
- Güvenlik duvarı yedeğini silmek yönetici gerektiriyor; Gözcü'nün kural değişikliği kayıtları okunurken biçimleri denetleniyor.
- Klasör yazılabilirliği denetlenemediğinde güvenli sayılmıyor.
- Sürüm derlemesi: GitHub Actions adımları sabit sürümlere bağlandı, etiket adı betiğe gömülmüyor.

## v0.7.3

Parola denemesi uyarılarının kaynağını bulmak artık daha kolay.

### Yeni

- **Başarısız oturum açmalar listesi** (Güvenlik Kontrolü): son 24 saatteki başarısız oturum açma denemeleri artık tek tek listeleniyor: zaman, kullanıcı, kaynak (bu bilgisayar / yerel ağ / internet; varsa IP adresi ve bilgisayar adı), oturum türü, denemeyi yapan süreç ve neden (yanlış parola, böyle bir kullanıcı yok…). Windows Güvenlik günlüğü varsayılan 20 MB boyutuyla yoğun bir bilgisayarda dakikalar içinde dolup eski kayıtları silebiliyor; Gözcü'nün tuttuğu kopya 24 saat durduğu için uyarıdan sonra Windows'ta bakılacak kayıt kalmasa da denemeler burada görünür. En yeni 500 deneme listelenir. Yönetici gerekir.

### İyileştirmeler

- **Parola denemesi uyarısı denemenin nasıl yapıldığını söylüyor**: uyarıya oturum türü (ör. *kilit açma (7)*, *ağ (3)*, *Uzak Masaüstü (10)*) ve denemeyi yapan süreç (ör. `LogonUI.exe`) eklendi. Böylece özellikle “bu bilgisayarda” kaynaklı denemelerde kilit ekranında yanlış yazılan parola ile eski parolayı saklamış bir program ayırt edilebiliyor. Oturum türü zamanlanmış görev ya da hizmetse uyarı, eski parolayı saklamış bir görev ya da hizmet olabileceğini ve parolanın güncellenmesi gerektiğini de söylüyor.

## v0.7.2

### Yeni

- **Yerel ağ cihazlarının ağdaki adı** (Ağ → Yerel ağ): cihaz listesinde ad olarak yalnızca MAC adresinden bulunan ağ kartı üreticisi (ör. çipi yapan firma) görünüyordu. Artık Gözcü çevrimiçi cihazlara kendi adlarını soruyor: önce mDNS (Apple cihazları, Android, yazıcılar, Chromecast), cevap yoksa NetBIOS (Windows bilgisayarları, NAS). Her sorgu yalnızca o cihaza giden tek bir UDP paketidir, internete çıkmaz; bulunan ad 6 saatte, bulunamayan 1 saatte bir yeniden sorulur. Sorgular yalnızca kendi ağınızda (Windows'un Özel / Etki alanı saydığı ya da “Bu benim ağım” dediğiniz ağ) yapılır; kafe, otel gibi Ortak ağlardaki cihazlara gönderilmez. Listede ad sırası: etiketiniz, ağdaki adı, DNS adı (modemin bildiği), üretici; üretici alt satıra iner. Ayrıntı çekmecesi adın kaynağını gösterir; ad aramada ve CSV dışa aktarmada da yer alır.

## v0.7.1

Hata düzeltmesi.

### Düzeltildi

- **Güvenlik duvarı logu boş kalıyordu**: Windows'un `System32\LogFiles\Firewall` klasörü silinmişse loglama açık görünse de güvenlik duvarı hizmeti klasörü kendisi oluşturamadığı için log dosyası hiç yazılmıyor, Canlı Akış → Güvenlik duvarı logu sekmesi “loglama kapalı olabilir” diyordu. Artık *Loglamayı aç* önce klasörü oluşturup güvenlik duvarı hizmetine yazma izni veriyor; loglama açıkken klasör eksik görülürse Gözcü yönetici olarak çalışıyorsa klasörü kendisi onarıyor (10 dakikada en fazla bir kez, olay günlüğüne kaydedilir). Uyarı metni de gerçek nedeni söylüyor.

## v0.7.0

Yedi yeni özellik ve kapsamlı bir kod incelemesinin sonuçları: güvenlik sertleştirmeleri, daha az yanlış alarm ve belirgin biçimde daha düşük CPU kullanımı.

### Yeni

- **Güvenli klasöre taşı / `Gozcu.exe --install`**: exe herkesin yazabildiği bir klasördeyken Gözcü yönetici çalışıyorsa Güvenlik Kontrolü'nde **Güvenli klasöre taşı** düğmesi çıkar. `%ProgramFiles%\Gozcu\` klasörünün izinleri önce sıkılaştırılır (Yöneticiler yazar, kullanıcılar yalnızca okuyup çalıştırır), exe kopyalanıp SHA-256 ile doğrulanır, “Açılışta başlat” açıksa yeni yola taşınır, eski süreç kapanıp yenisi başlar. Eski dosya silinmez; yeri bildirilir.
- **Tek tıkla sertleştirme** (Güvenlik Kontrolü): güvenlik duvarı profili kapalıysa, güvenlik duvarı günlüğü kapalıysa, SMBv1 açıksa, Uzak Masaüstü açık ve NLA kapalıysa ya da sistem proxy'si tanımlıysa maddenin yanında **Düzelt** düğmesi çıkar. Düğme yönetici ister, onay penceresinde tam olarak neyin değişeceğini yazar, olay günlüğüne kaydeder ve önceki değeri saklar; **Geri al** ile eski hale dönülür. Otomatik düzeltilemeyen maddelerde düğme yoktur.
- **Güncel olmayan programlar** (Başlangıç & Servisler → Yüklü programlar): *Güncellemeleri denetle* düğmesi Windows'un paket yöneticisi `winget`'i çalıştırıp güncellemesi bekleyen programları listeler; program başına *Güncelle* onaydan sonra `winget upgrade --id <kimlik> --exact` çalıştırır. Denetim yalnızca düğmeye basınca çalışır (winget internete çıkar). winget yoksa özellik bunu söyler. Gözcü yönetici olarak çalışırken kullanıcının yazabildiği bir klasördeki winget yükseltilmiş çalıştırılmaz; komut gösterilir.
- **Tarayıcı uzantısı denetimi** (Başlangıç & Servisler → Tarayıcı uzantıları): Chrome, Edge ve Brave profillerindeki uzantılar (ad, sürüm, kimlik, etkin mi, mağazadan mı / elle mi / başka bir program mı kurdu, istediği izinler) salt okunur listelenir; tüm sitelere erişim, `webRequest`, `cookies`, `nativeMessaging`, `debugger` gibi geniş izinler işaretlenir. Yeni eklenen ya da izinleri genişleyen uzantı uyarı üretir (ilk çalıştırma sessiz referanstır, Gözcü kapalıyken olanlar da bildirilir). Gözcü uzantı kaldırmaz; *Tarayıcıda yönet* tarayıcının uzantı sayfası adresini kopyalar. Firefox henüz yok.
- **Tuzak (yem) dosyalar** (Ayarlar, varsayılan kapalı): her kişisel klasörün köküne gizli + sistem öznitelikli iki zararsız yem belge konur (adları sıralamada başa ve sona düşer). Biri değiştirilir, yeniden adlandırılır ya da silinirse yüksek öncelikli uyarı verilir; okunması (yedekleme programları) uyarı üretmez. Kapatınca Gözcü yalnızca kendi kaydındaki, içeriği hâlâ kendi yazdığı yemleri siler. Otomatik askıya alma kuralı değişmedi.
- **Olay dosyası** (Canlı Akış → Uyarı geçmişi): uyarılar *Programa göre grupla* ile ad + exe yoluna göre tek olay altında toplanır; program başına *Olay dosyası* çekmecesi uyarıları zaman sırasıyla, imza ve SHA-256'yı, üst işlem zincirini, bağlandığı adresleri (ülke / kuruluş) ve dokunduğu kalıcılık kayıtlarını gösterir; *Rapor olarak indir* tek dosyalık HTML rapor üretir. Uyarı geçmişi kayıtlarına exe yolu da yazılmaya başlandı.
- **Telegram'dan uzaktan müdahale** (Telegram penceresinde ayrı onay kutusu, varsayılan kapalı): uyarı mesajlarının altına *İnterneti kes (15 dk)*, *İşlemi askıya al* ve *Sustur* düğmeleri eklenir; basışlar `getUpdates` uzun yoklamasıyla alınır. Yalnızca kayıtlı sohbetten gelen, uyarıya özel, tek kullanımlık ve 30 dakikada süresi dolan rastgele belirteçler kabul edilir (pid / komut düğmeye yazılmaz); askıya alma işlemin aynı olduğunu doğrular ve korumalı işlemlere dokunmaz; saatte en çok 5 eylem; her eylem olay olarak kaydedilir ve Telegram'a yanıtlanır. Sonlandırma, kural silme, PIN ve ayar değiştirme uzaktan sunulmaz.


### Güvenlik

- Gözcü yardımcı programları (PowerShell, netsh, ping…) artık tam yollarıyla ve System32 çalışma klasöründen başlatıyor. Önceden çalışma
  klasörü kullanıcının yazabildiği veri klasörüydü; oraya bırakılan sahte bir `powershell.exe` yönetici yetkisiyle çalışabilirdi.
- “Ağ trafiği” tablosundaki *Kes* düğmesi, adında özel karakter bulunan bir program için panelde kod çalıştırılmasına izin veriyordu (XSS).
- Sınırı aşan bir istek gövdesi, aynı bağlantıda ikinci bir istek gibi yorumlanabiliyordu (istek kaçırma); artık bağlantı kapatılıyor.
- Silinemeyen dosyalar: `\\?\`, `\\sunucu\C$`, kısa (8.3) adlar ve bağlantı noktaları üzerinden korunan klasörlere ulaşılabiliyordu.
- Kullanıcıya özel (HKCU) programların kaldırma komutu artık yönetici yetkisiyle çalıştırılmıyor; Windows'un Uygulamalar sayfası açılıyor.
- PIN: yönetici / standart mod arasında geçince PIN sessizce devre dışı kalabiliyordu; iki konum da okunuyor. PIN klasörünün sahipliği her
  açılışta yöneticilere veriliyor. `--reset-pin` çalışan Gözcü'de yeniden başlatmadan etkili oluyor.
- Port denetimi 100.64.0.0/10 aralığına yalnızca bilgisayarda Tailscale adresi varsa izin veriyor; UPnP sorgusu yönlendirmeleri izlemiyor.
- Güvenlik Kontrolü'ne yeni madde: `Gozcu.exe` standart yetkili programların yazabildiği bir klasördeyse uyarır.

### Daha az yanlış alarm, daha az kaçan olay

- Fidye yazılımı uyarısı: `.jpg → .jpeg` toplu yeniden adlandırma, fotoğraf kopyalama, arşiv açma ve depo güncelleme artık uyarı üretmiyor;
  eşzamanlı klasörlerdeki yeniden adlandırmalar birbirine karışmıyor; olaylar izlenemeyecek kadar hızlı gelirse bu da uyarı sayılıyor.
- Otomatik askıya alma yalnızca güçlü kanıtla çalışıyor: işlem değişen dosyaları açık tutuyor **ve** geçerli imzası yok. İmzalı programlar ve
  “en çok disk kullanan” tahmini asla otomatik askıya alınmıyor.
- Kalıcılık izleme artık `\Microsoft\` görev klasörünü de izliyor (zararlıların sık kullandığı gizlenme yeri); güncelleyicilerin her sürümde
  değişen görev / servis adları ve geçici olarak okunamayan servisler uyarı üretmiyor; silinip yeniden eklenen kayıt yeniden uyarılıyor.
- Yerel ağ: yeni cihaz uyarısı yalnızca kendi ağınızda (Windows'un Özel saydığı ya da “Bu benim ağım” dediğiniz) ve ağa bağlandıktan 3 dakika
  sonra veriliyor; telefon erişim noktaları ve tekrarlayıcılar yanlış “ağ geçidi taklidi” uyarısı üretmiyor; UPnP referansı yönlendiriciye özel.
- Ağ trafiği: “toplam yükleme” uyarısı 6 saatte bir yinelenmek yerine her katlanışta bir kez veriliyor; sonlanan işlemlerin sayaçları siliniyor;
  çok sayıda adresle konuşan programlarda “yeni adres” uyarısı kesiliyor.
- Oturum açma: kilit ekranındaki yazım hataları uyarı üretmiyor; Uzak Masaüstü'ne yeniden bağlanma da görülüyor.
- USB: klavye listesi boş okunursa (Uzak Masaüstü oturumu) referans alınmıyor.

### Performans

- Arka plandaki PowerShell çağrıları büyük ölçüde azaldı (ölçüm: 5 dakikada 40 çağrı ve bir çekirdeğin yaklaşık %30'u). Ağdaki cihaz listesi
  doğrudan Windows'tan okunuyor (8 saniye yerine 2 milisaniye); güvenlik duvarı kuralları yalnızca kayıt defterinde değiştiklerinde yeniden
  okunuyor (değişiklik artık 90 saniye yerine 10 saniyede fark ediliyor); ağ bilgisi yalnızca ağ değişince tazeleniyor.

### Diğer

- Konsolsuz `Gozcu.exe` artık arka plan hatalarını `gozcu.log` dosyasına yazıyor (komut paleti → *Hata günlüğünü göster*).
- Arayüz: olay türü süzgeçleri yeni türleri gizliyordu; tablo başlığına tıklayınca sıralama bazı sayfalarda çalışmıyordu; pencerelerde Enter
  odaktaki düğme yerine her zaman “Tamam”a basıyordu; dar pencerede Ayarlar / PIN / Kapat düğmelerine ulaşılamıyordu; sekmeler ve süzgeçler
  klavyeyle kullanılabiliyor.

## v0.6.0

### Yeni

- **Fidye yazılımı erken uyarısı:** kişisel klasörlerde belgelerin uzantısının topluca değişmesi, fidye notu bırakılması ya da belgelerin şifreli
  kopyalarla değiştirilmesi yüksek öncelikli uyarı üretir; olası sorumlu işlem gösterilir. İsteğe bağlı otomatik askıya alma (varsayılan kapalı).
- **Güvenilir kök sertifika izleme:** bilgisayara yeni bir kök sertifika eklenirse uyarı.
- **Oturum açma denemeleri:** art arda başarısız oturum açma ve internetten Uzak Masaüstü oturumu uyarısı (yönetici gerekir).
- **Yeni klavye uyarısı:** daha önce hiç görülmemiş bir klavye takılınca uyarı; USB bellek takma / çıkarma olay olarak kaydedilir.
- **Silinemeyen dosyalar** (Disk sekmesi): dosyayı tutan programı bulma, kapatıp Geri Dönüşüm Kutusu'na taşıma ya da yeniden başlatınca silme.
- **Yüklü programlar** (Başlangıç & Servisler sekmesi): liste, son kurulanlar ve programın kendi kaldırıcısıyla kaldırma.
- **Yerel ağ bölümü** (Ağ sekmesi): cihaz envanteri (üretici adı, etiket, “Bildiğim cihaz”, ilk/son görülme), ağ geçidi taklidi (ARP zehirlenmesi)
  uyarısı, yönlendiricide UPnP ile internete açılmış portlar ve yeni açılan port uyarısı. İsteğe bağlı *Ağı tara* ve *Portlarına bak*: yalnızca siz
  bastığınızda ve yalnızca kendi ağınızda; Windows'un “Ortak” saydığı ağlarda ancak “Bu benim ağım” onayıyla.
- **Wi-Fi güvenliği** (Güvenlik Kontrolü): şifresiz, WEP ya da eski WPA/TKIP ağlar için uyarı.
- **Adres inceleme:** tablolardaki bir IP ya da alan adına tıklayınca (ya da `Ctrl+K` ile yazınca) o adres hakkında Gözcü'nün bildikleri görünür:
  ülke ve kuruluş, hangi programların bağlandığı, ne kadar veri aktarıldığı, engelli olup olmadığı. İsterseniz tek tek çevrimiçi sorgu yapabilirsiniz:
  kayıt bilgisi, DNS kayıtları, sertifika, ping ve rota izleme. Çevrimiçi sorgular yalnızca düğmesine bastığınızda çalışır.
- **Program bazlı kaynak geçmişi:** Genel Bakış'ta 1 saat / 24 saat / 7 gün seçiliyken o aralıkta en çok CPU kullanan programlar listelenir:
  ortalama CPU, en yüksek dakika ve saati, en yüksek bellek ve zaman içindeki CPU grafiği.
- **Günlük Telegram özeti:** Telegram penceresinde seçtiğiniz saatte günde bir kez tek mesaj: son 24 saatin uyarıları, sistemdeki değişiklikler,
  CPU/bellek, dolmak üzere olan diskler ve en çok veri kullanan programlar. Varsayılan kapalı.
- **PIN ile panel kilidi:** isteğe bağlı. Açıldığında panel, veriler ve eylemler PIN girilmeden kullanılamaz; denetim Gözcü'nün kendisinde yapıldığı için
  tarayıcının geliştirici araçlarıyla atlatılamaz. Belirlenen süre işlem yapılmazsa panel kendiliğinden kilitlenir, yanlış denemelerde bekleme süresi artar.
  Unutulan PIN yönetici komut satırından `Gozcu.exe --reset-pin` ile kaldırılır.
- **Sistem tepsisi simgesi:** sol tık paneli açar, üzerine gelince aktif uyarı sayısı görünür, sağ tık menüsünden Gözcü kapatılabilir.
- **Kalıcılık izleme:** yeni bir başlangıç öğesi, zamanlanmış görev ya da servis eklendiğinde veya komutu değiştiğinde kendiliğinden uyarı verir;
  Gözcü kapalıyken yapılan değişiklikler bir sonraki açılışta bildirilir. Güncellemeler (yalnızca sürüm numarası değişenler) ve tek seferlik kurulum kayıtları uyarı üretmez.
- **Alan adı engelleme:** Güvenlik Duvarı sekmesinden ya da DNS sorguları tablosundaki *Engelle* düğmesiyle bir alan adı hosts dosyası üzerinden engellenir
  ve tek tıkla kaldırılır. Her değişiklikten önce dosyanın yedeği alınır.
- **hosts dosyası denetimi:** dosyadaki kayıtlar listelenir; başka adrese yönlendiren ya da güvenlik sitelerini kesen satırlar işaretlenir ve silinmeden
  devre dışı bırakılabilir. Dosyaya Gözcü dışında kayıt eklenirse uyarı verilir.

### Düzeltmeler

- Sayfa yenilenirken yarıda kesilen istekler sunucu günlüğüne hata olarak yazılıyordu.
- Güvenlik Kontrolü, hosts dosyasındaki her bilinmeyen kaydı şüpheli sayıyordu; artık yerel ağ, Tailscale ve engelleme satırları ayırt ediliyor.

### Notlar

- v0.5.0 kullanıyorsanız panelin sol altındaki *güncelleme var mı?* → *indir ve kur* ile güncelleyebilirsiniz; daha eski sürümlerde
  `Gozcu.exe` dosyasını bir kez elle değiştirmeniz gerekir.
- Yeni izleyicilerin çoğu ilk açılışta mevcut durumu referans olarak sessizce kaydeder (başlangıç öğeleri, kök sertifikalar, klavyeler,
  ağdaki cihazlar); uyarılar bundan sonraki değişiklikler içindir.
- Oturum açma denemeleri, alan adı engelleme ve “yeniden başlatınca sil” yönetici yetkisi ister.
- İnternete yalnızca sizin başlattığınız işler çıkar: Telegram, güncelleme denetimi, IP veritabanı / üretici listesi indirme ve adres incelemedeki
  çevrimiçi sorgular.

## v0.5.0

### Yeni

- **Uzun süreli kaynak geçmişi:** Genel Bakış'taki CPU / bellek / ağ grafikleri canlı görünümün yanında **1 saat / 24 saat / 7 gün** gösterir.
  Dakikalık ortalamalar 7 gün saklanır ve Gözcü yeniden başlasa da kaybolmaz; CPU için dakikadaki en yüksek değer ayrıca çizilir.
- **Ayarlar penceresi** (sol alttaki ⚙): CPU, bellek, disk ve sıcaklık uyarı eşikleri ile eşiğin üzerinde kalma süresi panelden değiştirilebilir.
- **Sürüm gösterimi ve güncelleme** (yalnızca `Gozcu.exe`): sol altta kurulu sürüm görünür. *güncelleme var mı?* bağlantısı GitHub'daki sürümlere bakar;
  isteğe bağlı günlük denetim Ayarlar'dan açılır (varsayılan kapalı). Yeni sürüm varsa **indir ve kur** ile yeni `Gozcu.exe` indirilir, sürümdeki SHA-256
  özetiyle doğrulanır, çalışan dosyanın yerine konur ve Gözcü aynı portta yeniden başlar. Onayınız olmadan hiçbir şey indirilmez.
- **IP veritabanını panelden indir** (Ağ sekmesi): DB-IP Lite ülke / kuruluş dosyalarının en yenisi tek tıkla indirilir ve yeniden başlatmadan yüklenir.

### Düzeltmeler

- Kodlanmış PowerShell komutu uyarısı en yaygın biçimi (`powershell -enc …`) ve `/enc`, `-EncodedC…` gibi kısaltmaları kaçırıyordu.
- Günlerce açık kalan Gözcü'de ters DNS önbelleği ve uyarı kayıtları sınırsız büyüyordu; artık sınırlı. Sonuçsuz kalan ters DNS aramaları yeniden denenir.
- Olay kimlikleri birden çok iş parçacığından aynı anda üretildiğinde çakışabiliyordu.

### Geliştirme

- Otomatik testler (`tests/`) ve her gönderimde çalışan GitHub Actions iş akışı eklendi.

### Notlar

- Bu sürüme önceki bir sürümden geçerken `Gozcu.exe` dosyasını bir kez elle değiştirmeniz gerekir; panelden güncelleme bu sürümden sonra kullanılabilir.
- `Gozcu.exe` dijital olarak imzalı değildir. Güncellemedeki özet denetimi indirmenin bozulmadığını gösterir, yayımcıyı kanıtlamaz.
