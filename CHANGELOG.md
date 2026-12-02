# Sürüm notları

Her sürümün başlığı etiket adıyla aynıdır (`## v0.5.0`); GitHub sürüm sayfasındaki notlar bu dosyadaki ilgili bölümden alınır.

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
