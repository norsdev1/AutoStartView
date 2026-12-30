# AutoStartView

[English](README.md) · **Türkçe**

AutoStartView, Windows'un kendiliğinden başlattığı her şeyi gösterir: başlangıç programları, zamanlanmış görevler, hizmetler, sürücüler ve daha az bilinen birçok yer. Her kaydın dosyasını ve dijital imzasını kontrol eder, yakından bakılması gerekenlerin nedenini yazar. **Silinmiş** ama iz bırakmış kayıtları da gösterir. Genel bir Windows aracıdır, FiveM ve diğer oyunlarda manuel PC kontrolü için de kullanılabilir.

made by Nors

## Kullanım
`build\AutoStartView.exe`'yi çalıştır. Windows yönetici izni ister, çünkü bazı yerler ancak onunla okunur. Windows 10 veya 11 (64 bit) yeterli, başka bir şey gerekmez. Hiçbir kaydı değiştirmez, kapatmaz veya silmez. (**Open in registry editor** sadece kayıt defterine hangi anahtarı açacağını söyler.)

## Nereleri okur
| Grup | Yerler |
|---|---|
| Logon | Run ve RunOnce anahtarları, başlangıç klasörleri, mağaza uygulamaları, Active Setup, ilke ve oturum açma scriptleri, ekran koruyucu |
| Scheduled tasks | Görev Zamanlayıcı'dan gizlenmiş olanlar dahil bütün görevler |
| Services, Drivers | Hepsi, svchost hizmetlerinin DLL'iyle birlikte |
| Explorer | Simge katmanları, sağ tık menüleri, özellik sayfaları, protokol işleyicileri, tarayıcı yardımcıları |
| Winlogon | Userinit, Shell, kimlik bilgisi sağlayıcıları, ilke uzantıları |
| Hijacks | Başka programlara takılan debugger'lar (IFEO), kapanış izleyicileri, cmd AutoRun, dosya türleri, PowerShell profilleri |
| COM | Her kullanıcının COM sınıfları ve PC'nin kullanıcı klasöründen dosya yükleyen sınıfları |
| Diğerleri | AppInit, Boot execute, Known DLLs, LSA, yazıcı monitörleri, Winsock, ağ (sağlayıcılar, netsh yardımcıları, saat sağlayıcıları), WMI olayları, Office eklentileri, codec'ler |

`rundll32`, `cmd /c`, `powershell -File` veya `wscript` gibi komutlarda gerçekte çalışan dosyayı bulup onu kontrol eder. Sadece adı bir Windows programına benzeyen programın kendisine bakar. Oturumu açık olmayan kullanıcılar en alttaki satırda yazar; onların sadece başlangıç klasörü okunabilir.

## Filtreler
Açık olan filtreler birlikte çalışır.

| Filtre | Ne gösterir |
|---|---|
| Hide Microsoft | Başta açıktır. Gerçekten Microsoft imzalı dosyaları gizler; ek kod çalıştıranlar, başka dosya açanlar veya bakılması gerekenler listede kalır |
| Suspicious | Yakından bakılması gereken kayıtlar; adları turuncudur, nedeni detaylarda yazar |
| Unsigned | Geçerli dijital imzası olmayan dosyalar |
| On disk / Not on disk | Dosya hâlâ yerinde mi? |
| Disabled | Kapatılmış kayıtlar |
| Removed | Silinmiş ama iz bırakmış kayıtlar: Görev Yöneticisi'nin hâlâ bildiği başlangıç programları, olay günlüğündeki hizmet ve sürücüler, silinmiş görevler |
| Since logon | Son oturum açılışından beri eklenen veya değişen kayıtlar |

Arama kutusu adlarda, türlerde, gruplarda, yollarda, komutlarda, imzalayanlarda, kullanıcılarda ve detaylarda arar: `driver`, `scheduled tasks` veya `com class` yazınca tek tür görünür.

**Changed**, kayıt anahtarının veya dosyanın saatidir. Aynı anahtardaki kayıtlar aynı saati gösterir.

## Autostart Bypass
**Autostart Bypass** butonu gizli görevleri, silinmiş kayıtları, kayıt silen komutları (PowerShell geçmişi ve Çalıştır penceresi), temizlenmiş olay günlüklerini, kapatılmış sürücü imza kontrolünü ve durdurulmuş Görev Zamanlayıcı ile Olay Günlüğü hizmetlerini arar. Silinmiş hizmet ve sürücülerde yazan saat kurulma saatidir; anti-cheat'ler sürücülerini kendileri kurup siler. FAIL açık bir işarettir, WARN "yakından bak" demektir. Normal programlar da bunların bazılarına yol açar, bu yüzden hiçbiri tek başına kanıt değildir.

## Kontroller
- Sağ tık ile detayları göster, kopyala, dosyanın klasörünü, kayıt anahtarını veya özelliklerini aç. **View on VirusTotal** dosyanın SHA256 sayfasını açar; dosya yüklenmez.
- Sıralamak için sütun başlığına tıkla. Genişlik için iki başlığın arasındaki çizgiyi sürükle.
- Tuşlar: F5 yenile · Ctrl+F ara · Ctrl+C seçili kaydı kopyala · Enter detaylar · oklar, PgUp, PgDn, Home, End gezinme · Esc kapat.

Program beklenmedik şekilde kapanırsa exe'nin yanına `AutoStartView-error.txt` yazar.

## Derleme
Hiçbir üçüncü parti kütüphane kullanmaz, sadece Windows'un kendisini kullanır. MinGW-w64 ile `build.bat` (Windows) veya `./build_mingw.sh` (Linux) çalıştır. `src/core` Windows gerektirmeyen kısımdır ve `tests/selftest.cpp` ile test edilir; `src/win` PC'yi okur ve pencereyi çizer.
