# nmapi

**Windows için Rust + egui ile yazılmış, bağımlılıksız ağ ve port tarayıcı.**

`nmapi` hedefleri çözer, TCP connect ve UDP sonda taraması yapar, açık portları servis / banner / TLS
bilgisiyle zenginleştirir, sonuçları canlı gösterir ve Nmap'e benzeyen JSON, XML, CSV veya metin
raporlarına aktarır. Aynı motor hem masaüstü arayüzünü hem de `nmapi-cli` uçbirim istemcisini besler.

<p align="center">
  <a href="images/nmapi-tanitim.gif"><img src="images/nmapi-tanitim.gif" alt="nmapi tanıtım videosu" width="860"></a>
  <br><sub><i>nmapi tanıtım videosu</i></sub>
</p>

> **Yetkili kullanım:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri tarayın.
> İzinsiz port taraması birçok ülkede suçtur.

---

## İçindekiler

- [Ekran görüntüleri](#ekran-görüntüleri)
- [Öne çıkanlar](#öne-çıkanlar)
- [Kurulum](#kurulum)
- [Kullanım](#kullanım)
- [Komut satırı](#komut-satırı)
- [Dışa aktarma](#dışa-aktarma)
- [Ayarlar ve geçmiş](#ayarlar-ve-geçmiş)
- [Mimari](#mimari)
- [Testler](#testler)
- [Nmap ile karşılaştırma](#nmap-ile-karşılaştırma)
- [Lisans](#lisans)

---

## Ekran görüntüleri

<a href="images/atlas-9.png"><img src="images/atlas-9.png" alt="nmapi arayüz atlası — 9 kare" width="900"></a>

<sub><i>Arayüz atlası — büyütmek için tıklayın. Her kare tek tek de açılabilir.</i></sub>

| # | Kare | Ne gösteriyor |
|:--:|---|---|
| [01](images/atlas-9.png) | [Karşılama](images/screenshots/gui-01-welcome.png) | Hızlı başlangıç kartları ve son taramalar |
| [02](images/atlas-9.png) | [Canlı sonuçlar](images/screenshots/gui-02-results.png) | Port tablosu: açık · kapalı · filtreli, ilerleme ve port haritası |
| [03](images/atlas-9.png) | [Seçili port](images/screenshots/gui-02b-selected.png) | Seçili satırın ayrıntı paneli: servis, banner, TLS |
| [04](images/atlas-9.png) | [Hostlar](images/screenshots/gui-03-hosts.png) | Keşfedilen makineler ve durumları |
| [05](images/atlas-9.png) | [1920×1080](images/screenshots/gui-05-1920x1080.png) | Tam ekran yerleşim |
| [06](images/atlas-9.png) | [900 px](images/screenshots/gui-06-900px.png) | Dar pencerede yerleşim |
| [07](images/atlas-9.png) | [1280×800](images/screenshots/gui-07-1280x800.png) | Dengeli görünüm |
| [08](images/atlas-9.png) | [English](images/screenshots/gui-08-english.png) | İngilizce arayüz |
| [09](images/atlas-9.png) | [Hata durumu](images/screenshots/gui-09-error.png) | Geçersiz hedef için hata mesajı |

---

## Öne çıkanlar

**Tarama**

- **Hedef sözdizimi:** tek IP, IPv4 aralığı (`10.0.0.1-20`), CIDR (`192.168.1.0/24`), virgül veya
  boşlukla ayrılmış listeler, DNS adları. Bir ifade en fazla 65.536 adrese açılabilir.
- **Port sözdizimi:** `22,80`, `1-1024`, `http`, `https`, `top100`, `top1000`. Protokol öneki
  kullanılabilir: `T:80 U:53`. Öneksiz belirteç seçili tüm protokollere uygulanır; önekli belirteç
  o protokol kapalı olduğunda hata verir. Tek tarama en fazla 500.000 proba açılabilir.
- **TCP connect taraması:** `tokio` görev havuzu, 1–4096 arası kullanıcı seçimi, iptal bayrağıyla
  anında durma.
- **UDP sonda taraması:** DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, SSDP, STUN, SIP, mDNS ve
  memcached için yanıt üreten sonda yükleri; yanıtsız kalan port dürüstçe `open|filtered` olarak raporlanır.
- **SYN (yarım açık) taraması:** Npcap üzerinden gerçek Ethernet + IPv4 + TCP çerçevesi gönderilir.
  SYN/ACK `open`, RST `closed`, yanıt yoksa `filtered`. Npcap kurulu değilse sebep açıkça söylenir.
- **Servis tespiti:** yerleşik port tablosu (IANA tarzı), pasif banner okuma, HTTP ve TLS
  probları; ürün, sürüm ve ek bilgi çıkarımı.
- **Host keşfi:** yaygın TCP portlarına bağlanarak hostun ayakta olup olmadığı belirlenir.
- **Ters DNS:** Windows `getnameinfo` ile PTR sorgusu, 1024 hedeflik açık bir üst sınıfla.
- **OS tahmini:** sistem `ping` yanıtının TTL değerinden başlangıç TTL ailesi çıkarılır
  (≤64 Linux/Unix, ≤128 Windows, ≤255 ağ cihazı).
- **Betikler:** `http-title`, `http-headers`, `http-robots`, `banner`. Yalnız `GET` kullanır,
  açık TCP portlarında ayrı kısa ömürlü bağlantı açar, hata olsa bile taramayı durdurmaz.

**Arayüz**

- Koyu ve açık tema; `beau` teması üzerine ince ayarlı yerel `DesignTokens` tablosu.
- Üst çubuk: marka, sekmeler, komut paleti, tema ve dil anahtarı, canlı ilerleme.
- Sol panel: hedefler, port profili, protokol, tespit seçenekleri, betikler, performans.
- Başlangıç ekranı: dört hızlı başlangıç kartı ve son üç tarama.
- **Portlar / Hostlar / Uyarılar** sekmeleri, sanallaştırılmış sonuç tablosu, canlı arama,
  logaritmik port haritası ve seçili port için ayrıntı paneli.
- Türkçe / İngilizce arayüz; seçim ayarlarda saklanır.
- Tek bir birincil eylem: **Taramayı Başlat / Durdur**.

**Mühendislik**

- Saf Rust; sistem bağımlılığı yok. Npcap isteğe bağlı, yalnız SYN taraması için.
- Ayarlar sürümlü yazılır, doğrulanır, atomik olarak kaydedilir; bozuk dosya karantinaya alınır.
- Geçmiş taramalar JSON olarak saklanır, aralarında fark (diff) alınabilir.
- Motor olayları `mpsc` kanalıyla arayüze taşınır; arayüz hiçbir kilit veya ağ işlemi yapmaz.

---

## Kurulum

Gerekenler:

- Windows 10/11
- Rust stable (geliştirme ortamı: 1.99) ve MSVC araç zinciri
- İsteğe bağlı: [Npcap](https://npcap.com/) — yalnız `--syn` / SYN taraması için

```powershell
git clone https://github.com/Memati8383/nmapi.git
cd nmapi
cargo build --release
.\target\release\nmapi.exe
```

Kaynak ağacından doğrudan çalıştırmak için `cargo run --release` yeterlidir. Release derlemesi
`windows_subsystem = "windows"` ile başlatılır, konsol penceresi açılmaz.

Sürüm çıktıları [Releases](https://github.com/Memati8383/nmapi/releases) sayfasında hazır
`nmapi.exe` ve `nmapi-cli.exe` olarak bulunur.

---

## Kullanım

1. **Hedefler**: `127.0.0.1`, `192.168.1.0/24`, `10.0.0.1-20`, `example.com`.
2. **Portlar**: hazır profillerden birini seçin ya da kendi ifadenizi yazın (ör. `22,80,443,8000-8100`).
3. **Hız ve zaman aşımı**: zaman aşımı 50–60000 ms, eşzamanlılık 1–4096 iş.
4. **Taramayı Başlat** veya `F5`.
5. Sonuçlar açıldıkça tabloda belirir; satıra tıklayınca sağdaki ayrıntı paneli açılır.
6. **Dosya → Dışa aktar** ile raporu kaydedin, **Dosya → Sonuçları temizle** ile çalışma alanını sıfırlayın.

| Kısayol | İşlev |
|---|---|
| `F5` | Taramayı başlat / durdur |
| `Ctrl+K` | Komut paleti |
| `Ctrl+B` | Sol paneli göster / gizle |
| `Ctrl+F` | Arama alanına odaklan |
| `Ctrl+H` | Geçmiş paneli |
| `F1` | Kısayol listesi |
| `Esc` | Açık pencereyi / ayrıntı panelini kapat |

Sonuç satırına sağ tık: `host:port` kopyala, adresi kopyala, portu aramaya yaz.

### Port profilleri

| Profil | İçerik |
|---|---|
| Hızlı · top100 | `top100` |
| Yaygın · 1-1024 | `1-1024` |
| Tam · 1-65535 | `1-65535` |
| Web | `80,443,8080,8443` |
| Veritabanı & uzak erişim | `1433,1521,3306,3389,5432,6379,27017` |
| Özel | Elle yazılan ifade |

### Zamanlama profilleri

| Profil | Zaman aşımı | Eşzamanlılık |
|---|---|---|
| Sessiz | 1500 ms | 50 |
| Dengeli | 800 ms | 200 |
| Agresif | 300 ms | 1000 |

### Doğruluk notları

- TCP connect taraması hedefte tam bağlantı açar; hedef sistemde bağlantı kaydı bırakır.
- UDP taramasında yanıt gelmemesi portun kapalı olduğunu kanıtlamaz — sonuç `filtered` /
  `open|filtered` olarak raporlanır.
- Servis ve OS tespiti sezgiseldir. Kritik karardan önce sonucu hedefte doğrulayın.
- Ters DNS 1024 hedefle sınırlıdır; aşan kısmın çözümü atlanır ve uyarı üretilir.

---

## Komut satırı

`nmapi-cli` arayüzsüz çalışır, aynı tarama motorunu kullanır ve betiklere uygundur.

```bash
nmapi-cli --targets 192.168.1.0/24 --ports top100 --udp --format json -o scan.json
nmapi-cli -t 10.0.0.0/24 -p 22,80,443 --syn --os --format csv -o -
```

| Bayrak | Anlamı |
|---|---|
| `-t, --targets <liste>` | IP, CIDR, aralık, hostname |
| `-p, --ports <ifade>` | `22,80,443`, `1-1024`, `top100`, `T:80 U:53` |
| `--tcp` / `--no-tcp` / `--udp` | protokol seçimi (TCP varsayılan açık) |
| `--timeout <ms>` | bağlantı zaman aşımı, 50–60000 (varsayılan 800) |
| `--concurrency <n>` | eşzamanlı prob sayısı, 1–4096 (varsayılan 200) |
| `--no-service` / `--no-dns` | banner tespitini / ters DNS'i kapat |
| `--host-discovery` | yaygın portlarla host keşfi |
| `--script <liste>` | `all` veya `http-title,http-headers,...` |
| `--os` | TTL tabanlı OS tahmini |
| `--syn` | SYN taraması (yönetici gerekir) |
| `-f, --format <f>` | `text`, `json`, `csv`, `xml` |
| `-o, --output <dosya>` | dosya ya da `-` (stdout) |
| `-q, --quiet` | ilerleme satırlarını kapat |

Çıkış kodları: `0` tarama tamamlandı, `1` hatalı argüman, `2` tarama başarısız.

---

## Dışa aktarma

| Biçim | Kullanım |
|---|---|
| `text` | Okunabilir, Nmap çıktısına benzeyen rapor |
| `json` | Tüm raporun serde yapısı |
| `csv` | Tablo araçları için (formül enjeksiyonuna karşı kaçışlı) |
| `xml` | Nmap `nmaprun` yapısına benzer XML |

Kaydetme penceresi Win32 ortak diyalogu ile yereldir; ek çalışma zamanı bağımlılığı yoktur.

---

## Ayarlar ve geçmiş

| Ne | Nerede |
|---|---|
| Ayarlar | `%APPDATA%\nmapi\settings.json` |
| Geçmiş taramalar | `%APPDATA%\nmapi\scans\` (son 30 rapor) |

Ayarlar sürüm alanıyla yazılır. Dosya bozuksa `.corrupt` uzantısıyla saklanır ve varsayılanlara
dönülür. Yazma işlemi geçici dosya + yeniden adlandırma ile atomiktir.

---

## Mimari

```
src/
├── main.rs           eframe girişi, panel sırası, olay döngüsü
├── app_state.rs      uygulama durumu, olay uygulama, filtre, komut dağıtımı
├── theme.rs          DesignTokens ve iki kutuplu palet
├── ui_top.rs         üst çubuk, ilerleme, hata bandı
├── ui_sidebar.rs     tarama ayarları paneli
├── ui_workspace.rs   KPI'lar, port haritası, sonuç / host / uyarı tabloları
├── ui_inspector.rs   seçili port ayrıntısı
├── ui_modals.rs      komut paleti, kısayollar, hakkında penceresi
├── ui_history.rs     geçmiş ve karşılaştırma penceresi
├── ui_kit.rs         widget yardımcıları
├── bin/nmapi_cli.rs  uçbirim istemcisi
├── lib.rs            kütüphane kökü
├── types.rs          veri modeli ve ScanEvent
├── input.rs          hedef ayrıştırma, DNS çözümleme
├── ports.rs          port ifadesi dilbilgisi
├── services.rs       port → servis tablosu, banner sezgileri
├── probe.rs          TCP/UDP probları, banner / HTTP / TLS tespiti
├── scanner.rs        eşzamanlı motor, iptal, rapor üretimi
├── synscan.rs        SYN taraması (Npcap cephesi)
├── npcap.rs          wpcap.dll dinamik yükleme, çerçeve gönderimi
├── reverse.rs        PTR çözümleme (getnameinfo)
├── os_fingerprint.rs TTL tabanlı OS tahmini
├── scripts.rs        betik motoru
├── export.rs         text / json / csv / xml
├── history.rs        geçmiş kayıtları ve diff
├── settings.rs       sürümlü, doğrulanan ayarlar
└── file_dialog.rs    Win32 aç / kaydet diyalogları
```

Tasarım ilkeleri:

- Arayüz **saf görünüm** katmanıdır. Tarama motoru `nmapi` kütüphanesinde durur, arayüz yalnız
  olay okur ve komut gönderir.
- Motor olayları `std::sync::mpsc` kanalıyla sınırlı biçimde taşınır. Arayüz kilitlenmez.
- Tarama görevi `tokio::task::JoinSet` üzerinde koşar; uçuşta kalan prob sayısı verilen
  eşzamanlılık değerini aşmaz. İptal `AtomicBool` ile bayrak üzerinden yapılır.
- Arayüzde piksel değeri sabit yazılmaz; tüm ölçüler `theme.rs` içindeki `DesignTokens`
  tablosundan gelir.
- Dışa aktarma, arayüz akışından bağımsız `ExportFormat::render` API'si sunar.

---

## Testler

```powershell
cargo test
```

- Birim testleri: hedef ve port ayrıştırma, protokol önekleri, servis tablosu, ayar gidiş-dönüşü,
  dışa aktarma biçimleri, doğrulama, iptal raporu, TCP paket sağlaması.
- `tests/scan_localhost.rs`: gerçek bir TCP dinleyicisini tarar, `open` bulur ve `Finished`
  olayının yayımlandığını doğrular.
- `tests/real_e2e.rs`: gerçek TCP + UDP soketleriyle uçtan uca tarama ve dört dışa aktarma biçimi.
- `tests/scripts_os_e2e.rs`: betik motoru ve OS tahmini uçtan uca.

---

## Nmap ile karşılaştırma

| Yetenek | nmapi | Nmap |
|---|---|---|
| TCP connect taraması | evet | evet |
| SYN (yarım açık) taraması | evet (Npcap + yönetici) | evet (Npcap / root) |
| UDP sonda taraması | evet (12 servis sondası) | evet (kapsamlı) |
| Servis / sürüm tespiti | evet (port tablosu + banner + TLS) | evet (probe veritabanı) |
| Ters DNS | evet | evet |
| OS tahmini | evet (TTL) | evet (parmak izi veritabanı) |
| Betik motoru | sınırlı, 4 betik | NSE, yüzlerce betik |
| Canlı sonuç | evet | evet |
| Nmap'e benzer XML | evet | evet (tam şema) |

nmapi, Windows'ta kurulumu kolay modern bir GUI deneyimi hedefler. Fark bilinçlidir: geniş
parmak izi veritabanı ve NSE ölçeğinde bir betik motoru kapsam dışıdır.

---

## Lisans

[MIT](LICENSE) © 2026 Memati8383
