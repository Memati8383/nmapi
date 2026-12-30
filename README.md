# nmapi

**Windows için Rust + egui ile yazılmış, bağımlılıksız ağ ve port tarayıcı.**

`nmapi` hedefleri çözer, TCP connect ve UDP sonda taraması yapar, açık portları servis / banner / TLS
bilgisiyle zenginleştirir, sonuçları canlı gösterir ve Nmap'e benzeyen JSON, XML, CSV veya metin
raporlarına aktarır. Aynı motor hem masaüstü arayüzünü hem de `nmapi-cli` uçbirim istemcisini besler.

<p align="center">
  <a href="images/nmapi-tanitim.gif"><img src="images/nmapi-tanitim.gif" alt="nmapi tanıtım videosu" width="860"></a>
  <br><sub><i>nmapi tanıtım videosu</i></sub>
</p>

> [!CAUTION]
> **Yetkili kullanım:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri tarayın.
> İzinsiz port taraması birçok ülkede suçtur.

---

## Ekran görüntüleri

<a href="images/atlas-9.png"><img src="images/atlas-9.png" alt="nmapi arayüz atlası — 9 kare" width="900"></a>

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

> [!IMPORTANT]
> SYN (yarım açık) taraması **Npcap** ve **yönetici yetkisi** ister. Npcap kurulu değilse nmapi
> bunu sessizce atlamaz, nedenini ekranda söyler; TCP/UDP taramaları Npcap olmadan da çalışır.

> [!TIP]
> Derlemek istemiyorsan: [Releases](https://github.com/Memati8383/nmapi/releases) sayfasında hazır
> `nmapi.exe` ve `nmapi-cli.exe` çıktıları var — indirip çift tıkla, kurulum gerekmez.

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

> [!TIP]
> `F5` taramayı başlatır/durdurur, `Ctrl+K` komut paletini açar. Uzun taramada sol paneli
> `Ctrl+B` ile kapatıp tabloya tüm genişliği bırakabilirsin.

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

> [!WARNING]
> "Agresif" profil 1000 eşzamanlı iş açar. Yavaş bağlantılarda veya yoğun hedeflerde zaman aşımı
> dolayısıyla açık port `filtered` görünebilir — kritik taramada "Dengeli"ye dön.

### Doğruluk notları

> [!NOTE]
> Tarama sonuçları bir kanıt değil, bir *göstergedir*. `open|filtered` bir portun kapalı mı,
> gizli mi olduğunu tek başına söylemez.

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

> [!IMPORTANT]
> `--syn` yönetici yetkisi ve Npcap ister. Betiklerde çıkış kodunu kontrol et: `2` bir tarama
> hatasıdır, `0` değil.

---

## Dışa aktarma

| Biçim | Kullanım |
|---|---|
| `text` | Okunabilir, Nmap çıktısına benzeyen rapor |
| `json` | Tüm raporun serde yapısı |
| `csv` | Tablo araçları için (formül enjeksiyonuna karşı kaçışlı) |
| `xml` | Nmap `nmaprun` yapısına benzer XML |

Kaydetme penceresi Win32 ortak diyalogu ile yereldir; ek çalışma zamanı bağımlılığı yoktur.

> [!NOTE]
> CSV hücreleri Excel'de formül olarak yorumlanmasın diye kaçışlanır. JSON ve XML'in şeması
> Nmap'e yakındır; `jq` ile doğrudan işleyebilirsin.

---

## Ayarlar ve geçmiş

| Ne | Nerede |
|---|---|
| Ayarlar | `%APPDATA%\nmapi\settings.json` |
| Geçmiş taramalar | `%APPDATA%\nmapi\scans\` (son 30 rapor) |

Ayarlar sürüm alanıyla yazılır. Dosya bozuksa `.corrupt` uzantısıyla saklanır ve varsayılanlara
dönülür. Yazma işlemi geçici dosya + yeniden adlandırma ile atomiktir.

> [!WARNING]
> `%APPDATA%` + `\nmapi\scans\` son 30 raporu tutar; daha eski taramalar otomatik silinir. Kalıcı
> saklamak istediğin raporu "Dışa aktar" ile ayrı bir dosyaya yaz.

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

### Diyagramlar

#### Katmanlar

```mermaid
flowchart TB
    subgraph UI["Arayüz — eframe / egui"]
        direction LR
        UI1["ui_top · ui_sidebar · ui_workspace<br/>ui_inspector · ui_modals · ui_history"]
        UI2["ui_kit · theme (DesignTokens)"]
    end
    APP["app_state<br/>durum · filtre · komut dağıtımı"]
    subgraph CORE["nmapi kütüphanesi"]
        direction LR
        C1["scanner"]
        C2["probe · services · scripts"]
        C3["synscan · npcap"]
        C4["input · ports"]
        C5["export · history · settings"]
    end
    subgraph OS["İşletim sistemi ve ağ"]
        O1["TCP · UDP soketleri"]
        O2["Npcap · wpcap.dll"]
        O3["DNS · getnameinfo"]
        O4["Disk: ayarlar · geçmiş · raporlar"]
    end

    UI --> APP
    APP --> CORE
    CORE --> OS
```

#### Tarama akışı

```mermaid
flowchart TD
    A["ScanConfig"] --> B{"validate()"}
    B -- "hata" --> X["ScanEvent::Failed"]
    B --> C["resolve_targets()"]
    C --> D{"en az bir hedef?"}
    D -- "hayır" --> X
    D --> E["ters DNS · 64'lük pencere"]
    E --> F["host discovery · 64'lük pencere"]
    F --> G{"host × port > MAX_JOBS?"}
    G -- "evet" --> X
    G -- "hayır" --> H{"SYN açık mı?"}
    H -- "evet" --> I["SYN taraması · 1–16 blocking iş"]
    H -- "hayır" --> J
    I --> J["TCP + UDP prob havuzu<br/>JoinSet · eşzamanlılık N"]
    J --> K["servis tespiti · betikler"]
    K --> L["OS tahmini · 32'lik pencere"]
    L --> M["ScanReport"]
    M --> N["ScanEvent::Finished"]
```

#### Olay akışı

```mermaid
sequenceDiagram
    participant UI as Arayüz (app_state)
    participant E as Motor görevi (tokio)
    participant CH as mpsc kanalı
    participant N as Notifier

    UI->>E: run_scan(config, tx, notify, cancel)
    loop her aşama ve prob sonucu
        E->>CH: Phase · Host · Open · Progress · Warning
        E->>N: notify
        N-->>UI: bağlamı uyandır
        UI->>CH: try_recv() · olayı uygula
    end
    E->>CH: Finished { report }
    UI->>UI: tabloyu doldur · raporu geçmişe yaz

    Note over UI,E: İptal: cancel = AtomicBool · yeni prob doğurulmaz, kuyruktakiler abort edilir
    Note over CH: Progress 50 ms'de bir gönderilir · UI kanalı taşmaz
```

#### Modül bağımlılıkları

```mermaid
flowchart LR
    MAIN["main.rs"] --> APP["app_state"]
    APP --> SCAN["scanner"]
    APP --> EXP["export"]
    APP --> HIS["history"]
    APP --> SET["settings"]
    APP --> SCRIPT["scripts"]
    CLI["bin/nmapi_cli"] --> SCAN
    CLI --> EXP
    SCAN --> INP["input"]
    SCAN --> PORTS["ports"]
    SCAN --> PROBE["probe"]
    SCAN --> SYN["synscan"]
    SCAN --> REV["reverse"]
    SCAN --> OSF["os_fingerprint"]
    SCAN --> SCRIPT
    PROBE --> SRV["services"]
    SYN --> NPCAP["npcap"]
    PORTS --> SRV
    PROBE --> TYPES["types"]
```

#### Veri modeli

```mermaid
classDiagram
    class ScanReport {
      +String tool
      +String version
      +u64 started_unix
      +u64 duration_ms
      +String targets
      +String ports
      +bool cancelled
    }
    class PortResult {
      +IpAddr host
      +u16 port
      +Protocol protocol
      +PortState state
      +String reason
      +Option banner
      +Option latency_ms
    }
    class HostSummary {
      +IpAddr host
      +HostStatus status
      +Option os_guess
      +usize open_ports
      +usize probed_ports
    }
    class ServiceInfo {
      +Option name
      +Option product
      +Option version
      +Option extrainfo
      +Option tunnel
      +Vec cpe
      +ServiceSource source
    }
    class ScriptFinding {
      +String script
      +String output
    }
    class ScanEvent {
      <<enum>>
      Phase
      Host
      Open
      Progress
      Warning
      Finished
      Failed
    }

    ScanReport "1" *-- "0..*" PortResult
    ScanReport "1" *-- "0..*" HostSummary
    PortResult "1" --> "0..1" ServiceInfo
    PortResult "1" *-- "0..*" ScriptFinding
    ScanEvent --> PortResult : Open
    ScanEvent --> ScanReport : Finished
```

#### Port durumu nasıl belirlenir

```mermaid
flowchart LR
    subgraph TCP["TCP connect"]
        T1["connect()"] --> T2{"sonuç"}
        T2 -- "başarılı" --> OPEN["open"]
        T2 -- "ECONNREFUSED" --> CLOSED["closed"]
        T2 -- "zaman aşımı" --> FILT["filtered"]
    end
    subgraph SYNP["SYN (Npcap)"]
        S1["SYN gönder"] --> S2{"yanıt"}
        S2 -- "SYN/ACK" --> OPEN
        S2 -- "RST" --> CLOSED
        S2 -- "yanıt yok" --> FILT
    end
    subgraph UDPP["UDP sonda"]
        U1["sonda gönder"] --> U2{"yanıt"}
        U2 -- "veri" --> OPEN
        U2 -- "ICMP port unreachable" --> CLOSED
        U2 -- "yanıt yok" --> OF["open|filtered"]
    end
```

#### Port ifadesi dili

```mermaid
flowchart LR
    IN["22,80,443<br/>8000-8100<br/>http · top100<br/>T:80 U:53"] --> TOK["virgül / boşluk ile ayır"]
    TOK --> PFX{"T: · U: öneki?"}
    PFX -- "var, protokol kapalı" --> ERR["hata"]
    PFX -- "yok" --> KW{"anahtar kelime mi?"}
    KW -- "top100 · top1000" --> PLAIN["shortlist'ten port üret"]
    KW -- "http · https · servis adı" --> SVC["PORT_TABLE'dan çöz"]
    KW -- "sayı" --> RNG{"aralık mı?"}
    RNG -- "evet" --> RANGE["u16 aralığını aç"]
    RNG -- "hayır" --> ONE["tek port"]
    PLAIN --> MERGE["BTreeSet birleştir"]
    SVC --> MERGE
    RANGE --> MERGE
    ONE --> MERGE
    MERGE --> PLAN["PortPlan { tcp, udp }"]
```

---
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
