//! Minimal UI translation layer (Turkish / English) behind a global switch.
//! Turkish is the source language: every UI literal is written in Turkish and
//! looked up here, so an untranslated literal still renders rather than panics.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Tr,
    En,
}

// 0 = Turkish, 1 = English. A global instead of a parameter because the UI code
// calls `tr()` from every widget; relaxed ordering is enough for a display flag.
static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_language(code: &str) {
    CURRENT.store(if code == "en" { 1 } else { 0 }, Ordering::Relaxed);
}

pub fn language() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Tr
    }
}

/// Translate a Turkish UI string. Unknown strings pass through unchanged, so a
/// missing table entry degrades to Turkish rather than to a blank label.
pub fn tr(tr_text: &str) -> &str {
    if language() == Lang::Tr {
        return tr_text;
    }
    lookup(tr_text).unwrap_or(tr_text)
}

// Keys are the exact Turkish literals from the UI code. Some carry a leading space
// because the caller concatenates them after a number. Order is irrelevant; the
// match is compiled to a jump table on the literal bytes.
fn lookup(s: &str) -> Option<&'static str> {
    let out = match s {
        " iş" => " jobs",
        "127.0.0.1 üzerinde 80, 443, 8080, 8443 portlarını tara" => "scanning 80, 443, 8080, 8443 on 127.0.0.1",
        "127.0.0.1 üzerinde ilk 1024 portu tara" => "scanning the first 1024 ports on 127.0.0.1",
        "Alan Adı" => "Hostname",
        "Ara: port, servis, IP… (Ctrl+F)" => "Search: port, service, IP… (Ctrl+F)",
        "Aramayı temizle" => "Clear search",
        "Ayarları Sıfırla" => "Reset Settings",
        "Ayarları Varsayılana Sıfırla" => "Reset Settings to Defaults",
        "AÇIK PORT" => "OPEN PORT",
        "Açık" => "Light",
        "Açık Port" => "Open Ports",
        "Açık TCP portlarında çalışır; her betik ayrı bağlantı açar." => "Runs on open TCP ports; each script opens its own connection.",
        "Açık Tema" => "Light Theme",
        "Açık Temaya Geç" => "Switch to Light Theme",
        "Açık pencereyi veya detay panelini kapat" => "Close the open window or detail pane",
        "BETİKLER" => "SCRIPTS",
        "Başlat" => "Start",
        "CSV Olarak Dışa Aktar" => "Export as CSV",
        "CSV olarak dışa aktar…" => "Export as CSV…",
        "Dosyadan yükle (.txt)" => "Load from file (.txt)",
        "Dışa Aktar" => "Export",
        "Eşleşen komut bulunamadı." => "No matching command.",
        "Eşzamanlılık" => "Concurrency",
        "GECİKME" => "LATENCY",
        "Görünüm" => "View",
        "HIZLI BAŞLANGIÇ ŞABLONLARI" => "QUICK START TEMPLATES",
        "Hakkında" => "About",
        "Hedef Girişine Odaklan" => "Focus Target Input",
        "Hedefler dosyadan yüklendi" => "Targets loaded from file",
        "Henüz host özeti yok." => "No host summary yet.",
        "Henüz kayıtlı tarama yok. Tamamlanan her tarama burada saklanır." => "No saved scans yet. Every finished scan is stored here.",
        "Host keşfi (ön kontrol)" => "Host discovery (pre-check)",
        "Hız profili" => "Speed profile",
        "Hızlı Tarama: Bu Bilgisayar (127.0.0.1)" => "Quick scan: This Computer (127.0.0.1)",
        "Hızlı Tarama: Web Sunucusu" => "Quick scan: Web Server",
        "Hızlı Tarama: Yerel Ağ (192.168.1.0/24)" => "Quick scan: Local Network (192.168.1.0/24)",
        "IP ADRESİ" => "IP ADDRESS",
        "IP, CIDR, aralık veya alan adı (virgülle ayırın)" => "IP, CIDR, range or hostname (comma separated)",
        "JSON Olarak Dışa Aktar" => "Export as JSON",
        "JSON olarak dışa aktar…" => "Export as JSON…",
        "Kapalı Portları Göster / Gizle" => "Show / Hide Closed Ports",
        "Kapalıları göster" => "Show closed",
        "Karşılaştır" => "Compare",
        "Kayıtlı taramaları yükle veya mevcut raporla karşılaştır" => "Load saved scans or compare them with the current report",
        "Kenar Çubuğunu Gizle" => "Hide Sidebar",
        "Kenar Çubuğunu Göster" => "Show Sidebar",
        "Klavye Kısayolları" => "Keyboard Shortcuts",
        "Klavye kısayollarını göster" => "Show keyboard shortcuts",
        "Komut ara… (örn. tema, dışa aktar, tara)" => "Search commands… (e.g. theme, export, scan)",
        "Komut paletini aç" => "Open command palette",
        "Koyu Temaya Geç" => "Switch to Dark Theme",
        "Metin (.txt) Olarak Dışa Aktar" => "Export as Text (.txt)",
        "Metin (.txt) olarak dışa aktar…" => "Export as Text (.txt)…",
        "Mevcut filtreyle eşleşen sonuç yok." => "No results match the current filter.",
        "Mevcut hedefler ve portlarla taramayı başlat/durdur" => "Start/stop the scan with the current targets and ports",
        "Mevcut raporla farkını göster" => "Show the diff against the current report",
        "Mevcut tarama sonuçlarını sıfırla" => "Reset the current scan results",
        "Paneli Göster" => "Show Panel",
        "Rapor Karşılaştırması" => "Report Comparison",
        "Rust + Tokio + egui ile geliştirilmiş modern TCP/UDP ağ ve port tarayıcı." => "Modern TCP/UDP network and port scanner built with Rust + Tokio + egui.",
        "SERVİS" => "SERVICE",
        "SERVİS BİLGİSİ" => "SERVICE INFO",
        "SYN taraması (yönetici)" => "SYN scan (administrator)",
        "Satır başına bir hedef; # yorum satırı" => "One target per line; # starts a comment",
        "Satırı kopyala (host:port)" => "Copy row (host:port)",
        "Servis & Banner algılama" => "Service & banner detection",
        "Sol Paneli Göster" => "Show Left Panel",
        "Sol ayar panelini aç / kapat" => "Open or close the scan settings sidebar",
        "Sol paneldeki hedef kutusunu aç ve odaklan" => "Open and focus the targets box in the left panel",
        "Soldaki panelden hedefleri ve portları özelleştirin veya aşağıdaki hazır şablonlardan biriyle anında tarama başlatın." => "Customize targets and ports in the left panel, or start an instant scan from a template below.",
        "Son 30 tarama. Yükle: sonuçları incele. Karşılaştır: mevcut raporla farkı gör." => "Last 30 scans. Load: inspect results. Compare: diff against the current report.",
        "Sonuç tablosunda kapalı portların görünürlüğünü değiştir" => "Toggle visibility of closed ports in the results table",
        "Sonuçlarda Ara" => "Search Results",
        "Sonuçlarda arama kutusuna odaklan" => "Focus the results search box",
        "Sonuçları Temizle" => "Clear Results",
        "Süre" => "Duration",
        "Sürüm" => "Version",
        "Sıfırla" => "Reset",
        "Tarama Geçmişi" => "Scan History",
        "Tarama ayarları kenar çubuğunu aç veya kapat" => "Open or close the scan settings sidebar",
        "Tarama devam ediyor, sonuçlar bekleniyor…" => "Scan in progress, waiting for results…",
        "Tarama geçmişi…" => "Scan history…",
        "Tarama raporunu .json dosyasına kaydet" => "Save the scan report as a .json file",
        "Tarama sırasında herhangi bir uyarı oluşmadı." => "No warnings were produced during the scan.",
        "Taramaya başlayın" => "Start scanning",
        "Taramayı Başlat" => "Start Scan",
        "Taramayı Durdur" => "Stop Scan",
        "Taramayı başlat / durdur" => "Start / stop the scan",
        "Temayı değiştir" => "Change theme",
        "Ters DNS çözümleme" => "Reverse DNS lookup",
        "Toplam Sonuç" => "Total Results",
        "Tüm komutlara hızlıca ulaşmak için" => "To reach every command quickly, press",
        "Tüm kısayol tuşlarını görüntüle" => "View all shortcut keys",
        "Tüm tarama seçeneklerini fabrika ayarlarına döndür" => "Restore all scan options to factory defaults",
        "Tünel" => "Tunnel",
        "Uyarı" => "Warning",
        "Uygulama renk temasını değiştir" => "Change the application colour theme",
        "Uygulama sürümü ve bilgileri" => "Application version and information",
        "XML (.xml) Olarak Dışa Aktar" => "Export as XML (.xml)",
        "XML (.xml) olarak dışa aktar…" => "Export as XML (.xml)…",
        "YENİ AÇILAN" => "NEWLY OPENED",
        "Yardım" => "Help",
        "Yerel ağda top100 port taraması başlat" => "Start a top100 port scan on the local network",
        "Yükle" => "Load",
        "Zaman aşımı" => "Timeout",
        // The Turkish shortcut hint wraps its key list; English ends on a full stop.
        "tuşlarına basabilirsiniz." => ".",
        "Çıkış" => "Exit",
        "Ürün" => "Product",
        "İki tarama arasında açık port farkı yok." => "No open-port difference between the two scans.",
        "İnsan tarafından okunabilir rapor oluştur" => "Generate a human-readable report",
        "İpucu:" => "Tip:",
        "Sonuçlar" => "Results",
        "Hostlar" => "Hosts",
        "Uyarılar" => "Warnings",
        "Komutlar" => "Commands",
        "Kapat" => "Close",
        "Hazır" => "Ready",
        "açık port" => "open ports",
        "host" => "hosts",
        "PORT" => "PORT",
        "DURUM" => "STATE",
        "HOST" => "HOST",
        "OS (TTL)" => "OS (TTL)",
        "Kopyala" => "Copy",
        "Temizle" => "Clear",
        "Ek Bilgi" => "Extra",
        "Neden" => "Reason",
        "Kaynak" => "Source",
        "Hedef dosyası: {e}" => "Target file: {e}",
        "HEDEFLER" => "TARGETS",
        "PORTLAR" => "PORTS",
        "PROTOKOL" => "PROTOCOL",
        "PERFORMANS" => "PERFORMANCE",
        "SON TARAMALAR" => "RECENT SCANS",
        "TESPİT" => "DETECTION",
        "DEĞİŞEN" => "CHANGED",
        "Taranıyor…" => "Scanning…",
        "Hedefi yaz, profili seç, tara. Sonuçlar geldikçe burada akar." => "Type a target, pick a profile, scan. Results stream in here.",
        "Başlatılıyor…" => "Starting…",
        "Durduruluyor…" => "Stopping…",
        "İptal edildi" => "Cancelled",
        "Tamamlandı" => "Completed",
        "İptal edildi (geçmiş)" => "Cancelled (history)",
        "Geçmiş tarama" => "History scan",
        "Geçmiş tarama yüklendi" => "History scan loaded",
        "Tarama ayarları varsayılana sıfırlandı" => "Scan settings reset to defaults",
        "Hata" => "Error",
        "Hedefler çözümleniyor…" => "Resolving targets…",
        "Canlı hostlar keşfediliyor…" => "Discovering live hosts…",
        "SYN (yarım açık) tarama…" => "SYN (half-open) scan…",
        "OS tahmini yapılıyor…" => "Detecting OS…",
        "Rapor hazırlanıyor…" => "Preparing report…",
        "Karşılaştırma için önce bir tarama yapın." => "Run a scan first to compare.",
        "Dışa aktarmak için tamamlanmış bir tarama gerekli." => "A finished scan is required to export.",
        "Bu bilgisayar" => "This computer",
        "Yerel ağ" => "Local network",
        "Web sunucusu" => "Web server",
        "Veritabanı & Uzak" => "Database & Remote",
        "127.0.0.1 · ilk 1024 port" => "127.0.0.1 · first 1024 ports",
        "192.168.1.0/24 · top100" => "192.168.1.0/24 · top100",
        "127.0.0.1 · 80, 443, 8080, 8443" => "127.0.0.1 · 80, 443, 8080, 8443",
        "127.0.0.1 · 1433, 3306, 3389, 5432, 6379" => "127.0.0.1 · 1433, 3306, 3389, 5432, 6379",
        "Hızlı · top100" => "Fast · top100",
        "Geniş · top1000" => "Wide · top1000",
        "Yaygın · 1-1024" => "Common · 1-1024",
        "Tam · 1-65535" => "Full · 1-65535",
        "Veritabanı & uzak erişim" => "Database & remote access",
        "Özel" => "Custom",
        "Sessiz" => "Quiet",
        "Dengeli" => "Balanced",
        "Agresif" => "Aggressive",
        "Yavaş, düşük iz — 1500 ms · 50 iş" => "Slow, low profile — 1500 ms · 50 jobs",
        "Varsayılan — 800 ms · 200 iş" => "Default — 800 ms · 200 jobs",
        "Hızlı, yüksek iz — 300 ms · 1000 iş" => "Fast, high profile — 300 ms · 1000 jobs",
        _ => return None,
    };
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    // The switch is process-global: this test restores Turkish before it returns,
    // or every test after it in the same binary would see English.
    #[test]
    fn english_switch_translates_known_strings() {
        set_language("en");
        assert_eq!(tr("Taramayı Başlat"), "Start Scan");
        assert_eq!(tr("no-such-key"), "no-such-key");
        set_language("tr");
        assert_eq!(tr("Taramayı Başlat"), "Taramayı Başlat");
    }
}
