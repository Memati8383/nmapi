# Katkı rehberi

Teşekkürler. `nmapi` geliştirmeye açıktır; `main` dalı korumalıdır ve değişiklikler yalnızca
pull request ile girer.

## Akış

1. Depoyu çatallayın (fork), kendi dalınızı açın: `git checkout -b fix/port-parser`
2. Değişikliği yapın, yerelde derleyin ve test edin:

   ```powershell
   cargo build
   cargo test
   ```

3. Anlamlı commit mesajlarıyla iletişim kurun (`feat(...)`, `fix(...)`, `docs(...)`, `test(...)`, `refactor(...)`).
4. Pull request açın. Şablonu doldurun; kapatmak istediğiniz konuyu (`Fixes #12`) yazın.

## `main` dalında geçerli kurallar

- Doğrudan push yoktur — yalnızca pull request birleştirilir.
- `build (windows)` işi yeşil olmalıdır (GitHub Actions: derleme + `cargo test`).
- En az bir onay gerekir. Yeni push sonrası eski onaylar düşer.
- İnceleme yorumları çözülmeden birleştirme yapılmaz.
- Kuvvetli push ve dal silme kapalıdır. `main` her zaman `cargo build` eder durumda kalır.

## Kod kuralları

- Arayüz yalnızca çizim yapar; tarama mantığı kütüphanede (`src/lib.rs`) durur.
- `ui_*.rs` içinde piksel değeri sabit yazılmaz; ölçüler `theme.rs` içindeki `DesignTokens` tablosundan gelir.
- İkon olarak emoji kullanılmaz; `beau` ikon kütüphanesi veya SVG.
- Yorumlar İngilizcedir ve "neden"i anlatır; "ne" yaptığını satır satır tekrar etmez.
- Yeni bir bağımlılık eklemeden önce mevcut bağımlılıklarla çözülebilir mi bakın.
- Ağile ilgili her deneme sınırlı süreli ve iptal edilebilir olmalıdır; `unsafe` bloğuna
  `// SAFETY:` notu yazın.

## Hata bildirimi

Sorun şablonunu kullanın; sürüm numarasını, işletim sistemini ve hatanın tam metnini ekleyin.

## Lisans

Katkılarınız [MIT](LICENSE) lisansı altında yayımlanır.
