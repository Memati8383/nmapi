//! Best-effort OS guess from the TTL of an ICMP echo reply. Uses the system `ping`
//! binary so it needs no raw sockets or extra dependency, and the guess is a coarse
//! TTL heuristic, not a fingerprint database.

use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsGuess {
    /// TTL actually observed on the wire, already decremented by each hop.
    pub ttl: u8,
    /// Human-facing guess, e.g. "Windows (TTL 128)".
    pub label: String,
}

/// Map an observed TTL to an initial-TTL family and a short label.
pub fn classify_ttl(ttl: u8) -> Option<OsGuess> {
    if ttl == 0 {
        return None;
    }
    // Observed TTL is always <= the sender's initial TTL, so each range ends at the
    // next power-of-two initial value: 64 Unix, 128 Windows, 255 for routers/BSD.
    // A hop-heavy Windows host shows up as the Linux bucket; that is the trade-off.
    let (label, _initial) = if ttl <= 64 {
        ("Linux/Unix", 64)
    } else if ttl <= 128 {
        ("Windows", 128)
    } else {
        ("Ağ cihazı / BSD", 255)
    };
    Some(OsGuess {
        ttl,
        label: format!("{label} (TTL {ttl})"),
    })
}

/// Extract the TTL from `ping` output. The field marker is `TTL=` on Windows and
/// `ttl=` on Linux/macOS, so matching is case-folded; the first hit wins and a
/// reply without the marker yields `None`.
pub fn parse_ttl(output: &str) -> Option<u8> {
    let lower = output.to_ascii_lowercase();
    let idx = lower.find("ttl=")? + 4;
    let digits: String = lower[idx..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u8>().ok()
}

/// Run one ICMP echo via the system ping and classify the reply TTL.
pub async fn guess(host: IpAddr, timeout_ms: u64) -> Option<OsGuess> {
    // Same 200..=5000 clamp as reverse lookup: below that ping never gets to send,
    // above that a scan of a /24 spends minutes waiting for dead hosts.
    let timeout = timeout_ms.clamp(200, 5000);
    // Prefer the absolute path: a shadowing `ping` on PATH would change the output
    // format the parser depends on.
    let ping_bin = if cfg!(windows) {
        let sys = std::path::Path::new(r"C:\Windows\System32\ping.exe");
        if sys.exists() {
            sys.to_string_lossy().to_string()
        } else {
            "ping".to_string()
        }
    } else {
        "ping".to_string()
    };
    let mut cmd = if cfg!(windows) {
        let mut c = tokio::process::Command::new(&ping_bin);
        c.args(["-n", "1", "-w", &timeout.to_string(), &host.to_string()]);
        c
    } else {
        let mut c = tokio::process::Command::new(&ping_bin);
        // Unix `-W` takes seconds, not milliseconds: round up so a short timeout
        // never becomes a zero-wait ping.
        let secs = timeout.div_ceil(1000).max(1);
        c.args(["-c", "1", "-W", &secs.to_string(), &host.to_string()]);
        c
    };
    let fut = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output();
    // The extra 1500 ms covers spawning the child; `ping` exiting non-zero with no
    // reply line simply parses to `None`.
    let out = tokio::time::timeout(std::time::Duration::from_millis(timeout + 1500), fut)
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let ttl = parse_ttl(&text)?;
    classify_ttl(ttl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ttl_from_windows_ping() {
        let sample = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128";
        assert_eq!(parse_ttl(sample), Some(128));
        assert_eq!(parse_ttl("ttl=64 time=3ms"), Some(64));
        assert_eq!(parse_ttl("no ttl here"), None);
    }

    #[test]
    fn classifies_initial_ttl_families() {
        assert!(classify_ttl(64).unwrap().label.starts_with("Linux"));
        assert!(classify_ttl(128).unwrap().label.starts_with("Windows"));
        assert!(classify_ttl(255).unwrap().label.starts_with("Ağ"));
        assert!(classify_ttl(0).is_none());
    }

    #[tokio::test]
    async fn localhost_returns_a_guess() {
        match guess("127.0.0.1".parse().unwrap(), 1000).await {
            Some(g) => {
                assert!(g.ttl > 0);
                assert!(g.label.contains("TTL"));
            }
            // Some sandboxes block ICMP for child processes; that is an
            // environment limitation, not a parser failure.
            None => eprintln!("ICMP unavailable in this environment; TTL live test skipped"),
        }
    }
}
