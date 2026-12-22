//! Embed the app icon and DPI manifest into the Windows executable so Explorer,
//! the taskbar pin and Alt-Tab show the real mark instead of the generic one.
//! Needs rc.exe from the Windows SDK on PATH; winres shells out to it.

fn main() {
    // Without these, editing the icon or the manifest would not trigger a rebuild.
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    // winres only emits a COFF resource image; every other target gets no icon.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/icon.ico");
    res.set_manifest_file("assets/app.manifest");
    // The name that shows in Task Manager's Details tab.
    res.set("FileDescription", "nmapi — Ağ & Port Tarayıcı");
    res.set("ProductName", "nmapi");
    res.set("OriginalFilename", "nmapi.exe");
    res.compile().expect("rc.exe failed to embed the icon resource");
}
