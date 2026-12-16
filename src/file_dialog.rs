//! Native open/save dialogs. Calls the Win32 common dialog directly so the app
//! needs no extra GUI crate; other platforms save into the home directory and
//! cannot open one at all.

/// Returns `None` when the user cancels, or on platforms without a native dialog.
pub fn open_text_file(filter_label: &str) -> Option<std::path::PathBuf> {
    platform_open(filter_label)
}

#[cfg(windows)]
fn platform_open(filter_label: &str) -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    // Field-for-field mirror of OPENFILENAMEW from commdlg.h. The order and the
    // pointer widths must match exactly: the dialog reads `l_struct_size` bytes
    // straight off this pointer and writes back into the same fields.
    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut core::ffi::c_void,
        h_instance: *mut core::ffi::c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: usize,
        lpfn_hook: *mut core::ffi::c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    // OFN_EXPLORER gets the modern shell dialog instead of the Win3.1 one;
    // OFN_NOCHANGEDIR keeps the process cwd intact for relative report paths;
    // FILEMUSTEXIST/PATHMUSTEXIST reject a typed path that does not resolve.
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_EXPLORER: u32 = 0x0008_0000;
    const FILE_BUFFER: usize = 1024;

    // Filter blocks are NUL-terminated pairs and the list ends with a second NUL:
    // "Label (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0". `n_filter_index` is
    // 1-based, so 1 selects the first pair.
    let mut filter: Vec<u16> = Vec::new();
    let label = format!("{filter_label} (*.txt)");
    filter.extend(label.encode_utf16());
    filter.push(0);
    filter.extend("*.txt".encode_utf16());
    filter.push(0);
    filter.extend("All files (*.*)".encode_utf16());
    filter.push(0);
    filter.extend("*.*".encode_utf16());
    filter.push(0);
    filter.push(0);

    let title: Vec<u16> = "Hedef listesi aç".encode_utf16().chain(Some(0)).collect();
    let mut file: Vec<u16> = vec![0u16; FILE_BUFFER];

    let mut ofn = OpenFileNameW {
        l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: std::ptr::null_mut(),
        h_instance: std::ptr::null_mut(),
        lpstr_filter: filter.as_ptr(),
        lpstr_custom_filter: std::ptr::null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file.as_mut_ptr(),
        n_max_file: FILE_BUFFER as u32,
        lpstr_file_title: std::ptr::null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: std::ptr::null(),
        lpstr_title: title.as_ptr(),
        flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: std::ptr::null(),
        l_cust_data: 0,
        lpfn_hook: std::ptr::null_mut(),
        lp_template_name: std::ptr::null(),
        pv_reserved: std::ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    // SAFETY: `ofn` is a stack value laid out like OPENFILENAMEW and every pointer
    // it holds refers to a buffer owned by this scope that outlives the call. The
    // dialog writes a NUL-terminated path into `file`, bounded by `n_max_file`.
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    let os = OsString::from_wide(&file[..len]);
    Some(std::path::PathBuf::from(os))
}

#[cfg(not(windows))]
fn platform_open(_filter_label: &str) -> Option<std::path::PathBuf> {
    None
}

/// Read a target list from a text file: one entry per line, `#` starts a
/// comment, blank lines skipped. Entries are joined with spaces so the existing
/// target parser handles IPs, CIDRs, ranges and hostnames.
pub fn load_targets_file(path: &std::path::Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let entries: Vec<&str> = raw
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .collect();
    if entries.is_empty() {
        return Err("dosyada hedef bulunamadı".into());
    }
    Ok(entries.join(" "))
}

/// Returns `None` when the user cancels. `extension` is the primary extension
/// (e.g. "json") and also the default extension the dialog appends; `filter_label`
/// is the human label shown in the file-type dropdown.
pub fn save_file(
    default_name: &str,
    filter_label: &str,
    extension: &str,
) -> Option<std::path::PathBuf> {
    platform_save(default_name, filter_label, extension)
}

#[cfg(windows)]
fn platform_save(
    default_name: &str,
    filter_label: &str,
    extension: &str,
) -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    // Field-for-field mirror of OPENFILENAMEW from commdlg.h — same layout rule as
    // in `platform_open`: the size field must equal this struct's real size.
    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut core::ffi::c_void,
        h_instance: *mut core::ffi::c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: usize,
        lpfn_hook: *mut core::ffi::c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    // OVERWRITEPROMPT makes the shell confirm before clobbering an existing report;
    // NOCHANGEDIR and EXPLORER behave as they do for the open path.
    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_EXPLORER: u32 = 0x0008_0000;
    const FILE_BUFFER: usize = 1024;

    let mut filter: Vec<u16> = Vec::new();
    // "Label (*.ext)\0*.ext\0All files (*.*)\0*.*\0\0"
    let label = format!("{filter_label} (*.{extension})");
    filter.extend(label.encode_utf16());
    filter.push(0);
    filter.extend(format!("*.{extension}").encode_utf16());
    filter.push(0);
    filter.extend("All files (*.*)".encode_utf16());
    filter.push(0);
    filter.extend("*.*".encode_utf16());
    filter.push(0);
    filter.push(0);

    let title: Vec<u16> = "Kaydet".encode_utf16().chain(Some(0)).collect();
    let default_ext: Vec<u16> = extension.encode_utf16().chain(Some(0)).collect();

    let mut file: Vec<u16> = default_name.encode_utf16().collect();
    file.resize(FILE_BUFFER, 0);

    let mut ofn = OpenFileNameW {
        l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: std::ptr::null_mut(),
        h_instance: std::ptr::null_mut(),
        lpstr_filter: filter.as_ptr(),
        lpstr_custom_filter: std::ptr::null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file.as_mut_ptr(),
        n_max_file: FILE_BUFFER as u32,
        lpstr_file_title: std::ptr::null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: std::ptr::null(),
        lpstr_title: title.as_ptr(),
        flags: OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR | OFN_EXPLORER,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: default_ext.as_ptr(),
        l_cust_data: 0,
        lpfn_hook: std::ptr::null_mut(),
        lp_template_name: std::ptr::null(),
        pv_reserved: std::ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    // SAFETY: `ofn` is a stack value laid out like OPENFILENAMEW and every pointer
    // it holds refers to a buffer owned by this scope that outlives the call. The
    // dialog rewrites `file` in place, bounded by `n_max_file`.
    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    let os = OsString::from_wide(&file[..len]);
    Some(std::path::PathBuf::from(os))
}

#[cfg(not(windows))]
fn platform_save(
    default_name: &str,
    _filter_label: &str,
    extension: &str,
) -> Option<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(std::env::var_os("HOME")?);
    let stem = default_name.trim_end_matches(&format!(".{extension}"));
    // Never overwrite an existing report: walk report-2..report-999 and take the
    // first free name. The HOME lookup is the only failure mode here.
    std::iter::once(dir.join(default_name))
        .chain((2..1000).map(|n| dir.join(format!("{stem}-{n}.{extension}"))))
        .find(|p| !p.exists())
}
