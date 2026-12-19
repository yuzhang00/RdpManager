// RdpManager Rust 版 —— 绿色远程桌面管理工具（原生 Win32 界面）。
// 功能对齐 C# 版：列表管理、连接、DPAPI 加密、加密备份、关于页。
// 自检：RdpManager.exe --selftest

mod backup;
mod config;
mod crypto;
mod xml_mini;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{FALSE, TRUE, COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateSolidBrush, FillRect, GetDC, ReleaseDC, SetBkMode, SetTextColor, TextOutW, UpdateWindow,
    BACKGROUND_MODE,
};
use windows::Win32::System::Com::CoInitializeEx;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    CreateProcessW, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Controls::InitCommonControlsEx;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OPENFILENAMEW, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT,
};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, FindWindowExW,
    GetMessageW, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    HICON, HMENU, IsWindow, LoadCursorW, LoadIconW, LoadMenuW, MessageBoxW, MoveWindow,
    MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, ShowWindow,
    SYSTEM_METRICS_INDEX, TranslateMessage, WNDCLASSEXW, WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASS_STYLES,
    MESSAGEBOX_STYLE, MESSAGEBOX_RESULT, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, IDYES,
    SW_SHOWNORMAL, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS,
    WS_MINIMIZEBOX, WS_OVERLAPPED, WS_POPUP, WS_SYSMENU, WS_VISIBLE, WS_VSCROLL,
    WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_NCPAINT,
    WM_SIZE, WM_SYSCOMMAND,
};

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}
const IDI_RES: usize = 101;

// 嵌入的 ico（16/32/48 三种尺寸），运行时提取 DIB 用 CreateIconFromResourceEx 创建 HICON，
// 这样无需 PE 资源段也能显示图标（GNU 工具链无 windres）。
const ICO_BYTES: &[u8] = include_bytes!("../RdpManager.ico");

/// 从 ICO 里取第 index 个图标的 DIB 数据（跳过 6 字节头 + 16×index 目录项）。
fn ico_dib(index: usize) -> Option<&'static [u8]> {
    if ICO_BYTES.len() < 6 { return None; }
    let count = u16::from_le_bytes([ICO_BYTES[4], ICO_BYTES[5]]) as usize;
    if index >= count { return None; }
    let e = 6 + 16 * index;
    if e + 16 > ICO_BYTES.len() { return None; }
    let size = u32::from_le_bytes(ICO_BYTES[e + 8..e + 12].try_into().ok()?) as usize;
    let off = u32::from_le_bytes(ICO_BYTES[e + 12..e + 16].try_into().ok()?) as usize;
    if off + size > ICO_BYTES.len() { return None; }
    Some(&ICO_BYTES[off..off + size])
}

unsafe fn make_icon(index: usize) -> HICON {
    use windows::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, LR_DEFAULTCOLOR};
    if let Some(dib) = ico_dib(index) {
        CreateIconFromResourceEx(dib, TRUE, 0x00030000, 0, 0, LR_DEFAULTCOLOR)
            .unwrap_or(HICON(std::ptr::null_mut()))
    } else {
        HICON(std::ptr::null_mut())
    }
}

static mut WINDOW: HWND = HWND(std::ptr::null_mut());
static mut LIST_HWND: HWND = HWND(std::ptr::null_mut());
static mut STATE: AppState = AppState::empty();
static mut INPUT_RESULT: String = String::new();
static mut INPUT_OK: bool = false;

struct AppState {
    cfg: config::Config,
    cfg_path: PathBuf,
    base_dir: PathBuf,
    menu: HMENU,
    hinstance: HINSTANCE,
}
impl AppState {
    const fn empty() -> Self {
        AppState {
            cfg: config::Config::new_empty(),
            cfg_path: PathBuf::new(),
            base_dir: PathBuf::new(),
            menu: HMENU(std::ptr::null_mut()),
            hinstance: HINSTANCE(std::ptr::null_mut()),
        }
    }
}

fn base_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn msg(text: &str, title: &str, flags: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    unsafe { MessageBoxW(WINDOW, &HSTRING::from(text), &HSTRING::from(title), flags) }
}
fn ok_msg(text: &str) { unsafe { msg(text, "提示", MB_ICONINFORMATION); } }
fn err_msg(text: &str) { unsafe { msg(text, "错误", MB_ICONERROR); } }
fn ask_msg(text: &str) -> bool { unsafe { msg(text, "确认", MB_ICONQUESTION) == IDYES } }

fn now_stamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{:08}", secs % 100000000)
}

fn build_menu(hinstance: HINSTANCE) -> HMENU {
    unsafe { LoadMenuW(hinstance, windows_strings::w!("RdpMenu")).unwrap_or(HMENU(std::ptr::null_mut())) }
}

fn selected_index() -> i32 {
    unsafe {
        if LIST_HWND.0.is_null() { return -1; }
        let r = SendMessageW(LIST_HWND, 0x0188, WPARAM(0), LPARAM(0)); // LB_GETCURSEL
        r.0 as i32
    }
}

fn fill_list(cfg: &config::Config) {
    unsafe {
        if LIST_HWND.0.is_null() { return; }
        SendMessageW(LIST_HWND, 0x0184, WPARAM(0), LPARAM(0)); // LB_RESETCONTENT
        for (i, se) in cfg.servers.iter().enumerate() {
            let text = format!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                i + 1, se.name, se.host, se.port,
                if se.password_enc.is_empty() { "未连接" } else { "已连接" },
                se.note
            );
            let h = HSTRING::from(text.as_str());
            SendMessageW(LIST_HWND, 0x0180, WPARAM(0), LPARAM(h.as_ptr() as isize)); // LB_ADDSTRING
        }
    }
}

unsafe fn paint_caption(hwnd: HWND) {
    let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    let _ = GetWindowRect(hwnd, &mut rect);
    let hdc = GetDC(hwnd);
    if hdc.0 != std::ptr::null_mut() {
        let cap_h = GetSystemMetrics(SYSTEM_METRICS_INDEX(27)); // SM_CYCAPTION
        let r = RECT { left: rect.left, top: rect.top, right: rect.right, bottom: rect.top + cap_h };
        let br = CreateSolidBrush(rgb(0x2B, 0x7C, 0xD3));
        FillRect(hdc, &r, br);
        SetBkMode(hdc, BACKGROUND_MODE(1));
        SetTextColor(hdc, rgb(0xFF, 0xFF, 0xFF));
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, &mut buf) as usize;
        if len > 0 && len < 128 { TextOutW(hdc, 8, 4, &buf[..len]); }
        ReleaseDC(hwnd, hdc);
    }
}

fn handle_command(id: u16) {
    match id {
        1001 => add_server(),
        1002 => edit_selected(),
        1003 => delete_selected(),
        1004 => refresh(),
        1005 => export_csv(),
        1006 => export_backup(),
        1007 => import_backup(),
        1008 => show_about(),
        _ => {}
    }
}

fn add_server() {
    let mut se = config::ServerEntry {
        name: String::new(), host: String::new(), port: "3389".into(),
        user: String::new(), password_enc: String::new(), note: String::new(),
        resolution: "Default".into(), admin: false, category: "默认分组".into(),
    };
    if edit_dialog(&mut se) {
        let mut cfg = unsafe { STATE.cfg.clone() };
        se.password_enc = if se.password_enc.is_empty() { se.password_enc.clone() } else { crypto::protect_password(&se.password_enc) };
        cfg.servers.push(se);
        let cp = unsafe { STATE.cfg_path.clone() };
        config::save(&cfg, &cp).ok();
        unsafe { STATE.cfg = cfg.clone() };
        fill_list(&cfg);
        ok_msg("已添加服务器");
    }
}

fn edit_selected() {
    let idx = selected_index();
    if idx < 0 { err_msg("请先在列表中选择一台服务器"); return; }
    let mut cfg = unsafe { STATE.cfg.clone() };
    if idx as usize >= cfg.servers.len() { return; }
    let mut se = cfg.servers[idx as usize].clone();
    if !se.password_enc.is_empty() {
        se.password_enc = crypto::unprotect_password(&se.password_enc).unwrap_or_default();
    }
    if edit_dialog(&mut se) {
        se.password_enc = if se.password_enc.is_empty() { String::new() } else { crypto::protect_password(&se.password_enc) };
        cfg.servers[idx as usize] = se;
        let cp = unsafe { STATE.cfg_path.clone() };
        config::save(&cfg, &cp).ok();
        unsafe { STATE.cfg = cfg.clone() };
        fill_list(&cfg);
        ok_msg("已保存");
    }
}

fn delete_selected() {
    let idx = selected_index();
    if idx < 0 { err_msg("请先选择要删除的服务器"); return; }
    if !ask_msg("确定要删除选中的服务器吗？") { return; }
    let mut cfg = unsafe { STATE.cfg.clone() };
    if (idx as usize) < cfg.servers.len() {
        cfg.servers.remove(idx as usize);
        let cp = unsafe { STATE.cfg_path.clone() };
        config::save(&cfg, &cp).ok();
        unsafe { STATE.cfg = cfg.clone() };
        fill_list(&cfg);
        ok_msg("已删除");
    }
}

fn refresh() {
    let cp = unsafe { STATE.cfg_path.clone() };
    if let Ok(cfg) = config::load(&cp) {
        unsafe { STATE.cfg = cfg.clone() };
        fill_list(&cfg);
    }
    ok_msg("列表已刷新");
}

fn export_csv() {
    let cfg = unsafe { STATE.cfg.clone() };
    let csv = backup::to_csv(&cfg.servers);
    if let Some(path) = choose_save("csv", "csv", "RdpManager-服务器列表.csv") {
        match fs::write(&path, csv) {
            Ok(_) => ok_msg("CSV 已导出（不含密码）"),
            Err(e) => err_msg(&format!("导出失败：{e}")),
        }
    }
}

fn export_backup() {
    let cfg = unsafe { STATE.cfg.clone() };
    let xml = backup::build_xml(&cfg);
    let pwd = prompt_password("请设置备份主密码");
    if pwd.is_none() { return; }
    let blob = crypto::encrypt_backup(&xml, &pwd.unwrap());
    if let Some(path) = choose_save("rdpbak", "rdpbak", &format!("RdpManager-备份-{}.rdpbak", now_stamp())) {
        match fs::write(&path, blob) {
            Ok(_) => ok_msg("加密备份已导出"),
            Err(e) => err_msg(&format!("备份失败：{e}")),
        }
    }
}

fn import_backup() {
    let path = choose_open("加密备份|*.rdpbak|所有文件|*.*");
    if path.is_none() { return; }
    let blob = match fs::read_to_string(&path.unwrap()) {
        Ok(b) => b,
        Err(e) => { err_msg(&format!("读取失败：{e}")); return; }
    };
    let pwd = prompt_password("请输入备份主密码");
    if pwd.is_none() { return; }
    let xml = match crypto::decrypt_backup(&blob, &pwd.unwrap()) {
        Ok(x) => x,
        Err(e) => { err_msg(&e); return; }
    };
    let entries = match backup::parse_xml(&xml) {
        Ok(e) => e,
        Err(e) => { err_msg(&format!("备份内容无法解析：{e}")); return; }
    };
    let mut cfg = unsafe { STATE.cfg.clone() };
    let mut n = 0;
    for mut ne in entries {
        ne.password_enc = if ne.password_enc.is_empty() { String::new() } else { crypto::protect_password(&ne.password_enc) };
        cfg.servers.push(ne);
        n += 1;
    }
    let cp = unsafe { STATE.cfg_path.clone() };
    config::save(&cfg, &cp).ok();
    unsafe { STATE.cfg = cfg.clone() };
    fill_list(&cfg);
    ok_msg(&format!("已导入 {n} 台服务器（密码已用本机 DPAPI 重新加密）"));
}

fn connect_selected(idx: i32) {
    let cfg = unsafe { STATE.cfg.clone() };
    if idx < 0 || idx as usize >= cfg.servers.len() { return; }
    let se = cfg.servers[idx as usize].clone();
    if se.host.is_empty() { err_msg("该服务器没有填写 IP"); return; }
    let rdp = backup::build_rdp_file(&se, "");
    let rdp_path = unsafe { STATE.base_dir.join("connection.rdp") };
    if let Err(e) = fs::write(&rdp_path, rdp) {
        err_msg(&format!("无法写入连接参数：{e}"));
        return;
    }
    let arg = format!("\"{}\"\0", rdp_path.to_string_lossy());
    let mut cmd_buf: Vec<u16> = arg.encode_utf16().collect();
    let app = HSTRING::from("C:\\Windows\\System32\\mstsc.exe");
    let si = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut pi = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessW(
            &app,
            PWSTR(cmd_buf.as_mut_ptr()),
            None, None, FALSE,
            PROCESS_CREATION_FLAGS(0),
            None, None,
            &si, &mut pi,
        )
    };
    if ok.is_err() { err_msg("无法启动 mstsc，请确认系统带有远程桌面组件"); }
}

fn show_about() {
    let ver = env!("CARGO_PKG_VERSION");
    let bd = unsafe { STATE.base_dir.display().to_string() };
    let cp = unsafe { STATE.cfg_path.display().to_string() };
    let text = format!(
        "RdpManager 远程桌面管理器（Rust 版）\r\n\r\n版本：{ver}\r\n\r\n\
· 只管理服务器列表并调用系统自带 mstsc.exe\r\n\
· 配置 servers.xml 与连接参数 connection.rdp 均在程序目录内\r\n\
· 密码在编辑界面明文显示，配置文件中用 Windows DPAPI 加密保存\r\n\
· 绿色免安装，不写注册表或启动项\r\n\r\n\
程序目录：{bd}\r\n配置文件：{cp}"
    );
    unsafe { msg(&text, "关于", MB_ICONINFORMATION); }
}

fn edit_dialog(se: &mut config::ServerEntry) -> bool {
    let name = match prompt_text("名称", &se.name) { Some(v) => v, None => return false };
    let host = match prompt_text("服务器IP", &se.host) { Some(v) => v, None => return false };
    let port = match prompt_text("端口", &se.port) { Some(v) => v, None => return false };
    let user = match prompt_text("用户", &se.user) { Some(v) => v, None => return false };
    let note = match prompt_text("备注", &se.note) { Some(v) => v, None => return false };
    let pw = match prompt_text("密码（留空则连接时询问）", &se.password_enc) { Some(v) => v, None => return false };
    se.name = name; se.host = host; se.port = port; se.user = user; se.note = note; se.password_enc = pw;
    true
}

fn prompt_password(title: &str) -> Option<String> { prompt_input(title, "", true) }
fn prompt_text(title: &str, initial: &str) -> Option<String> { prompt_input(title, initial, false) }

fn prompt_input(title: &str, initial: &str, password: bool) -> Option<String> {
    unsafe {
        INPUT_OK = false;
        INPUT_RESULT.clear();
        let dlg = create_input_dialog(title, initial, password);
        if dlg.0.is_null() { return None; }
        loop {
            let mut m: MSG = std::mem::zeroed();
            let ret = GetMessageW(&mut m, dlg, 0, 0);
            if ret.0 == 0 || ret.0 == -1 { break; }
            TranslateMessage(&m);
            DispatchMessageW(&m);
            if IsWindow(dlg).0 == 0 { break; }
        }
        if INPUT_OK { Some(INPUT_RESULT.clone()) } else { None }
    }
}

unsafe fn create_input_dialog(title: &str, initial: &str, password: bool) -> HWND {
    let style = WINDOW_STYLE((WS_POPUP | WS_SYSMENU | WS_VISIBLE).0);
    let dlg = CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("RdpInputClass"), &HSTRING::from(title), style,
        160, 160, 440, 190, WINDOW, HMENU(std::ptr::null_mut()), STATE.hinstance, None).unwrap_or(HWND(std::ptr::null_mut()));
    if dlg.0.is_null() { return HWND(std::ptr::null_mut()); }
    let ls = WINDOW_STYLE((WS_CHILD | WS_VISIBLE).0);
    CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("STATIC"), windows_strings::w!("请输入："), ls, 20, 20, 400, 24, dlg, HMENU(std::ptr::null_mut()), STATE.hinstance, None).ok();
    let es = WINDOW_STYLE(ls.0 | 0x0001 | if password { 0x0020 } else { 0 });
    CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("EDIT"), &HSTRING::from(initial), es, 20, 50, 400, 30, dlg, HMENU(std::ptr::null_mut()), STATE.hinstance, None).ok();
    CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("BUTTON"), windows_strings::w!("确定"), ls, 100, 110, 110, 34, dlg, HMENU(101usize as *mut core::ffi::c_void), STATE.hinstance, None).ok();
    CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("BUTTON"), windows_strings::w!("取消"), ls, 220, 110, 110, 34, dlg, HMENU(102usize as *mut core::ffi::c_void), STATE.hinstance, None).ok();
    UpdateWindow(dlg);
    dlg
}

fn choose_save(filter_name: &str, ext: &str, default_name: &str) -> Option<PathBuf> {
    unsafe {
        let mut file_buf = vec![0u16; 4096];
        let d: Vec<u16> = default_name.encode_utf16().collect();
        let copy = d.len().min(file_buf.len() - 1);
        file_buf[..copy].copy_from_slice(&d[..copy]);
        let filter_buf = alloc_wide(&format!("{filter_name}|*.{ext}|所有文件|*.*\0"));
        let title_buf = alloc_wide("保存");
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: WINDOW, hInstance: STATE.hinstance,
            lpstrFilter: PCWSTR(filter_buf.as_ptr()),
            lpstrFile: PWSTR(file_buf.as_mut_ptr()),
            nMaxFile: 4096, lpstrTitle: PCWSTR(title_buf.as_ptr()),
            ..Default::default()
        };
        ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT;
        if GetSaveFileNameW(&mut ofn).0 == 0 { return None; }
        Some(PathBuf::from(pwstr_string(ofn.lpstrFile)))
    }
}

fn choose_open(filter: &str) -> Option<PathBuf> {
    unsafe {
        let mut file_buf = vec![0u16; 4096];
        let filter_buf = alloc_wide(&format!("{filter}\0"));
        let title_buf = alloc_wide("选择文件");
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: WINDOW, hInstance: STATE.hinstance,
            lpstrFilter: PCWSTR(filter_buf.as_ptr()),
            lpstrFile: PWSTR(file_buf.as_mut_ptr()),
            nMaxFile: 4096, lpstrTitle: PCWSTR(title_buf.as_ptr()),
            ..Default::default()
        };
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_EXPLORER;
        if GetOpenFileNameW(&mut ofn).0 == 0 { return None; }
        Some(PathBuf::from(pwstr_string(ofn.lpstrFile)))
    }
}

fn alloc_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

unsafe fn pwstr_string(p: PWSTR) -> String {
    if p.0.is_null() { return String::new(); }
    let mut end = 0;
    while *p.0.add(end) != 0 { end += 1; }
    String::from_utf16_lossy(std::slice::from_raw_parts(p.0, end))
}

unsafe extern "system" fn wndproc(hwnd: HWND, umsg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match umsg {
        WM_NCPAINT => { paint_caption(hwnd); LRESULT(0) }
        WM_SIZE => {
            if LIST_HWND.0 != std::ptr::null_mut() {
                let w = ((lparam.0 as usize) & 0xFFFF) as i32;
                let h = ((lparam.0 as usize) >> 16) as i32;
                let _ = MoveWindow(LIST_HWND, 0, 40, w, (h - 40).max(1), TRUE);
            }
            DefWindowProcW(hwnd, umsg, wparam, lparam)
        }
        WM_SYSCOMMAND => {
            if wparam.0 == 0xF1 { show_about(); }
            DefWindowProcW(hwnd, umsg, wparam, lparam)
        }
        WM_KEYDOWN => {
            if wparam.0 == 0x1B { PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)); }
            DefWindowProcW(hwnd, umsg, wparam, lparam)
        }
        WM_COMMAND => { handle_command((wparam.0 & 0xFFFF) as u16); DefWindowProcW(hwnd, umsg, wparam, lparam) }
        WM_LBUTTONDBLCLK => {
            let idx = selected_index();
            if idx >= 0 { connect_selected(idx); }
            DefWindowProcW(hwnd, umsg, wparam, lparam)
        }
        WM_CLOSE | WM_DESTROY => { PostQuitMessage(0); LRESULT(0) }
        _ => DefWindowProcW(hwnd, umsg, wparam, lparam),
    }
}

unsafe extern "system" fn input_wndproc(hwnd: HWND, umsg: u32, wparam: WPARAM, _lparam: LPARAM) -> LRESULT {
    match umsg {
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as u16;
            if id == 101 || id == 102 {
                if id == 101 {
                    let edit = FindWindowExW(hwnd, HWND(std::ptr::null_mut()), windows_strings::w!("EDIT"), PCWSTR::null()).unwrap_or(HWND(std::ptr::null_mut()));
                    if edit.0 != std::ptr::null_mut() {
                        let len = GetWindowTextLengthW(edit) as usize;
                        let mut buf = vec![0u16; len + 1];
                        GetWindowTextW(edit, &mut buf[..]);
                        INPUT_RESULT = String::from_utf16_lossy(&buf[..len]);
                        INPUT_OK = true;
                    }
                }
                DestroyWindow(hwnd);
                LRESULT(0)
            } else { DefWindowProcW(hwnd, umsg, wparam, _lparam) }
        }
        WM_KEYDOWN => {
            if wparam.0 == 0x0D || wparam.0 == 0x1B {
                let id = if wparam.0 == 0x0D { 101 } else { 102 };
                PostMessageW(hwnd, WM_COMMAND, WPARAM(id), LPARAM(0));
            }
            DefWindowProcW(hwnd, umsg, wparam, _lparam)
        }
        WM_CLOSE | WM_DESTROY => { DestroyWindow(hwnd); LRESULT(0) }
        _ => DefWindowProcW(hwnd, umsg, wparam, _lparam),
    }
}

fn register_classes() {
    unsafe {
        let hicon = make_icon(2); // 48x48 大图标
        let cursor = LoadCursorW(None, PCWSTR(32512usize as *const u16)).unwrap_or_default();
        RegisterClassExW(&WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: WNDCLASS_STYLES(0),
            lpfnWndProc: Some(wndproc), cbClsExtra: 0, cbWndExtra: 0,
            hInstance: STATE.hinstance, hIcon: hicon, hCursor: cursor,
            hbrBackground: CreateSolidBrush(rgb(0xF5, 0xF8, 0xFC)),
            lpszMenuName: windows_strings::w!("RdpMenu"), lpszClassName: windows_strings::w!("RdpManagerWndClass"), hIconSm: hicon,
        });
        RegisterClassExW(&WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: WNDCLASS_STYLES(0),
            lpfnWndProc: Some(input_wndproc), cbClsExtra: 0, cbWndExtra: 0,
            hInstance: STATE.hinstance, hIcon: HICON(std::ptr::null_mut()), hCursor: cursor,
            hbrBackground: CreateSolidBrush(rgb(0xFF, 0xFF, 0xFF)),
            lpszMenuName: PCWSTR::null(), lpszClassName: windows_strings::w!("RdpInputClass"), hIconSm: HICON(std::ptr::null_mut()),
        });
    }
}

fn create_main_window() -> HWND {
    unsafe {
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("RdpManagerWndClass"), windows_strings::w!("RdpManager"),
            WINDOW_STYLE((WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN).0),
            100, 100, 900, 640, HWND(std::ptr::null_mut()), STATE.menu, STATE.hinstance, None).unwrap_or(HWND(std::ptr::null_mut()));
        if hwnd.0.is_null() { return HWND(std::ptr::null_mut()); }
        create_toolbar(hwnd);
        LIST_HWND = CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("LISTBOX"), windows_strings::w!("服务器列表（双击连接）"),
            WINDOW_STYLE((WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_CLIPSIBLINGS).0),
            0, 40, 900, 560, hwnd, HMENU(std::ptr::null_mut()), STATE.hinstance, None).unwrap_or(HWND(std::ptr::null_mut()));
        WINDOW = hwnd;
        // 设置窗口图标（大/小）
        let big = make_icon(2);
        let small = make_icon(0);
        SendMessageW(hwnd, 0x0080 /* WM_SETICON */, WPARAM(1 /* ICON_BIG */), LPARAM(big.0 as isize));
        SendMessageW(hwnd, 0x0080 /* WM_SETICON */, WPARAM(0 /* ICON_SMALL */), LPARAM(small.0 as isize));
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        hwnd
    }
}

unsafe fn create_toolbar(hwnd: HWND) {
    let labels = ["添加", "编辑", "删除", "刷新", "导出CSV", "备份", "导入", "关于"];
    let ids = [1001u16, 1002, 1003, 1004, 1005, 1006, 1007, 1008];
    let mut x = 8;
    for (i, txt) in labels.iter().enumerate() {
        let btn = CreateWindowExW(WINDOW_EX_STYLE(0), windows_strings::w!("BUTTON"), &HSTRING::from(*txt), WINDOW_STYLE((WS_CHILD | WS_VISIBLE).0),
            x, 6, 76, 30, hwnd, HMENU(ids[i] as usize as *mut core::ffi::c_void),
            STATE.hinstance, None).unwrap_or(HWND(std::ptr::null_mut()));
        if btn.0 != std::ptr::null_mut() { EnableWindow(btn, TRUE); }
        x += 84;
    }
}

fn run_selftest() {
    let dir = std::env::temp_dir().join("rdp_rust_selftest");
    let _ = fs::create_dir_all(&dir);
    let cfgp = dir.join("servers.xml");
    println!("[selftest] 开始隔离自检");

    let plain = "Secret!测试123";
    let enc = crypto::protect_password(plain);
    let dec = crypto::unprotect_password(&enc).unwrap_or_default();
    assert_eq!(plain, dec, "DPAPI 往返不一致");
    println!("[selftest] DPAPI 加密往返 OK");

    let xml = backup::build_xml(&config::Config {
        version: "2".into(),
        servers: vec![config::ServerEntry {
            name: "T1".into(), host: "10.0.0.1".into(), port: "3389".into(),
            user: "u".into(), password_enc: enc.clone(), note: "n".into(),
            resolution: "Default".into(), admin: false, category: "g".into(),
        }],
        display: config::DisplaySettings::default(),
    });
    let blob = crypto::encrypt_backup(&xml, "mainpass");
    let back = crypto::decrypt_backup(&blob, "mainpass").expect("备份解密应成功");
    assert_eq!(xml, back, "备份内容往返不一致");
    println!("[selftest] 加密备份往返 OK");
    assert!(crypto::decrypt_backup(&blob, "wrong").is_err(), "错误主密码应被拒绝");
    println!("[selftest] 错误主密码拦截 OK");

    let cfg = config::Config {
        version: "2".into(),
        servers: vec![config::ServerEntry {
            name: "N".into(), host: "h".into(), port: "3389".into(), user: "u".into(),
            password_enc: String::new(), note: "note".into(), resolution: "Default".into(),
            admin: false, category: "g".into(),
        }],
        display: config::DisplaySettings::default(),
    };
    config::save(&cfg, &cfgp).expect("保存应成功");
    let loaded = config::load(&cfgp).expect("加载应成功");
    assert_eq!(loaded.servers.len(), 1, "配置条目数量不符");
    assert_eq!(loaded.servers[0].name, "N", "配置名称不符");
    println!("[selftest] 配置读写 OK");

    let csv = backup::to_csv(&cfg.servers);
    assert!(!csv.contains("密码"), "CSV 不应包含密码列");
    println!("[selftest] CSV 导出（无密码） OK");

    let real = Path::new("F:/Users/Lenovo/WorkBuddy/2026-11-28-12-22-02/servers.xml");
    if real.exists() {
        let rc = config::load(real).expect("真实配置应可读");
        println!("[selftest] 真实 servers.xml 可读，条目 {}", rc.servers.len());
        for se in &rc.servers {
            let okp = !se.password_enc.is_empty() && crypto::unprotect_password(&se.password_enc).is_some();
            println!("  - {} {} 密码可解密:{}", se.name, se.host, okp);
        }
    }

    unsafe {
        STATE.base_dir = dir.clone();
        STATE.cfg_path = cfgp.clone();
        STATE.cfg = cfg.clone();
        STATE.hinstance = HINSTANCE(windows::Win32::Foundation::HMODULE(GetModuleHandleW(None).unwrap_or_default().0).0);
        register_classes();
        let hwnd = create_main_window();
        assert!(hwnd.0 != std::ptr::null_mut(), "主窗口应创建成功");
        assert!(LIST_HWND.0 != std::ptr::null_mut(), "列表控件应创建成功");
        fill_list(&cfg);
        println!("[selftest] 界面控件创建 OK");
        DestroyWindow(hwnd);
    }

    let _ = fs::remove_dir_all(&dir);
    println!("[selftest] 全部通过");
    std::process::exit(0);
}

const CFG_NAME: &str = "servers.xml";

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--selftest") { run_selftest(); return; }

    unsafe {
        STATE.base_dir = base_dir();
        STATE.cfg_path = STATE.base_dir.join(CFG_NAME);
        let _ = CoInitializeEx(None, windows::Win32::System::Com::COINIT(0));
        InitCommonControlsEx(ptr::null());
        STATE.hinstance = HINSTANCE(GetModuleHandleW(None).unwrap_or_default().0);
        if let Ok(cfg) = config::load(&STATE.cfg_path) { STATE.cfg = cfg; }

        STATE.menu = build_menu(STATE.hinstance);
        register_classes();
        let hwnd = create_main_window();
        fill_list(&STATE.cfg);

        let mut m: MSG = std::mem::zeroed();
        loop {
            let ret = GetMessageW(&mut m, hwnd, 0, 0);
            if ret.0 == 0 || ret.0 == -1 { break; }
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
}
