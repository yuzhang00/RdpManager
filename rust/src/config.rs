// servers.xml 读写。结构与 C# 版兼容（Version 2 / ServerEntry）。
// 保存采用 .tmp → .bak1/.bak2/.bak3 → 替换 的原子方式。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::xml_mini::{self, Event};

#[derive(Clone, Debug, Default)]
pub struct ServerEntry {
    pub name: String,
    pub category: String,
    pub host: String,
    pub port: String,
    pub user: String,
    pub note: String,
    pub password_enc: String, // DPAPI base64；空表示留空（连接时由 mstsc 询问）
    pub resolution: String,
    pub admin: bool,
}

#[derive(Clone, Debug)]
pub struct DisplaySettings {
    pub size_index: String,
    pub fullscreen: bool,
    pub color_depth: String,
    pub show_connection_bar: bool,
    pub audio_mode: String,
    pub clipboard: bool,
    pub drives: bool,
    pub printers: bool,
    pub connection_type: String,
}

impl Default for DisplaySettings {
    fn default() -> Self {
        DisplaySettings {
            size_index: "6".into(),
            fullscreen: false,
            color_depth: "32".into(),
            show_connection_bar: true,
            audio_mode: "0".into(),
            clipboard: true,
            drives: true,
            printers: true,
            connection_type: "6".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub version: String,
    pub servers: Vec<ServerEntry>,
    pub display: DisplaySettings,
}

impl Default for Config {
    fn default() -> Self {
        Config { version: "2".into(), servers: Vec::new(), display: DisplaySettings::default() }
    }
}
impl Config {
    /// 供 static 初始化使用的 const 构造（String 的 const 空值用 from("")）。
    pub const fn new_empty() -> Self {
        Config {
            version: String::new(),
            servers: Vec::new(),
            display: DisplaySettings {
                size_index: String::new(), fullscreen: false, color_depth: String::new(),
                show_connection_bar: false, audio_mode: String::new(), clipboard: false,
                drives: false, printers: false, connection_type: String::new(),
            },
        }
    }
}

/// 读取配置；文件不存在返回默认空配置，损坏返回 Err。
pub fn load(path: &Path) -> Result<Config, String> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut cfg = Config::default();
    let mut current: Option<ServerEntry> = None;
    let mut in_servers = false;
    let mut in_server = false;
    let mut cur_tag = String::new();

    for event in xml_mini::parse(&raw) {
        match event {
            Event::Start(name) => {
                if name == "Servers" { in_servers = true; }
                else if name == "ServerEntry" {
                    in_servers = false;
                    in_server = true;
                    current = Some(ServerEntry::default());
                }
                else if in_server && current.is_some() {
                    cur_tag = name;
                }
                else if name == "Version" {
                    cur_tag = name;
                }
            }
            Event::End(name) => {
                if name == "ServerEntry" {
                    if let Some(se) = current.take() {
                        cfg.servers.push(se);
                    }
                    in_server = false;
                    in_servers = true;
                } else if name == "Servers" {
                    in_servers = false;
                }
                cur_tag.clear();
            }
            Event::Text(val) => {
                if let Some(ref mut se) = current {
                    match cur_tag.as_str() {
                        "Name" => se.name = val,
                        "Category" => se.category = val,
                        "Host" => se.host = val,
                        "Port" => se.port = val,
                        "User" => se.user = val,
                        "Note" => se.note = val,
                        "PasswordEnc" => se.password_enc = val,
                        "Resolution" => se.resolution = val,
                        "Admin" => se.admin = val == "true",
                        _ => {}
                    }
                } else if cur_tag == "Version" {
                    cfg.version = val;
                }
            }
        }
    }
    Ok(cfg)
}

/// 将配置渲染为 servers.xml 文本。
pub fn render(cfg: &Config) -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\"?>\n");
    s.push_str("<Config xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    s.push_str(&format!("  <Version>{}</Version>\n", cfg.version));
    s.push_str("  <Servers>\n");
    for se in &cfg.servers {
        s.push_str("    <ServerEntry>\n");
        push_tag(&mut s, "Name", &se.name);
        push_tag(&mut s, "Category", &se.category);
        push_tag(&mut s, "Host", &se.host);
        push_tag(&mut s, "Port", &se.port);
        push_tag(&mut s, "User", &se.user);
        push_tag(&mut s, "Note", &se.note);
        push_tag(&mut s, "PasswordEnc", &se.password_enc);
        push_tag(&mut s, "Resolution", &se.resolution);
        s.push_str(&format!("      <Admin>{}</Admin>\n", se.admin));
        s.push_str("    </ServerEntry>\n");
    }
    s.push_str("  </Servers>\n");
    let d = &cfg.display;
    s.push_str("  <Display>\n");
    push_tag(&mut s, "SizeIndex", &d.size_index);
    push_tag(&mut s, "Fullscreen", &d.fullscreen.to_string());
    push_tag(&mut s, "ColorDepth", &d.color_depth);
    push_tag(&mut s, "ShowConnectionBar", &d.show_connection_bar.to_string());
    push_tag(&mut s, "AudioMode", &d.audio_mode);
    push_tag(&mut s, "Clipboard", &d.clipboard.to_string());
    push_tag(&mut s, "Drives", &d.drives.to_string());
    push_tag(&mut s, "Printers", &d.printers.to_string());
    push_tag(&mut s, "ConnectionType", &d.connection_type);
    s.push_str("  </Display>\n");
    s.push_str("</Config>\n");
    s
}

fn push_tag(s: &mut String, tag: &str, val: &str) {
    let esc = val
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    s.push_str(&format!("      <{tag}>{esc}</{tag}>\n"));
}

/// 原子保存：写 .tmp → 备份 .bak1/.bak2/.bak3 → 替换。
pub fn save(cfg: &Config, path: &Path) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let text = render(cfg);

    let tmp = dir.join("servers.xml.tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    // 滚动备份
    let bak3 = dir.join("servers.xml.bak3");
    let bak2 = dir.join("servers.xml.bak2");
    let bak1 = dir.join("servers.xml.bak1");
    if path.exists() {
        let _ = fs::remove_file(&bak3);
        if bak2.exists() { let _ = fs::rename(&bak2, &bak3); }
        if bak1.exists() { let _ = fs::rename(&bak1, &bak2); }
        let _ = fs::copy(path, &bak1);
    }
    // 原子替换
    match fs::rename(&tmp, path) {
        Ok(_) => Ok(()),
        Err(e) => {
            // 跨卷等情况：直接拷贝覆盖
            let _ = fs::copy(&tmp, path);
            let _ = fs::remove_file(&tmp);
            if path.exists() { Ok(()) } else { Err(e.to_string()) }
        }
    }
}

/// 备份文件路径辅助
pub fn backup_paths(dir: &Path) -> [PathBuf; 3] {
    [
        dir.join("servers.xml.bak1"),
        dir.join("servers.xml.bak2"),
        dir.join("servers.xml.bak3"),
    ]
}
