// 加密备份：构建与解析 .rdpbak 内的 XML 负载。
// 字段与 C# 版 BackupData/BackupServer 一致。

use crate::config::{Config, DisplaySettings, ServerEntry};

/// 构建备份 XML（负载部分，明文，外层由 crypto 加密）。
pub fn build_xml(cfg: &Config) -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    s.push_str("<BackupData>\n");
    s.push_str("  <Format>1</Format>\n");
    s.push_str("  <Created>now</Created>\n");
    s.push_str("  <Servers>\n");
    for se in &cfg.servers {
        s.push_str("    <BackupServer>\n");
        push(&mut s, "Name", &se.name);
        push(&mut s, "Category", &se.category);
        push(&mut s, "Host", &se.host);
        push(&mut s, "Port", &se.port);
        push(&mut s, "User", &se.user);
        // 备份内部为明文密码（外层整体加密）
        let pw = if se.password_enc.is_empty() {
            String::new()
        } else {
            crate::crypto::unprotect_password(&se.password_enc).unwrap_or_default()
        };
        push(&mut s, "Password", &pw);
        push(&mut s, "Note", &se.note);
        push(&mut s, "Resolution", &se.resolution);
        s.push_str(&format!("      <Admin>{}</Admin>\n", se.admin));
        s.push_str("    </BackupServer>\n");
    }
    s.push_str("  </Servers>\n");
    // Display（简化保留）
    let d = &cfg.display;
    s.push_str("  <Display>\n");
    push(&mut s, "SizeIndex", &d.size_index);
    push(&mut s, "ColorDepth", &d.color_depth);
    push(&mut s, "ConnectionType", &d.connection_type);
    s.push_str("  </Display>\n");
    s.push_str("</BackupData>\n");
    s
}

/// 解析备份 XML，返回可导入的服务器列表（密码为明文，等待本机 DPAPI 重加密）。
pub fn parse_xml(xml: &str) -> Result<Vec<ServerEntry>, String> {
    let mut out: Vec<ServerEntry> = Vec::new();
    let mut current: Option<ServerEntry> = None;
    let mut cur_tag = String::new();
    for ev in crate::xml_mini::parse(xml) {
        match ev {
            crate::xml_mini::Event::Start(name) => {
                if name == "BackupServer" {
                    current = Some(ServerEntry::default());
                } else if current.is_some() {
                    cur_tag = name;
                }
            }
            crate::xml_mini::Event::End(name) => {
                if name == "BackupServer" {
                    if let Some(se) = current.take() {
                        out.push(se);
                        cur_tag.clear();
                    }
                }
            }
            crate::xml_mini::Event::Text(val) => {
                if let Some(ref mut se) = current {
                    match cur_tag.as_str() {
                        "Name" => se.name = val,
                        "Category" => se.category = val,
                        "Host" => se.host = val,
                        "Port" => se.port = val,
                        "User" => se.user = val,
                        "Password" => se.password_enc = val,
                        "Note" => se.note = val,
                        "Resolution" => se.resolution = val,
                        "Admin" => se.admin = val == "true",
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(out)
}

/// 生成连接用的 .rdp 文件内容。
pub fn build_rdp_file(se: &ServerEntry, rdp_path: &str) -> String {
    let full = format!("{}:{}", se.host, se.port);
    let mut s = String::new();
    s.push_str("full address:s:\r\n");
    s.push_str(&format!("computer name:s:{}\r\n", full.replace('\\', "\\\\")));
    if !se.user.is_empty() {
        s.push_str(&format!("username:s:{}\r\n", se.user));
    }
    s.push_str("prompt for credentials:i:1\r\n");
    s.push_str("domain:s:\r\n");
    s.push_str("window resize id:i:2\r\n");
    s.push_str("screen mode id:i:2\r\n");
    s.push_str("disable wallpaper:i:0\r\n");
    s.push_str("disable theaero:i:0\r\n");
    s.push_str("authentication level:i:2\r\n");
    s.push_str("negotiate security layer:i:1\r\n");
    s.push_str("redirect drives:i:1\r\n");
    s.push_str("redirect printers:i:1\r\n");
    s.push_str("redirect clipboard:i:1\r\n");
    s.push_str("connect to console:i:0\r\n");
    s.push_str(&format!("session bpp:i:{}\r\n", if se.resolution == "Default" { 32 } else { 32 }));
    s.push_str("use multimon:i:0\r\n");
    s.push_str("screen mode id:i:2\r\n");
    s.push_str("compression:i:1\r\n");
    let _ = rdp_path;
    s
}

fn push(s: &mut String, tag: &str, val: &str) {
    let esc = val
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    s.push_str(&format!("      <{tag}>{esc}</{tag}>\n"));
}

/// 导出为 CSV（不含密码）。
pub fn to_csv(servers: &[ServerEntry]) -> String {
    let mut s = String::new();
    s.push_str("序号,名称,服务器IP,端口,用户,备注\n");
    for (i, se) in servers.iter().enumerate() {
        s.push_str(&format!(
            "{},{},{},{},{},{}\n",
            i + 1,
            csv_escape(&se.name),
            csv_escape(&se.host),
            csv_escape(&se.port),
            csv_escape(&se.user),
            csv_escape(&se.note)
        ));
    }
    s
}

fn csv_escape(v: &str) -> String {
    if v.contains(',') || v.contains('"') || v.contains('\n') {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

#[allow(dead_code)]
fn _keep(_: DisplaySettings) {}
