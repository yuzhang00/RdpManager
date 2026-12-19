// 极简 XML 解析：把文本拆成 (标签名, 文本内容, 是否开始标签) 事件序列。
// 只服务于本项目固定格式的配置/备份，不追求通用性，零外部依赖。

#[derive(Debug, Clone)]
pub enum Event {
    Start(String),
    End(String),
    Text(String),
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// 解析 XML 为事件流。忽略声明、注释、属性、空白文本。
pub fn parse(xml: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        if bytes[i] == b'<' {
            // 注释 / 声明
            if xml[i..].starts_with("<!--") {
                if let Some(p) = xml[i..].find("-->") { i += p + 3; continue; }
                else { break; }
            }
            if xml[i..].starts_with("<?") {
                if let Some(p) = xml[i..].find("?>") { i += p + 2; continue; }
                else { break; }
            }
            // 结束标签
            if xml[i..].starts_with("</") {
                if let Some(p) = xml[i..].find('>') {
                    let name = xml[i + 2..i + p].trim().to_string();
                    events.push(Event::End(name));
                    i += p + 1;
                    continue;
                } else { break; }
            }
            // 开始标签：取到 '>'，跳过属性
            if let Some(p) = xml[i..].find('>') {
                let inside = &xml[i + 1..i + p];
                let name = inside.split_whitespace().next().unwrap_or("").trim_end_matches('/').to_string();
                let self_close = inside.trim_end().ends_with('/');
                events.push(Event::Start(name.clone()));
                if self_close { events.push(Event::End(name)); }
                i += p + 1;
                continue;
            } else { break; }
        } else {
            // 文本节点
            let start = i;
            while i < n && bytes[i] != b'<' { i += 1; }
            let text = &xml[start..i];
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                events.push(Event::Text(unescape(trimmed)));
            }
        }
    }
    events
}
