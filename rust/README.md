# RdpManager（Rust 版）

绿色远程桌面管理工具的 Rust 重写版，功能对齐 C# 版：集中管理服务器列表、双击调起系统 `mstsc.exe`、密码 DPAPI 加密、加密备份导入导出、CSV 导出。

## 特性

- 原生 Win32 界面（浅蓝标题栏、工具栏、列表双击连接）
- 密码用 Windows DPAPI 加密，配置文件中不存明文
- 加密备份（`.rdpbak`）：PBKDF2-SHA256 + AES-256-CBC，主密码保护
- **与 C# 版完全兼容**：直接读取现有 `servers.xml`，密码可无缝解密
- 绿色单文件，不写注册表、不写启动项

## 构建

需要 Rust 工具链（推荐 `x86_64-pc-windows-gnu` 或 MSVC 目标）：

```bat
cargo build --release
```

产物：`target/release/RdpManager.exe`

## 自检

内置隔离自检，验证 DPAPI / 备份加解密 / 配置读写 / 界面控件创建：

```bat
RdpManager.exe --selftest
```

自检使用临时目录，不修改真实配置，完成后自动退出，不残留进程。

## 说明

- 配置文件 `servers.xml` 与连接参数 `connection.rdp` 均生成在 exe 同目录。
- 图标通过 `include_bytes!` 嵌入，运行时用 `CreateIconFromResourceEx` 加载，无需 PE 资源段。
- 依赖均为纯 Rust 或系统 DLL；无第三方运行时、无网络访问。
