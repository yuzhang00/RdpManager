using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Net.Sockets;
using System.Threading;
using System.Windows.Forms;
using System.Xml.Serialization;

[assembly: AssemblyTitle("远程桌面连接管理")]
[assembly: AssemblyDescription("绿色单文件远程计算机连接管理器 - 无广告 / 不主动联网 / 源码可改")]
[assembly: AssemblyConfiguration("Release")]
[assembly: AssemblyCompany("Local Build")]
[assembly: AssemblyProduct("RdpManager")]
[assembly: AssemblyCopyright("Free to use and modify")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: AssemblyVersion("1.1.0.7")]
[assembly: AssemblyFileVersion("1.1.0.7")]

namespace RdpManager
{
    public class ServerEntry
    {
        public string Name = "";
        public string Category = "默认分组";
        public string Host = "";
        public int Port = 3389;
        public string User = "";
        public string Note = "";
        public string PasswordEnc = "";
        public string Resolution = "Default";
        public bool Admin = false;
    }

    public class DisplaySettings
    {
        public int SizeIndex = 3;
        public bool Fullscreen = false;
        public bool MultiMonitor = false;
        public int ColorDepth = 32;
        public bool ShowConnectionBar = true;
        public int AudioMode = 0;
        public bool Clipboard = true;
        public bool Drives = false;
        public bool Printers = false;
        public int ConnectionType = 6;
        public bool DesktopBackground = false;
        public bool FontSmoothing = true;
        public bool MenuAnimation = true;
        public bool DesktopComposition = false;
        public bool AutoDetect = true;
        public int AuthLevel = 0;
        public string Gateway = "";
        public bool BypassGatewayForLocal = true;
    }

    public class Config
    {
        public int Version = 3;
        public List<ServerEntry> Servers = new List<ServerEntry>();
        public DisplaySettings Display = new DisplaySettings();
    }

    internal static class Crypto
    {
        public static string Protect(string plain)
        {
            if (string.IsNullOrEmpty(plain)) return "";
            byte[] b = Encoding.UTF8.GetBytes(plain);
            return Convert.ToBase64String(ProtectedData.Protect(b, null, DataProtectionScope.CurrentUser));
        }
        public static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            try
            {
                byte[] b = ProtectedData.Unprotect(Convert.FromBase64String(stored), null, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(b);
            }
            catch { return ""; }
        }
    }


    // ---------- 加密备份：跨机器迁移密码（不依赖 DPAPI） ----------
    public class BackupServer
    {
        public string Name = "";
        public string Category = "";
        public string Host = "";
        public int Port = 3389;
        public string User = "";
        public string Password = "";   // 备份内部为明文，整个文件由主密码加密
        public string Note = "";
        public string Resolution = "Default";
        public bool Admin = false;
    }

    public class BackupData
    {
        public int Format = 1;
        public string Created = "";
        public List<BackupServer> Servers = new List<BackupServer>();
        public DisplaySettings Display = new DisplaySettings();
    }

    internal static class BackupCrypto
    {
        private const string MAGIC = "RDPBACKUP1";
        private const string PAYLOAD = "RDPDATA1\n";
        private const int ITER = 10000;

        public static string Encrypt(string plainXml, string password)
        {
            byte[] salt = new byte[16], iv = new byte[16];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(salt);
                rng.GetBytes(iv);
            }
            Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(password, salt, ITER);
            byte[] key = kdf.GetBytes(32);
            byte[] data = Encoding.UTF8.GetBytes(PAYLOAD + plainXml);
            byte[] cipher;
            using (AesManaged aes = new AesManaged())
            {
                aes.Key = key; aes.IV = iv;
                aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                using (ICryptoTransform t = aes.CreateEncryptor())
                    cipher = t.TransformFinalBlock(data, 0, data.Length);
            }
            return MAGIC + "\n" + Convert.ToBase64String(salt) + "\n" +
                   Convert.ToBase64String(iv) + "\n" + Convert.ToBase64String(cipher);
        }

        public static string Decrypt(string blob, string password)
        {
            string[] p = (blob ?? "").Replace("\r", "")
                .Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length != 4 || p[0] != MAGIC)
                throw new InvalidDataException("不是有效的加密备份文件");
            byte[] salt = Convert.FromBase64String(p[1]);
            byte[] iv = Convert.FromBase64String(p[2]);
            byte[] cipher = Convert.FromBase64String(p[3]);
            Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(password, salt, ITER);
            byte[] key = kdf.GetBytes(32);
            byte[] data;
            using (AesManaged aes = new AesManaged())
            {
                aes.Key = key; aes.IV = iv;
                aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                using (ICryptoTransform t = aes.CreateDecryptor())
                    data = t.TransformFinalBlock(cipher, 0, cipher.Length);
            }
            string text = Encoding.UTF8.GetString(data);
            if (!text.StartsWith(PAYLOAD))
                throw new InvalidDataException("主密码错误，或备份文件已损坏");
            return text.Substring(PAYLOAD.Length);
        }
    }

    internal class PasswordDialog : Form
    {
        private TextBox t1 = new TextBox();
        private TextBox t2 = new TextBox();
        public string Password = "";

        public PasswordDialog(bool confirm, string title)
        {
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false;
            Text = title;
            Size = new Size(360, confirm ? 195 : 155);
            Font = new Font("Microsoft YaHei UI", 9f);

            Label l1 = new Label();
            l1.Text = "主密码（用于加密备份文件）：";
            l1.Left = 16; l1.Top = 16; l1.Width = 310; l1.Height = 20;
            t1.Left = 16; t1.Top = 40; t1.Width = 310; t1.UseSystemPasswordChar = true;
            Controls.Add(l1); Controls.Add(t1);

            int by = 78;
            if (confirm)
            {
                Label l2 = new Label();
                l2.Text = "再输入一次确认：";
                l2.Left = 16; l2.Top = 70; l2.Width = 310; l2.Height = 20;
                t2.Left = 16; t2.Top = 94; t2.Width = 310; t2.UseSystemPasswordChar = true;
                Controls.Add(l2); Controls.Add(t2);
                by = 132;
            }
            Button ok = new Button();
            ok.Text = "确定"; ok.Left = 160; ok.Top = by; ok.Width = 80;
            Button cancel = new Button();
            cancel.Text = "取消"; cancel.Left = 248; cancel.Top = by; cancel.Width = 80;
            ok.Click += delegate
            {
                if (t1.Text.Length == 0) { MessageBox.Show("主密码不能为空"); return; }
                if (confirm && t1.Text != t2.Text) { MessageBox.Show("两次输入不一致"); return; }
                Password = t1.Text;
                DialogResult = DialogResult.OK; Close();
            };
            cancel.Click += delegate { DialogResult = DialogResult.Cancel; Close(); };
            Controls.Add(ok); Controls.Add(cancel);
            AcceptButton = ok; CancelButton = cancel;
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try { Application.Run(new MainForm()); }
            catch (Exception ex)
            {
                try
                {
                    string p = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "error.log");
                    File.AppendAllText(p, DateTime.Now + "\r\n" + ex + "\r\n", Encoding.UTF8);
                }
                catch { }
                MessageBox.Show("启动出错，详情见 error.log：\r\n" + ex.Message, "错误",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    internal class MainForm : Form
    {
        private readonly string ConfigPath;
        private readonly string RdpPath;
        private readonly DataTable Table = new DataTable();
        private Config config = new Config();
        private bool configLoadOk = true;   // 配置损坏时置 false，禁止自动保存覆盖原文件
        private int badPasswords = 0;       // DPAPI 无法解密的密码台数

        private DataGridView grid;
        private ToolStripComboBox cmbGroup;
        private ToolStripTextBox txtSearch;
        private ToolStripStatusLabel statusLabel;

        private TrackBar trkSize;
        private Label lblSizeValue;
        private CheckBox chkFullscreen, chkConnBar, chkClipboard, chkDrives, chkPrinters;
        private CheckBox chkWallpaper, chkFont, chkAnim, chkComposition, chkAutoDetect, chkBypassGateway;
        private ComboBox cmbColor, cmbAudio, cmbSpeed, cmbAuth;
        private TextBox txtGateway;

        private bool dragging = false;
        private Point dragStart;

        // 远程桌面连接（mstsc.exe）的图标：窗体图标与标题栏图标共用；
        // 提取失败时回退到系统默认应用图标，不影响启动。
        private static readonly Icon RdpIcon = LoadRdpIcon();
        // 正在进行的 mstsc 连接，用于把「已连接」在进程退出后复位为「未连接」
        private readonly Dictionary<DataRow, Process> liveConnections = new Dictionary<DataRow, Process>();
        private bool probing = false;

        private static readonly string[] SizeNames = { "800 x 600", "1024 x 768", "1280 x 720", "1366 x 768", "1600 x 900", "1920 x 1080", "全屏" };
        private static readonly int[] SizeW = { 800, 1024, 1280, 1366, 1600, 1920, 0 };
        private static readonly int[] SizeH = { 600, 768, 720, 768, 900, 1080, 0 };

        public MainForm()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            ConfigPath = Path.Combine(baseDir, "servers.xml");
            RdpPath = Path.Combine(baseDir, "connection.rdp");

            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1010, 650);
            MinimumSize = new Size(1010, 650);
            MaximizeBox = false;
            // 无边框窗体没有系统描边：用 1px Padding 露出淡蓝底色作为窗体边框
            Padding = new Padding(1);
            BackColor = Color.FromArgb(170, 195, 225);
            Font = new Font("Microsoft YaHei UI", 9f);
            Text = "远程桌面连接管理";
            Icon = RdpIcon;

            BuildTable();
            BuildUi();
            LoadConfig();
            ApplyDisplayToUi();
            RefreshAll();
            if (badPasswords > 0)
                statusLabel.Text = "\u26A0 " + badPasswords +
                    " 台服务器密码无法解密（可能更换了 Windows 账户/机器）——请用「备份 \u25BE → 从加密备份恢复」或重新录入";
            KeyPreview = true;
            KeyDown += MainForm_KeyDown;
            FormClosing += delegate { ReadDisplayFromUi(); SaveConfig(); };
        }

        private void BuildTable()
        {
            // 可见列顺序即此处的添加顺序：序号 | 名称 | 服务器IP | 端口 | 状态 | 备注
            Table.Columns.Add("Seq", typeof(int));
            Table.Columns.Add("Name", typeof(string));
            Table.Columns.Add("Host", typeof(string));
            Table.Columns.Add("Port", typeof(int));
            Table.Columns.Add("Status", typeof(string));
            Table.Columns.Add("Note", typeof(string));
            // 以下为隐藏的承载列，供筛选 / 编辑 / 保存配置使用
            Table.Columns.Add("Category", typeof(string));
            Table.Columns.Add("User", typeof(string));
            Table.Columns.Add("PasswordEnc", typeof(string));
            Table.Columns.Add("Resolution", typeof(string));
            Table.Columns.Add("Admin", typeof(bool));
        }

        private static Icon LoadRdpIcon()
        {
            // exe 已通过 /win32icon 嵌入远程桌面连接图标，优先从自身提取，
            // 保证「资源管理器里的文件图标」与「运行时窗口图标」完全一致。
            string[] candidates = new string[] {
                Application.ExecutablePath,
                Environment.ExpandEnvironmentVariables("%WINDIR%\\System32\\mstsc.exe")
            };
            foreach (string p in candidates)
            {
                try
                {
                    if (string.IsNullOrEmpty(p) || !File.Exists(p)) continue;
                    Icon ic = Icon.ExtractAssociatedIcon(p);
                    if (ic != null) return ic;
                }
                catch { }
            }
            return SystemIcons.Application;
        }

        // ---------- 自定义标题栏 ----------
        private Panel BuildTitleBar()
        {
            Panel bar = new Panel();
            bar.Dock = DockStyle.Top;
            bar.Height = 62;
            bar.Paint += delegate(object s, PaintEventArgs e)
            {
                using (LinearGradientBrush br = new LinearGradientBrush(bar.ClientRectangle,
                    Color.FromArgb(206, 227, 250), Color.FromArgb(245, 250, 255), LinearGradientMode.Vertical))
                {
                    e.Graphics.FillRectangle(br, bar.ClientRectangle);
                }
                using (Pen p = new Pen(Color.FromArgb(170, 195, 225)))
                {
                    e.Graphics.DrawLine(p, 0, bar.Height - 1, bar.Width, bar.Height - 1);
                }
            };

            PictureBox pic = new PictureBox();
            pic.Image = RdpIcon.ToBitmap();
            pic.SizeMode = PictureBoxSizeMode.Zoom;
            pic.Location = new Point(12, 11);
            pic.Size = new Size(42, 42);
            pic.BackColor = Color.Transparent;
            bar.Controls.Add(pic);

            Label l1 = new Label();
            l1.Text = "远程桌面";
            l1.Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold);
            l1.ForeColor = Color.FromArgb(25, 70, 150);
            l1.BackColor = Color.Transparent;
            l1.Location = new Point(62, 8);
            l1.AutoSize = true;
            bar.Controls.Add(l1);

            Label l2 = new Label();
            l2.Text = "连接管理";
            l2.Font = new Font("Microsoft YaHei UI", 19f, FontStyle.Bold);
            l2.ForeColor = Color.FromArgb(20, 55, 165);
            l2.BackColor = Color.Transparent;
            l2.Location = new Point(60, 26);
            l2.AutoSize = true;
            bar.Controls.Add(l2);

            Button btnMin = MakeTitleButton("—", 34);
            btnMin.Location = new Point(bar.Width - 78, 14);
            btnMin.Click += delegate { WindowState = FormWindowState.Minimized; };
            btnMin.MouseEnter += delegate { btnMin.BackColor = Color.FromArgb(198, 224, 252); btnMin.ForeColor = Color.FromArgb(20, 55, 120); };
            btnMin.MouseLeave += delegate { btnMin.BackColor = Color.Transparent; btnMin.ForeColor = Color.FromArgb(60, 80, 110); };
            bar.Controls.Add(btnMin);

            Button btnClose = MakeTitleButton("×", 34);
            btnClose.Location = new Point(bar.Width - 42, 14);
            btnClose.Click += delegate { Close(); };
            bar.Controls.Add(btnClose);
            btnClose.MouseEnter += delegate { btnClose.BackColor = Color.FromArgb(220, 70, 70); btnClose.ForeColor = Color.White; };
            btnClose.MouseLeave += delegate { btnClose.BackColor = Color.Transparent; btnClose.ForeColor = Color.FromArgb(60, 80, 110); };

            // 构造时 bar.Width 还是默认值，等布局完成后按真实宽度摆正右上角按钮
            bar.Layout += delegate
            {
                int xMin = bar.Width - 78, xClose = bar.Width - 42;
                if (btnMin.Left != xMin) btnMin.Left = xMin;
                if (btnClose.Left != xClose) btnClose.Left = xClose;
            };

            // 纯托管拖动，无需 Win32 P/Invoke
            bar.MouseDown += delegate(object s, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left) { dragging = true; dragStart = e.Location; }
            };
            bar.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (dragging) Location = new Point(Left + e.X - dragStart.X, Top + e.Y - dragStart.Y);
            };
            bar.MouseUp += delegate { dragging = false; };
            return bar;
        }

        private static Button MakeTitleButton(string text, int w)
        {
            Button b = new Button();
            b.Text = text;
            b.Size = new Size(w, 28);
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.BackColor = Color.Transparent;
            b.ForeColor = Color.FromArgb(60, 80, 110);
            b.Font = new Font("Microsoft YaHei UI", 12f, FontStyle.Bold);
            b.Cursor = Cursors.Hand;
            return b;
        }

        // ---------- 工具栏 ----------
        private ToolStrip BuildToolStrip()
        {
            ToolStrip tool = new ToolStrip();
            tool.GripStyle = ToolStripGripStyle.Hidden;
            tool.Dock = DockStyle.Top;
            tool.Padding = new Padding(4, 2, 4, 2);
            tool.Items.Add(MakeBtn("新增", delegate { AddNew(); }));
            tool.Items.Add(MakeBtn("编辑", delegate { EditSelected(); }));
            tool.Items.Add(MakeBtn("删除", delegate { DeleteSelected(); }));
            tool.Items.Add(MakeBtn("连接服务器", delegate { ConnectSelected(); }));
            tool.Items.Add(new ToolStripSeparator());
            tool.Items.Add(MakeBtn("导入 CSV", delegate { ImportCsv(); }));
            tool.Items.Add(MakeBtn("导出 CSV", delegate { ExportCsv(); }));
            ToolStripDropDownButton bakMenu = new ToolStripDropDownButton("备份");
            bakMenu.DisplayStyle = ToolStripItemDisplayStyle.Text;
            bakMenu.ShowDropDownArrow = true;   // 只保留控件自带的这一个下拉箭头
            bakMenu.ToolTipText = "含密码的加密备份，可跨机器迁移";
            bakMenu.DropDownItems.Add(new ToolStripMenuItem("导出加密备份(含密码)", null,
                delegate { ExportBackup(); }));
            bakMenu.DropDownItems.Add(new ToolStripMenuItem("从加密备份恢复", null,
                delegate { ImportBackup(); }));
            tool.Items.Add(bakMenu);
            tool.Items.Add(MakeBtn("清除凭据", delegate { ClearCredential(); }));
            tool.Items.Add(new ToolStripSeparator());
            tool.Items.Add(MakeBtn("关于", delegate { ShowAbout(); }));
            tool.Items.Add(new ToolStripSeparator());
            tool.Items.Add(new ToolStripLabel("分组:"));
            cmbGroup = new ToolStripComboBox();
            cmbGroup.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbGroup.Width = 110;
            cmbGroup.SelectedIndexChanged += delegate { ApplyFilter(); };
            tool.Items.Add(cmbGroup);
            tool.Items.Add(new ToolStripLabel("搜索:"));
            txtSearch = new ToolStripTextBox();
            txtSearch.Width = 150;
            txtSearch.TextChanged += delegate { ApplyFilter(); };
            tool.Items.Add(txtSearch);
            return tool;
        }

        private static ToolStripButton MakeBtn(string text, EventHandler handler)
        {
            ToolStripButton b = new ToolStripButton(text);
            b.DisplayStyle = ToolStripItemDisplayStyle.Text;
            b.Click += handler;
            return b;
        }

        // ---------- 主界面 ----------
        private void BuildUi()
        {
            Panel titleBar = BuildTitleBar();
            ToolStrip tool = BuildToolStrip();
            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Padding = new Padding(6);
            split.BackColor = SystemColors.Control;
            // 不能在构造期设置 SplitterDistance / MinSize：此时 SplitContainer 的 Width
            // 还是默认的小值，设置 Panel2MinSize 会触发内部校验并抛出
            // "SplitterDistance 必须在 Panel1MinSize 和 Width - Panel2MinSize 之间"。
            // 等窗体 Shown（布局完成、真实宽度已确定）后再设，且每一步都做范围钳制，
            // 兼容 DPI 缩放与不同窗口宽度；try/catch 保证绝不会因此启动失败。
            Shown += delegate
            {
                try
                {
                    int w = split.Width - split.SplitterWidth;
                    if (w <= 0) return;
                    int p1 = Math.Min(300, w / 3);
                    int p2 = Math.Min(260, w / 4);
                    split.Panel1MinSize = p1;
                    split.Panel2MinSize = p2;
                    int max = w - p2;
                    split.SplitterDistance = Math.Max(p1, Math.Min(610, max));
                }
                catch { }
            };

            GroupBox gbList = new GroupBox();
            gbList.Text = "服务器列表";
            gbList.Dock = DockStyle.Fill;
            gbList.Padding = new Padding(6);

            grid = new DataGridView();
            grid.Dock = DockStyle.Fill;
            grid.ReadOnly = true;
            grid.AllowUserToAddRows = false;
            grid.AllowUserToDeleteRows = false;
            grid.AllowUserToResizeRows = false;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            grid.MultiSelect = false;
            grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            grid.RowHeadersVisible = false;
            grid.BackgroundColor = Color.White;
            grid.BorderStyle = BorderStyle.FixedSingle;
            grid.GridColor = Color.FromArgb(215, 220, 230);
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
            grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            grid.ColumnHeadersHeight = 30;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(226, 238, 252);
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(20, 55, 120);
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
            grid.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter;
            grid.RowsDefaultCellStyle.BackColor = Color.White;
            grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(246, 250, 254);
            grid.RowTemplate.Height = 26;
            grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(198, 224, 252);
            grid.DefaultCellStyle.SelectionForeColor = Color.FromArgb(20, 40, 80);
            grid.DefaultCellStyle.Padding = new Padding(4, 0, 4, 0);
            grid.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex >= 0) ConnectSelected();
            };
            // 状态列按实际连接 / 探测结果着色
            grid.CellFormatting += delegate(object s, DataGridViewCellFormattingEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex < 0 || e.ColumnIndex >= grid.Columns.Count) return;
                if (grid.Columns[e.ColumnIndex].Name != "Status") return;
                string v = Convert.ToString(e.Value);
                if (v == "在线" || v == "已连接") e.CellStyle.ForeColor = Color.FromArgb(0, 130, 60);
                else if (v == "离线" || v == "超时") e.CellStyle.ForeColor = Color.FromArgb(190, 60, 60);
                else if (v == "连接中") e.CellStyle.ForeColor = Color.FromArgb(20, 90, 190);
                else e.CellStyle.ForeColor = Color.Gray;
            };
            gbList.Controls.Add(grid);
            split.Panel1.Controls.Add(gbList);

            GroupBox gbOpt = new GroupBox();
            gbOpt.Text = "显示配置";
            gbOpt.Dock = DockStyle.Fill;
            gbOpt.Padding = new Padding(6);
            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            BuildOptionPages(tabs);
            gbOpt.Controls.Add(tabs);
            split.Panel2.Controls.Add(gbOpt);

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 48;
            bottom.BackColor = SystemColors.Control;
            bottom.Padding = new Padding(8);
            Button btnConn = new Button();
            btnConn.Text = "连接服务器";
            btnConn.Size = new Size(120, 30);
            btnConn.Location = new Point(bottom.Width - 268, 9);
            btnConn.Click += delegate { ConnectSelected(); };
            Button btnSave = new Button();
            btnSave.Text = "保存设置";
            btnSave.Size = new Size(110, 30);
            btnSave.Location = new Point(bottom.Width - 140, 9);
            btnSave.Click += delegate { ReadDisplayFromUi(); SaveConfig(); statusLabel.Text = "设置已保存"; };
            Button btnProbe = new Button();
            btnProbe.Text = "检测状态";
            btnProbe.Size = new Size(100, 30);
            btnProbe.Location = new Point(8, 9);
            btnProbe.Click += delegate { ProbeStatus(); };
            // 右下角的最小化按钮已按需求移除；右上角标题栏的最小化按钮保留
            bottom.Controls.Add(btnProbe);
            bottom.Controls.Add(btnConn);
            bottom.Controls.Add(btnSave);

            // 同上：等 bottom 布局完成后按真实宽度摆正右侧两个按钮
            bottom.Layout += delegate
            {
                int a = bottom.Width - 268, b = bottom.Width - 140;
                if (btnProbe.Left != 8) btnProbe.Left = 8;
                if (btnConn.Left != a) btnConn.Left = a;
                if (btnSave.Left != b) btnSave.Left = b;
            };

            StatusStrip status = new StatusStrip();
            status.Dock = DockStyle.Bottom;
            statusLabel = new ToolStripStatusLabel("就绪");
            status.Items.Add(statusLabel);

            // Dock.Fill first, then Bottom, then Top (reverse processing order)
            Controls.Add(split);
            Controls.Add(status);
            Controls.Add(bottom);
            Controls.Add(tool);
            Controls.Add(titleBar);
        }

        // ---------- 右侧四个选项卡 ----------
        private void BuildOptionPages(TabControl tabs)
        {
            TabPage p1 = new TabPage("显示");
            Label desc = new Label();
            desc.Text = "选择远程桌面的大小。将滑块拖动到最右边来使用全屏。";
            desc.Location = new Point(14, 12); desc.Size = new Size(310, 34);
            p1.Controls.Add(desc);

            Label small = new Label(); small.Text = "小"; small.Location = new Point(14, 54); small.AutoSize = true;
            Label big = new Label(); big.Text = "大"; big.Location = new Point(300, 54); big.AutoSize = true;
            p1.Controls.Add(small); p1.Controls.Add(big);

            trkSize = new TrackBar();
            trkSize.Minimum = 0; trkSize.Maximum = 6; trkSize.Value = 3;
            trkSize.TickStyle = TickStyle.BottomRight;
            trkSize.Location = new Point(30, 70); trkSize.Size = new Size(275, 42);
            trkSize.ValueChanged += delegate
            {
                lblSizeValue.Text = SizeNames[trkSize.Value] + (trkSize.Value == 6 ? "" : " 像素");
            };
            p1.Controls.Add(trkSize);

            lblSizeValue = new Label();
            lblSizeValue.Text = "1366 x 768 像素";
            lblSizeValue.Location = new Point(14, 112); lblSizeValue.Size = new Size(310, 20);
            lblSizeValue.TextAlign = ContentAlignment.MiddleCenter;
            p1.Controls.Add(lblSizeValue);

            chkFullscreen = new CheckBox();
            chkFullscreen.Text = "全屏/将我的所有监视器用于远程会话";
            chkFullscreen.Location = new Point(14, 140); chkFullscreen.Size = new Size(320, 22);
            // 滑块与「全屏 / 所有监视器」复选框彼此独立，互不自动改动
            p1.Controls.Add(chkFullscreen);

            GroupBox gbColor = new GroupBox();
            gbColor.Text = "颜色"; gbColor.Location = new Point(14, 174); gbColor.Size = new Size(320, 84);
            Label lc = new Label(); lc.Text = "选择远程会话的颜色深度。";
            lc.Location = new Point(12, 22); lc.Size = new Size(290, 20); gbColor.Controls.Add(lc);
            cmbColor = new ComboBox();
            cmbColor.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbColor.Items.AddRange(new object[] { "最高质量(32 位)", "高(24 位)", "中(16 位)", "低(8 位)" });
            cmbColor.SelectedIndex = 0;
            cmbColor.Location = new Point(12, 46); cmbColor.Size = new Size(230, 24); gbColor.Controls.Add(cmbColor);
            p1.Controls.Add(gbColor);

            chkConnBar = new CheckBox();
            chkConnBar.Text = "全屏显示时显示连接栏";
            chkConnBar.Checked = true;
            chkConnBar.Location = new Point(14, 268); chkConnBar.Size = new Size(320, 22);
            p1.Controls.Add(chkConnBar);
            tabs.TabPages.Add(p1);

            TabPage p2 = new TabPage("本地资源");
            Label la = new Label(); la.Text = "远程音频设置 — 配置远程音频播放。";
            la.Location = new Point(14, 14); la.Size = new Size(310, 22); p2.Controls.Add(la);
            cmbAudio = new ComboBox();
            cmbAudio.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbAudio.Items.AddRange(new object[] { "在此计算机上播放", "不播放", "在远程计算机上播放" });
            cmbAudio.SelectedIndex = 0;
            cmbAudio.Location = new Point(14, 40); cmbAudio.Size = new Size(280, 24); p2.Controls.Add(cmbAudio);
            Label lr = new Label(); lr.Text = "选择要在远程会话中使用的这台计算机上的设备和资源。";
            lr.Location = new Point(14, 82); lr.Size = new Size(310, 34); p2.Controls.Add(lr);
            chkClipboard = AddCheck(p2, "剪贴板", 124, true);
            chkDrives = AddCheck(p2, "磁盘驱动器", 150, false);
            chkPrinters = AddCheck(p2, "打印机", 176, false);
            tabs.TabPages.Add(p2);

            TabPage p3 = new TabPage("体验");
            Label ls = new Label(); ls.Text = "选择连接速度来优化性能。";
            ls.Location = new Point(14, 14); ls.Size = new Size(310, 22); p3.Controls.Add(ls);
            cmbSpeed = new ComboBox();
            cmbSpeed.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbSpeed.Items.AddRange(new object[] { "调制解调器(56 Kbps)", "低带宽", "卫星", "宽带", "广域网(WAN)", "局域网(LAN)", "自动检测连接质量" });
            cmbSpeed.SelectedIndex = 5;
            cmbSpeed.Location = new Point(14, 40); cmbSpeed.Size = new Size(280, 24); p3.Controls.Add(cmbSpeed);
            chkWallpaper = AddCheck(p3, "桌面背景", 84, false);
            chkFont = AddCheck(p3, "字体平滑", 110, true);
            chkAnim = AddCheck(p3, "菜单和窗口动画", 136, true);
            chkComposition = AddCheck(p3, "桌面合成", 162, false);
            chkAutoDetect = AddCheck(p3, "自动检测连接质量", 188, true);
            tabs.TabPages.Add(p3);

            TabPage p4 = new TabPage("高级");
            Label lh = new Label(); lh.Text = "如果服务器身份验证失败:";
            lh.Location = new Point(14, 14); lh.Size = new Size(310, 22); p4.Controls.Add(lh);
            cmbAuth = new ComboBox();
            cmbAuth.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbAuth.Items.AddRange(new object[] { "警告我", "连接且不警告我", "不连接" });
            cmbAuth.SelectedIndex = 0;
            cmbAuth.Location = new Point(14, 40); cmbAuth.Size = new Size(280, 24); p4.Controls.Add(cmbAuth);
            Label lg = new Label(); lg.Text = "RD 网关服务器设置 — 服务器名:";
            lg.Location = new Point(14, 84); lg.Size = new Size(310, 22); p4.Controls.Add(lg);
            txtGateway = new TextBox();
            txtGateway.Location = new Point(14, 108); txtGateway.Size = new Size(280, 24); p4.Controls.Add(txtGateway);
            chkBypassGateway = AddCheck(p4, "不对本地地址使用 RD 网关服务器", 146, true);
            tabs.TabPages.Add(p4);
        }

        private static CheckBox AddCheck(Control parent, string text, int top, bool checkedValue)
        {
            CheckBox c = new CheckBox();
            c.Text = text; c.Location = new Point(14, top); c.Size = new Size(310, 22);
            c.Checked = checkedValue;
            parent.Controls.Add(c);
            return c;
        }

        // ---------- 显示配置 <-> 配置对象 ----------
        private void ApplyDisplayToUi()
        {
            DisplaySettings d = config.Display;
            if (d == null) { config.Display = new DisplaySettings(); d = config.Display; }
            trkSize.Value = Math.Max(0, Math.Min(6, d.SizeIndex));
            chkFullscreen.Checked = d.Fullscreen;
            chkConnBar.Checked = d.ShowConnectionBar;
            cmbColor.SelectedIndex = ColorIndex(d.ColorDepth);
            cmbAudio.SelectedIndex = Math.Max(0, Math.Min(2, d.AudioMode));
            chkClipboard.Checked = d.Clipboard;
            chkDrives.Checked = d.Drives;
            chkPrinters.Checked = d.Printers;
            cmbSpeed.SelectedIndex = Math.Max(0, Math.Min(6, d.ConnectionType - 1));
            chkWallpaper.Checked = d.DesktopBackground;
            chkFont.Checked = d.FontSmoothing;
            chkAnim.Checked = d.MenuAnimation;
            chkComposition.Checked = d.DesktopComposition;
            chkAutoDetect.Checked = d.AutoDetect;
            cmbAuth.SelectedIndex = Math.Max(0, Math.Min(2, d.AuthLevel));
            txtGateway.Text = d.Gateway ?? "";
            chkBypassGateway.Checked = d.BypassGatewayForLocal;
        }

        private void ReadDisplayFromUi()
        {
            DisplaySettings d = config.Display;
            if (d == null) { d = new DisplaySettings(); config.Display = d; }
            d.SizeIndex = trkSize.Value;
            d.Fullscreen = chkFullscreen.Checked;
            d.MultiMonitor = chkFullscreen.Checked;
            d.ColorDepth = ColorValue(cmbColor.SelectedIndex);
            d.ShowConnectionBar = chkConnBar.Checked;
            d.AudioMode = cmbAudio.SelectedIndex;
            d.Clipboard = chkClipboard.Checked;
            d.Drives = chkDrives.Checked;
            d.Printers = chkPrinters.Checked;
            d.ConnectionType = cmbSpeed.SelectedIndex + 1;
            d.DesktopBackground = chkWallpaper.Checked;
            d.FontSmoothing = chkFont.Checked;
            d.MenuAnimation = chkAnim.Checked;
            d.DesktopComposition = chkComposition.Checked;
            d.AutoDetect = chkAutoDetect.Checked;
            d.AuthLevel = cmbAuth.SelectedIndex;
            d.Gateway = txtGateway.Text.Trim();
            d.BypassGatewayForLocal = chkBypassGateway.Checked;
        }

        private static int ColorIndex(int bits)
        {
            if (bits >= 32) return 0;
            if (bits >= 24) return 1;
            if (bits >= 16) return 2;
            return 3;
        }
        private static int ColorValue(int idx)
        {
            if (idx == 0) return 32;
            if (idx == 1) return 24;
            if (idx == 2) return 16;
            return 8;
        }

        // ---------- 数据 ----------
        private void LoadConfig()
        {
            config = new Config();
            configLoadOk = true;
            badPasswords = 0;

            // 依次尝试主文件与 3 份轮转备份，取第一份能正常反序列化的
            string[] tries = new string[] {
                ConfigPath, ConfigPath + ".bak1", ConfigPath + ".bak2", ConfigPath + ".bak3" };
            string used = null;
            for (int i = 0; i < tries.Length; i++)
            {
                if (!File.Exists(tries[i])) continue;
                try
                {
                    XmlSerializer ser = new XmlSerializer(typeof(Config));
                    using (FileStream fs = File.OpenRead(tries[i])) config = (Config)ser.Deserialize(fs);
                    used = tries[i];
                    break;
                }
                catch { config = new Config(); }
            }

            if (used == null && File.Exists(ConfigPath))
            {
                // 主文件和所有备份都读不出来：进入只读保护，绝不拿空配置自动覆写
                configLoadOk = false;
                MessageBox.Show(
                    "配置文件损坏，且没有可用的自动备份。\r\n\r\n" +
                    "为防止覆盖原文件，程序已进入只读模式：本次启动不会保存任何修改。\r\n" +
                    "请先手工修复，或用「备份 \u25BE → 从加密备份恢复」。\r\n\r\n配置文件：" + ConfigPath,
                    "配置读取失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else if (used != null && used != ConfigPath)
            {
                MessageBox.Show(
                    "主配置文件读取失败，已自动从备份恢复：\r\n" + Path.GetFileName(used) +
                    "\r\n\r\n共 " + ((config.Servers == null) ? 0 : config.Servers.Count) + " 台服务器。",
                    "已从备份恢复", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            if (config == null) config = new Config();
            if (config.Servers == null) config.Servers = new List<ServerEntry>();
            if (config.Display == null) config.Display = new DisplaySettings();
            Table.Rows.Clear();
            foreach (ServerEntry s in config.Servers)
            {
                if (!string.IsNullOrEmpty(s.PasswordEnc) && Crypto.Unprotect(s.PasswordEnc).Length == 0)
                    badPasswords++;
                AddRow(s);
            }
        }

        private void SaveConfig()
        {
            if (!configLoadOk)
            {
                if (statusLabel != null) statusLabel.Text = "\u26A0 配置损坏，已禁止保存（防止覆盖原文件）";
                return;
            }
            try
            {
                if (config.Display == null) config.Display = new DisplaySettings();
                config.Servers = new List<ServerEntry>();
                foreach (DataRow r in Table.Rows) config.Servers.Add(RowToEntry(r));

                XmlSerializer ser = new XmlSerializer(typeof(Config));
                string tmp = ConfigPath + ".tmp";
                using (FileStream fs = File.Create(tmp)) ser.Serialize(fs, config);

                string b1 = ConfigPath + ".bak1", b2 = ConfigPath + ".bak2", b3 = ConfigPath + ".bak3";
                try
                {
                    // 先轮转旧备份，再用原子替换把原文件另存为 bak1
                    if (File.Exists(b3)) File.Delete(b3);
                    if (File.Exists(b2)) File.Move(b2, b3);
                    if (File.Exists(b1)) File.Move(b1, b2);
                    if (File.Exists(ConfigPath)) File.Replace(tmp, ConfigPath, b1);
                    else File.Move(tmp, ConfigPath);
                }
                catch
                {
                    // File.Replace 不可用时退化：先留备份再覆写
                    if (File.Exists(ConfigPath)) File.Copy(ConfigPath, b1, true);
                    File.Copy(tmp, ConfigPath, true);
                    File.Delete(tmp);
                }
                if (File.Exists(tmp)) File.Delete(tmp);
            }
            catch (Exception ex)
            {
                MessageBox.Show("配置保存失败（程序所在目录不可写）：\r\n" + ex.Message +
                    "\r\n\r\n绿色软件请把本程序放在有写权限的文件夹中，不要放在受保护的系统目录。",
                    "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void AddRow(ServerEntry s)
        {
            DataRow r = Table.NewRow();
            r["Seq"] = 0;
            r["Status"] = "未连接";
            r["Host"] = s.Host ?? "";
            r["Port"] = (s.Port > 0) ? s.Port : 3389;
            r["Note"] = s.Note ?? "";
            r["Category"] = s.Category ?? "";
            r["Name"] = s.Name ?? "";
            r["User"] = s.User ?? "";
            r["PasswordEnc"] = s.PasswordEnc ?? "";
            r["Resolution"] = string.IsNullOrEmpty(s.Resolution) ? "Default" : s.Resolution;
            r["Admin"] = s.Admin;
            Table.Rows.Add(r);
        }

        private static ServerEntry RowToEntry(DataRow r)
        {
            ServerEntry s = new ServerEntry();
            s.Host = Convert.ToString(r["Host"]);
            s.Port = Convert.ToInt32(r["Port"]);
            s.Note = Convert.ToString(r["Note"]);
            s.Category = Convert.ToString(r["Category"]);
            s.Name = Convert.ToString(r["Name"]);
            s.User = Convert.ToString(r["User"]);
            s.PasswordEnc = Convert.ToString(r["PasswordEnc"]);
            s.Resolution = Convert.ToString(r["Resolution"]);
            s.Admin = Convert.ToBoolean(r["Admin"]);
            return s;
        }

        // ---------- 列表 / 过滤 ----------
        private void RefreshAll()
        {
            RefreshGroups();
            RefreshGrid();
        }

        private void RefreshGroups()
        {
            string old = (cmbGroup.SelectedItem == null) ? "全部" : cmbGroup.SelectedItem.ToString();
            cmbGroup.Items.Clear();
            cmbGroup.Items.Add("全部");
            List<string> gs = new List<string>();
            foreach (DataRow r in Table.Rows)
            {
                string g = Convert.ToString(r["Category"]);
                if (g.Length > 0 && !gs.Contains(g)) gs.Add(g);
            }
            gs.Sort();
            foreach (string g in gs) cmbGroup.Items.Add(g);
            int idx = cmbGroup.Items.IndexOf(old);
            cmbGroup.SelectedIndex = (idx >= 0) ? idx : 0;
        }

        private void RefreshGrid()
        {
            grid.DataSource = null;
            grid.DataSource = Table;
            foreach (DataGridViewColumn c in grid.Columns)
            {
                switch (c.Name)
                {
                    case "Seq": c.HeaderText = "序号"; c.FillWeight = 28; c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter; break;
                    case "Name": c.HeaderText = "名称"; c.FillWeight = 65; break;
                    case "Host": c.HeaderText = "服务器IP"; c.FillWeight = 85; break;
                    case "Port": c.HeaderText = "端口"; c.FillWeight = 32; c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter; break;
                    case "Status": c.HeaderText = "状态"; c.FillWeight = 45; c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter; break;
                    case "Note": c.HeaderText = "备注"; c.FillWeight = 70; break;
                    default: c.Visible = false; break;
                }
            }
            ApplyFilter();
        }

        private void ApplyFilter()
        {
            List<string> parts = new List<string>();
            string q = (txtSearch.Text ?? "").Trim().Replace("'", "''");
            if (q.Length > 0)
                parts.Add("(Host LIKE '%" + q + "%' OR Note LIKE '%" + q + "%' OR Name LIKE '%" + q + "%' OR User LIKE '%" + q + "%')");
            string g = (cmbGroup.SelectedItem == null) ? "全部" : cmbGroup.SelectedItem.ToString();
            if (g != "全部") parts.Add("Category = '" + g.Replace("'", "''") + "'");
            Table.DefaultView.RowFilter = string.Join(" AND ", parts.ToArray());
            int i = 1;
            foreach (DataRowView rv in Table.DefaultView) rv["Seq"] = i++;
            statusLabel.Text = "共 " + Table.Rows.Count + " 台，当前显示 " + grid.Rows.Count + " 台";
        }

        private DataRow GetSelectedRow()
        {
            if (grid.SelectedRows.Count == 0) return null;
            DataRowView drv = grid.SelectedRows[0].DataBoundItem as DataRowView;
            return (drv == null) ? null : drv.Row;
        }

        // ---------- 增删改 ----------
        private void AddNew()
        {
            using (EditorForm dlg = new EditorForm(null))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                AddRow(dlg.GetResult());
                RefreshAll();
                SaveConfig();
                statusLabel.Text = "已新增";
            }
        }

        private void EditSelected()
        {
            DataRow r = GetSelectedRow();
            if (r == null) return;
            using (EditorForm dlg = new EditorForm(RowToEntry(r)))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                ServerEntry s = dlg.GetResult();
                r["Host"] = s.Host; r["Port"] = s.Port; r["Note"] = s.Note;
                r["Category"] = s.Category; r["Name"] = s.Name;
                r["User"] = s.User; r["PasswordEnc"] = s.PasswordEnc;
                r["Resolution"] = s.Resolution; r["Admin"] = s.Admin;
                RefreshAll(); SaveConfig(); statusLabel.Text = "已保存修改";
            }
        }

        private void DeleteSelected()
        {
            DataRow r = GetSelectedRow();
            if (r == null) return;
            if (MessageBox.Show("删除「" + Convert.ToString(r["Host"]) + "」？", "确认",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Table.Rows.Remove(r);
            RefreshAll(); SaveConfig(); statusLabel.Text = "已删除";
        }

        // ---------- 状态检测（仅用户点击时发起，程序不主动联网） ----------
        private void ProbeStatus()
        {
            if (probing) return;
            List<DataRow> rows = new List<DataRow>();
            foreach (DataRow r in Table.Rows)
                if (!liveConnections.ContainsKey(r)) rows.Add(r);
            if (rows.Count == 0) { statusLabel.Text = "没有需要检测的服务器"; return; }
            probing = true;
            statusLabel.Text = "正在检测 " + rows.Count + " 台服务器的端口连通性 ...";
            ThreadPool.QueueUserWorkItem(delegate
            {
                foreach (DataRow rr in rows)
                {
                    string host = Convert.ToString(rr["Host"]).Trim();
                    int port;
                    try { port = Convert.ToInt32(rr["Port"]); } catch { port = 3389; }
                    string result = TcpProbe(host, port);
                    DataRow target = rr;
                    try
                    {
                        if (IsHandleCreated)
                            BeginInvoke(new MethodInvoker(delegate
                            {
                                try
                                {
                                    if (target.RowState != DataRowState.Detached)
                                        target["Status"] = result;
                                }
                                catch { }
                            }));
                    }
                    catch { }
                }
                try
                {
                    if (IsHandleCreated)
                        BeginInvoke(new MethodInvoker(delegate
                        {
                            probing = false;
                            statusLabel.Text = "状态检测完成";
                        }));
                }
                catch { probing = false; }
            });
        }

        private static string TcpProbe(string host, int port)
        {
            if (host.Length == 0) return "离线";
            try
            {
                using (TcpClient c = new TcpClient())
                {
                    IAsyncResult ar = c.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(1200, false)) return "超时";
                    c.EndConnect(ar);
                    return "在线";
                }
            }
            catch { return "离线"; }
        }

        // ---------- 连接 ----------
        private void ConnectSelected()
        {
            DataRow r = GetSelectedRow();
            if (r == null) { statusLabel.Text = "请先选择一台服务器"; return; }
            ServerEntry s = RowToEntry(r);
            string host = s.Host.Trim();
            if (host.Length == 0) return;
            ReadDisplayFromUi();

            string pass = Crypto.Unprotect(s.PasswordEnc);
            if (pass.Length > 0)
            {
                RunHidden("cmdkey.exe", "/generic:TERMSRV/" + host + " /user:\"" + s.User + "\" /pass:\"" + pass + "\"");
                if (s.Port != 3389)
                    RunHidden("cmdkey.exe", "/generic:TERMSRV/" + host + ":" + s.Port + " /user:\"" + s.User + "\" /pass:\"" + pass + "\"");
            }

            try
            {
                File.WriteAllText(RdpPath, BuildRdp(s), new UTF8Encoding(false));
                r["Status"] = "连接中";
                ProcessStartInfo psi = new ProcessStartInfo("mstsc.exe", "\"" + RdpPath + "\"");
                psi.UseShellExecute = false;
                Process p = Process.Start(psi);
                DataRow row = r;
                if (p != null)
                {
                    r["Status"] = "已连接";
                    p.EnableRaisingEvents = true;
                    liveConnections[row] = p;
                    p.Exited += delegate
                    {
                        try
                        {
                            BeginInvoke(new MethodInvoker(delegate
                            {
                                Process cur;
                                if (liveConnections.TryGetValue(row, out cur) && cur == p)
                                {
                                    liveConnections.Remove(row);
                                    if (row.RowState != DataRowState.Detached) row["Status"] = "未连接";
                                }
                            }));
                        }
                        catch { }
                    };
                }
                statusLabel.Text = "已启动连接：" + ((s.Port != 3389) ? (host + ":" + s.Port) : host);
            }
            catch (Exception ex)
            {
                r["Status"] = "未连接";
                MessageBox.Show("无法启动 mstsc：\r\n" + ex.Message, "错误",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private string BuildRdp(ServerEntry s)
        {
            DisplaySettings d = config.Display;
            if (d == null) d = new DisplaySettings();
            string addr = (s.Port != 3389) ? (s.Host + ":" + s.Port) : s.Host;
            int idx = Math.Max(0, Math.Min(6, d.SizeIndex));
            bool full = d.Fullscreen || idx >= 6 || s.Resolution == "Fullscreen";

            int w = SizeW[idx];
            int h = SizeH[idx];
            Match m = Regex.Match(s.Resolution, @"^(\d+)x(\d+)$");
            if (m.Success && !full)
            {
                w = int.Parse(m.Groups[1].Value);
                h = int.Parse(m.Groups[2].Value);
            }
            if (w <= 0) { w = 1366; h = 768; }

            StringBuilder b = new StringBuilder();
            b.AppendLine("full address:s:" + addr);
            if (s.User.Length > 0) b.AppendLine("username:s:" + s.User);
            b.AppendLine("screen mode id:i:" + (full ? "2" : "1"));
            b.AppendLine("desktopwidth:i:" + w);
            b.AppendLine("desktopheight:i:" + h);
            b.AppendLine("session bpp:i:" + d.ColorDepth);
            b.AppendLine("use multimon:i:" + (d.MultiMonitor ? "1" : "0"));
            b.AppendLine("displayconnectionbar:i:" + (d.ShowConnectionBar ? "1" : "0"));
            b.AppendLine("audiomode:i:" + d.AudioMode);
            b.AppendLine("redirectclipboard:i:" + (d.Clipboard ? "1" : "0"));
            b.AppendLine("redirectdrives:i:" + (d.Drives ? "1" : "0"));
            b.AppendLine("redirectprinters:i:" + (d.Printers ? "1" : "0"));
            b.AppendLine("connection type:i:" + (d.AutoDetect ? 7 : d.ConnectionType));
            b.AppendLine("disable wallpaper:i:" + (d.DesktopBackground ? "0" : "1"));
            b.AppendLine("allow font smoothing:i:" + (d.FontSmoothing ? "1" : "0"));
            b.AppendLine("disable menu anims:i:" + (d.MenuAnimation ? "0" : "1"));
            b.AppendLine("disable desktop composition:i:" + (d.DesktopComposition ? "1" : "0"));
            b.AppendLine("disable themes:i:" + (d.MenuAnimation ? "0" : "1"));
            b.AppendLine("autoreconnection enabled:i:1");
            b.AppendLine("authentication level:i:" + d.AuthLevel);
            if (d.Gateway.Length > 0)
            {
                b.AppendLine("gatewayhostname:s:" + d.Gateway);
                b.AppendLine("gatewayusagemethod:i:1");
                b.AppendLine("gatewaycredentialssource:i:4");
                b.AppendLine("gatewayprofileusagemethod:i:" + (d.BypassGatewayForLocal ? "0" : "1"));
            }
            if (s.Admin) b.AppendLine("administrative session:i:1");
            return b.ToString();
        }

        private static void RunHidden(string exe, string args)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi)) { if (p != null) p.WaitForExit(3000); }
            }
            catch { }
        }

        private void ClearCredential()
        {
            DataRow r = GetSelectedRow();
            if (r == null) return;
            string host = Convert.ToString(r["Host"]).Trim();
            RunHidden("cmdkey.exe", "/delete:TERMSRV/" + host);
            statusLabel.Text = "已清除 " + host + " 的已存凭据";
        }

        // ---------- 加密备份 / 恢复 ----------
        private BackupData BuildBackupData()
        {
            BackupData bd = new BackupData();
            bd.Created = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            bd.Display = config.Display ?? new DisplaySettings();
            foreach (DataRow r in Table.Rows)
            {
                ServerEntry s = RowToEntry(r);
                BackupServer b = new BackupServer();
                b.Name = s.Name; b.Category = s.Category; b.Host = s.Host; b.Port = s.Port;
                b.User = s.User; b.Note = s.Note;
                b.Resolution = s.Resolution; b.Admin = s.Admin;
                b.Password = Crypto.Unprotect(s.PasswordEnc);
                bd.Servers.Add(b);
            }
            return bd;
        }

        private void ExportBackup()
        {
            if (Table.Rows.Count == 0) { MessageBox.Show("列表为空，无需备份"); return; }
            using (PasswordDialog dlg = new PasswordDialog(true, "设置备份主密码"))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Filter = "加密备份|*.rdpbak";
                    sfd.FileName = "RdpManager-备份-" + DateTime.Now.ToString("yyyyMMdd") + ".rdpbak";
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;
                    try
                    {
                        XmlSerializer ser = new XmlSerializer(typeof(BackupData));
                        string xml;
                        using (StringWriter sw = new StringWriter())
                        {
                            ser.Serialize(sw, BuildBackupData());
                            xml = sw.ToString();
                        }
                        File.WriteAllText(sfd.FileName,
                            BackupCrypto.Encrypt(xml, dlg.Password), new UTF8Encoding(false));
                        statusLabel.Text = "已导出加密备份：" + Table.Rows.Count + " 台服务器（含密码）";
                        MessageBox.Show(
                            "备份已保存。\r\n\r\n该文件用你设置的主密码加密，内含明文密码，请妥善保管；\r\n恢复时需要同一个主密码。",
                            "备份完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show("备份失败：\r\n" + ex.Message, "错误",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private void ImportBackup()
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = "加密备份|*.rdpbak|所有文件|*.*";
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                using (PasswordDialog dlg = new PasswordDialog(false, "输入备份主密码"))
                {
                    if (dlg.ShowDialog(this) != DialogResult.OK) return;
                    try
                    {
                        string blob = File.ReadAllText(ofd.FileName, Encoding.UTF8);
                        string xml = BackupCrypto.Decrypt(blob, dlg.Password);
                        XmlSerializer ser = new XmlSerializer(typeof(BackupData));
                        BackupData bd;
                        using (StringReader sr = new StringReader(xml))
                            bd = (BackupData)ser.Deserialize(sr);
                        if (bd == null || bd.Servers == null)
                            throw new InvalidDataException("备份内容为空");

                        DialogResult mode = MessageBox.Show(
                            "备份含 " + bd.Servers.Count + " 台服务器（含密码）。\r\n\r\n" +
                            "【是】替换当前全部列表\r\n" +
                            "【否】合并追加（跳过同 IP+端口）\r\n" +
                            "【取消】放弃",
                            "恢复方式", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                        if (mode == DialogResult.Cancel) return;

                        if (mode == DialogResult.Yes) Table.Rows.Clear();
                        int n = 0;
                        foreach (BackupServer b in bd.Servers)
                        {
                            if (mode == DialogResult.No)
                            {
                                bool dup = false;
                                foreach (DataRow r in Table.Rows)
                                    if (Convert.ToString(r["Host"]) == b.Host &&
                                        Convert.ToInt32(r["Port"]) == b.Port) { dup = true; break; }
                                if (dup) continue;
                            }
                            ServerEntry se = new ServerEntry();
                            se.Name = b.Name; se.Category = b.Category;
                            se.Host = b.Host; se.Port = b.Port;
                            se.User = b.User; se.Note = b.Note;
                            se.Resolution = b.Resolution; se.Admin = b.Admin;
                            se.PasswordEnc = Crypto.Protect(b.Password);  // 本机 DPAPI 重新加密
                            AddRow(se); n++;
                        }
                        if (bd.Display != null) config.Display = bd.Display;
                        configLoadOk = true;
                        RefreshAll();
                        ApplyDisplayToUi();
                        SaveConfig();
                        statusLabel.Text = "已从加密备份恢复 " + n +
                            " 台服务器（密码已用本机 DPAPI 重新加密）";
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show("恢复失败：\r\n" + ex.Message +
                            "\r\n\r\n请确认主密码正确、文件未损坏。",
                            "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        // ---------- CSV / 杂项 ----------
        private void ImportCsv()
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = "CSV 文件|*.csv|所有文件|*.*";
                ofd.Title = "导入（列：Name,Category,Host,Port,User,Note）";
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    string[] lines = File.ReadAllLines(ofd.FileName, Encoding.UTF8);
                    int n = 0;
                    for (int i = 1; i < lines.Length; i++)
                    {
                        if (string.IsNullOrWhiteSpace(lines[i])) continue;
                        string[] f = SplitCsv(lines[i]);
                        if (f.Length < 3 || string.IsNullOrWhiteSpace(f[2])) continue;
                        ServerEntry s = new ServerEntry();
                        s.Name = f.Length > 0 ? f[0] : "";
                        s.Category = (f.Length > 1 && f[1].Length > 0) ? f[1] : "默认分组";
                        s.Host = f[2].Trim();
                        int port;
                        s.Port = (f.Length > 3 && int.TryParse(f[3], out port)) ? port : 3389;
                        s.User = f.Length > 4 ? f[4] : "";
                        s.Note = f.Length > 5 ? f[5] : "";
                        AddRow(s); n++;
                    }
                    RefreshAll(); SaveConfig(); statusLabel.Text = "已导入 " + n + " 条记录";
                }
                catch (Exception ex)
                {
                    MessageBox.Show("导入失败：\r\n" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void ExportCsv()
        {
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "CSV 文件|*.csv"; sfd.FileName = "servers.csv";
                if (sfd.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine("Name,Category,Host,Port,User,Note");
                    foreach (DataRow r in Table.Rows)
                    {
                        sb.Append(Esc(Convert.ToString(r["Name"]))).Append(',')
                          .Append(Esc(Convert.ToString(r["Category"]))).Append(',')
                          .Append(Esc(Convert.ToString(r["Host"]))).Append(',')
                          .Append(Convert.ToInt32(r["Port"])).Append(',')
                          .Append(Esc(Convert.ToString(r["User"]))).Append(',')
                          .AppendLine(Esc(Convert.ToString(r["Note"])));
                    }
                    File.WriteAllText(sfd.FileName, sb.ToString(), new UTF8Encoding(true));
                    statusLabel.Text = "已导出（不含密码）";
                }
                catch (Exception ex)
                {
                    MessageBox.Show("导出失败：\r\n" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private static string Esc(string s) { return "\"" + (s ?? "").Replace("\"", "\"\"") + "\""; }

        private static string[] SplitCsv(string line)
        {
            List<string> list = new List<string>();
            StringBuilder sb = new StringBuilder();
            bool quoted = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"')
                {
                    if (quoted && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else quoted = !quoted;
                }
                else if (c == ',' && !quoted) { list.Add(sb.ToString()); sb.Length = 0; }
                else sb.Append(c);
            }
            list.Add(sb.ToString());
            return list.ToArray();
        }

        private void ShowAbout()
        {
            MessageBox.Show(
                "远程桌面连接管理 1.1.0.7\r\n\r\n" +
                "· 只管理服务器列表并调用系统自带 mstsc.exe\r\n" +
                "· 无广告、无推广链接；不主动联网，仅点击「检测状态」时探测端口\r\n" +
                "· 不写注册表、不装服务或启动项、不向系统目录释放文件\r\n" +
                "· 配置 servers.xml 与连接参数 connection.rdp 均在程序目录内\r\n" +
                "· 密码在编辑界面明文显示，配置文件中仍用 Windows DPAPI 加密保存（可清除凭据）\r\n" +
                "· servers.xml 采用原子写入，并保留最近 3 份 .bak 备份\r\n" +
                "· 「备份 ▾」可导出/恢复含密码的加密备份（主密码加密，可跨机器迁移）\r\n" +
                "· 标准 .NET WinForms，无壳无混淆，源码可自行修改\r\n" +
                "· 已声明高 DPI 感知，系统缩放显示时文字不发虚\r\n\r\n" +
                "程序目录：" + AppDomain.CurrentDomain.BaseDirectory + "\r\n" +
                "配置文件：" + ConfigPath,
                "关于", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void MainForm_KeyDown(object sender, KeyEventArgs e)
        {
            // 焦点在输入控件（搜索框、分组下拉等）时不接管按键：否则在搜索框里
            // 按 Delete 会删掉选中的服务器、按 Enter 会直接连接、按 Esc 会退出程序。
            // 向上遍历父链，并额外检查 ToolStrip 内输入框宿主，覆盖 ToolStripTextBox。
            Control c = ActiveControl;
            while (c != null)
            {
                if (c is TextBoxBase || c is ComboBox) return;
                ToolStrip strip = c as ToolStrip;
                if (strip != null)
                    foreach (ToolStripItem it in strip.Items)
                    {
                        ToolStripControlHost host = it as ToolStripControlHost;
                        if (host != null && host.Control != null && host.Control.Focused) return;
                    }
                c = c.Parent;
            }
            if (e.KeyCode == Keys.Enter) { ConnectSelected(); e.SuppressKeyPress = true; }
            else if (e.KeyCode == Keys.Delete) { DeleteSelected(); e.SuppressKeyPress = true; }
            else if (e.Control && e.KeyCode == Keys.N) { AddNew(); e.SuppressKeyPress = true; }
            else if (e.KeyCode == Keys.Escape) { Close(); e.SuppressKeyPress = true; }
        }
    }

    internal class EditorForm : Form
    {
        private TextBox txtName, txtCategory, txtHost, txtUser, txtPass, txtNote;
        private NumericUpDown numPort;
        private ComboBox cmbRes;
        private CheckBox chkAdmin;

        public EditorForm(ServerEntry src)
        {
            Text = (src == null) ? "新增服务器" : "修改服务器";
            Size = new Size(460, 470);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false;
            Font = new Font("Microsoft YaHei UI", 9f);

            txtName = new TextBox();
            txtCategory = new TextBox();
            txtHost = new TextBox();
            numPort = new NumericUpDown();
            numPort.Minimum = 1; numPort.Maximum = 65535; numPort.Value = 3389;
            txtUser = new TextBox();
            txtPass = new TextBox(); txtPass.UseSystemPasswordChar = false;  // 密码明文显示
            txtNote = new TextBox();
            cmbRes = new ComboBox();
            cmbRes.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbRes.Items.AddRange(new object[] { "Default", "1920x1080", "1600x900", "1366x768", "1280x720", "Fullscreen" });
            cmbRes.SelectedIndex = 0;
            chkAdmin = new CheckBox(); chkAdmin.Text = "管理员模式";

            int y = 18;
            Field("名称", txtName, ref y);
            Field("分组", txtCategory, ref y);
            Field("服务器IP", txtHost, ref y);
            Field("端口", numPort, ref y);
            Field("用户名", txtUser, ref y);
            Field("密码", txtPass, ref y);
            Field("备注", txtNote, ref y);
            Field("分辨率", cmbRes, ref y);
            Field("", chkAdmin, ref y);

            Label tip = new Label();
            tip.Text = "密码在此明文显示（配置文件仍用 DPAPI 加密保存）；留空则每次连接时由 mstsc 询问。";
            tip.Left = 20; tip.Top = 318; tip.Width = 410; tip.Height = 30;
            tip.ForeColor = Color.Gray; Controls.Add(tip);

            Button ok = new Button();
            ok.Text = "保存"; ok.Left = 240; ok.Top = 380; ok.Width = 90;
            ok.Click += delegate
            {
                if (txtHost.Text.Trim().Length == 0)
                {
                    MessageBox.Show("服务器IP不能为空...", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                DialogResult = DialogResult.OK; Close();
            };
            Button cancel = new Button();
            cancel.Text = "取消"; cancel.Left = 340; cancel.Top = 380; cancel.Width = 90;
            cancel.Click += delegate { DialogResult = DialogResult.Cancel; Close(); };
            Controls.Add(ok); Controls.Add(cancel);
            AcceptButton = ok; CancelButton = cancel;

            if (src != null)
            {
                txtName.Text = src.Name; txtCategory.Text = src.Category; txtHost.Text = src.Host;
                numPort.Value = (src.Port > 0) ? src.Port : 3389;
                txtUser.Text = src.User; txtPass.Text = Crypto.Unprotect(src.PasswordEnc);
                txtNote.Text = src.Note;
                int idx = cmbRes.Items.IndexOf(src.Resolution);
                if (idx >= 0) cmbRes.SelectedIndex = idx;
                chkAdmin.Checked = src.Admin;
            }
            else txtCategory.Text = "默认分组";
        }

        private void Field(string label, Control ctl, ref int y)
        {
            Label l = new Label();
            l.Text = label; l.Left = 20; l.Top = y + 3; l.Width = 90; l.Height = 22;
            ctl.Left = 115; ctl.Top = y; ctl.Width = 300;
            Controls.Add(l); Controls.Add(ctl);
            y += 32;
        }

        public ServerEntry GetResult()
        {
            ServerEntry s = new ServerEntry();
            s.Name = txtName.Text.Trim();
            s.Category = txtCategory.Text.Trim();
            s.Host = txtHost.Text.Trim();
            s.Port = (int)numPort.Value;
            s.User = txtUser.Text.Trim();
            s.Note = txtNote.Text.Trim();
            s.PasswordEnc = Crypto.Protect(txtPass.Text);
            s.Resolution = (cmbRes.SelectedItem == null) ? "Default" : cmbRes.SelectedItem.ToString();
            s.Admin = chkAdmin.Checked;
            return s;
        }
    }
}
