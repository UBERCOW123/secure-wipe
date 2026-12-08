// SecureWipe - right-click "Secure Wipe" for Windows Explorer.
// Written for the C# 5 compiler that ships with Windows (.NET Framework 4.x).
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SecureWipe
{
    // ------------------------------------------------------------------
    // Storage detection: decides HOW to wipe, per volume.
    // ------------------------------------------------------------------
    enum StorageKind { Hdd, SsdTrim, SsdNoTrim, Flash, Network, Unknown }

    class Plan
    {
        public string Root;
        public StorageKind Kind;
        public string FileSystem = "";
        public int ClusterSize = 4096;
        public List<string> Warnings = new List<string>();

        public string Describe()
        {
            switch (Kind)
            {
                case StorageKind.Hdd:
                    return "Hard disk: overwrite in place with cryptographic random data (incl. file slack), flush to disk, scrub name & timestamps, delete.";
                case StorageKind.SsdTrim:
                    return "SSD with TRIM: overwrite with random data, flush, then truncate so the SSD is TRIMmed (blocks erased by the drive), scrub name, delete.";
                case StorageKind.SsdNoTrim:
                    return "SSD (TRIM disabled): overwrite with random data, flush, scrub name, delete.";
                case StorageKind.Flash:
                    return "USB/SD flash: overwrite with random data, flush, scrub name, delete.";
                case StorageKind.Network:
                    return "Network share: overwrite with random data, flush, delete.";
                default:
                    return "Overwrite with random data, flush, scrub name, delete.";
            }
        }
    }

    static class Storage
    {
        const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400;
        const int StorageDeviceProperty = 0;
        const int StorageDeviceSeekPenaltyProperty = 7;
        const int StorageDeviceTrimProperty = 8;

        public static Plan Detect(string root)
        {
            Plan p = new Plan();
            p.Root = root;
            p.Kind = StorageKind.Unknown;

            DriveType dt = DriveType.Unknown;
            try
            {
                DriveInfo di = new DriveInfo(root);
                dt = di.DriveType;
                p.FileSystem = di.DriveFormat ?? "";
            }
            catch { }

            uint spc, bps, f, t;
            if (Native.GetDiskFreeSpace(root, out spc, out bps, out f, out t) && spc * bps > 0)
                p.ClusterSize = (int)(spc * bps);

            if (root.StartsWith(@"\\") || dt == DriveType.Network)
            {
                p.Kind = StorageKind.Network;
                p.Warnings.Add("Network share: the server may keep snapshots, backups or caches that this PC cannot erase.");
                return p;
            }

            int bus = -1;
            bool? seekPenalty = null, trim = null;
            string dev = @"\\.\" + root.TrimEnd('\\');
            using (SafeFileHandle h = Native.CreateFile(dev, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (!h.IsInvalid)
                {
                    byte[] o = Query(h, StorageDeviceProperty, 1024);
                    if (o != null && o.Length >= 32) bus = BitConverter.ToInt32(o, 28);
                    o = Query(h, StorageDeviceSeekPenaltyProperty, 12);
                    if (o != null) seekPenalty = o[8] != 0;
                    o = Query(h, StorageDeviceTrimProperty, 12);
                    if (o != null) trim = o[8] != 0;
                }
            }

            bool usbOrCard = bus == 7 || bus == 12 || bus == 13; // USB, SD, MMC
            if (dt == DriveType.Removable || (usbOrCard && seekPenalty != true))
            {
                p.Kind = StorageKind.Flash;
                p.Warnings.Add("Flash drives remap writes internally (wear levelling), so old copies of the data can survive in spare blocks. For guaranteed erasure, encrypt the drive or wipe the whole device.");
            }
            else if (seekPenalty == true)
            {
                p.Kind = StorageKind.Hdd;
            }
            else if (seekPenalty == false)
            {
                bool osTrim = OsTrimEnabled();
                if (trim == true && osTrim) p.Kind = StorageKind.SsdTrim;
                else
                {
                    p.Kind = StorageKind.SsdNoTrim;
                    p.Warnings.Add("TRIM is off for this SSD, so the drive may keep old copies of the data in spare blocks.");
                }
                p.Warnings.Add("On SSDs no file-level tool can guarantee erasure (wear levelling). For certainty, also use BitLocker on this drive.");
            }

            if (p.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
                p.Warnings.Add("ReFS is copy-on-write: overwrites may go to new blocks, leaving the old data until the space is reused.");

            return p;
        }

        static byte[] Query(SafeFileHandle h, int propertyId, int outSize)
        {
            byte[] q = new byte[12];
            BitConverter.GetBytes(propertyId).CopyTo(q, 0); // QueryType 0 = PropertyStandardQuery
            byte[] o = new byte[outSize];
            int ret;
            if (Native.DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, q, q.Length, o, o.Length, out ret, IntPtr.Zero) && ret >= Math.Min(outSize, 9))
                return o;
            return null;
        }

        static bool OsTrimEnabled()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\FileSystem"))
                {
                    object v = k == null ? null : k.GetValue("DisableDeleteNotification");
                    return v == null || Convert.ToInt32(v) == 0;
                }
            }
            catch { return true; }
        }
    }

    // ------------------------------------------------------------------
    // Wipe engine
    // ------------------------------------------------------------------
    class Wiper
    {
        const int BufSize = 1 << 20;
        readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();
        readonly byte[] buf = new byte[BufSize];
        readonly Dictionary<string, Plan> plans;

        public volatile bool Cancel;
        public int FilesWiped, FoldersRemoved, LinksRemoved;
        public List<string> Errors = new List<string>();
        public Action<long> BytesDone = delegate { };
        public Action<string> Status = delegate { };

        public Wiper(Dictionary<string, Plan> plans) { this.plans = plans; }

        public void WipeTarget(string path)
        {
            if (Cancel) return;
            try
            {
                FileAttributes a = File.GetAttributes(path);
                if ((a & FileAttributes.Directory) != 0) WipeDirectory(path, a);
                else WipeFile(path, a);
            }
            catch (Exception ex) { Errors.Add(path + ": " + ex.Message); }
        }

        void WipeDirectory(string dir, FileAttributes a)
        {
            if ((a & FileAttributes.ReparsePoint) != 0)
            {
                // Junction / symlink: remove the link only, NEVER follow it.
                File.SetAttributes(dir, FileAttributes.Directory);
                Directory.Delete(dir, false);
                LinksRemoved++;
                return;
            }
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(dir); }
            catch (Exception ex) { Errors.Add(dir + ": " + ex.Message); return; }

            foreach (string e in entries)
            {
                if (Cancel) return;
                WipeTarget(e);
            }
            if (Cancel) return;
            try
            {
                File.SetAttributes(dir, FileAttributes.Directory);
                string cur = ScrubName(dir, true);
                Directory.Delete(cur, false);
                FoldersRemoved++;
            }
            catch (Exception ex) { Errors.Add(dir + ": " + ex.Message); }
        }

        void WipeFile(string path, FileAttributes a)
        {
            if ((a & FileAttributes.ReparsePoint) != 0)
            {
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path); // symlink: delete the link, not its target
                LinksRemoved++;
                return;
            }
            Status(path);
            Plan plan = PlanFor(path);
            File.SetAttributes(path, FileAttributes.Normal);

            if ((a & FileAttributes.Compressed) != 0)
                Errors.Add("Warning - " + path + ": NTFS-compressed file; overwrite may not land on the original clusters.");

            // Every data stream: alternate data streams (e.g. Zone.Identifier) first, then the main one.
            foreach (string s in Native.ListStreams(path))
                if (s != "::$DATA") OverwriteStream(path + s, plan, true);
            OverwriteStream(path, plan, true);

            string final = ScrubName(path, false);
            DateTime epoch = new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            try
            {
                File.SetCreationTimeUtc(final, epoch);
                File.SetLastWriteTimeUtc(final, epoch);
                File.SetLastAccessTimeUtc(final, epoch);
            }
            catch { }
            File.Delete(final);
            FilesWiped++;
        }

        Plan PlanFor(string path)
        {
            Plan p;
            string root = Program.RootOf(path);
            if (!plans.TryGetValue(root, out p)) { p = Storage.Detect(root); plans[root] = p; }
            return p;
        }

        // Overwrites a stream in place, then (optionally) truncates it to zero.
        // Public for the self-test.
        public void OverwriteStream(string streamPath, Plan plan, bool truncate)
        {
            const uint GENERIC_READ_WRITE = 0xC0000000;
            const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
            SafeFileHandle h = Native.CreateFile(Native.Long(streamPath), GENERIC_READ_WRITE, 0, IntPtr.Zero, 3, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
            if (h.IsInvalid) throw new IOException("Cannot open for wiping (in use or access denied)", Marshal.GetHRForLastWin32Error());

            using (FileStream fs = new FileStream(h, FileAccess.ReadWrite, 4096, false))
            {
                long len = fs.Length;
                // Pass 1: exactly the existing length (keeps small MFT-resident files in place).
                WriteRandom(fs, 0, len, true);
                fs.Flush(true);

                // Pass 2: the slack at the end of the last cluster, which can hold older data.
                int cs = Math.Max(512, plan.ClusterSize);
                long rounded = (len + cs - 1) / cs * cs;
                if (rounded > len && len > 1024)
                {
                    WriteRandom(fs, len, rounded - len, false);
                    fs.Flush(true);
                }

                if (truncate)
                {
                    // Freeing the clusters is what makes NTFS send TRIM to an SSD.
                    fs.SetLength(0);
                    fs.Flush(true);
                }
            }
        }

        void WriteRandom(FileStream fs, long offset, long count, bool report)
        {
            fs.Position = offset;
            while (count > 0)
            {
                int n = (int)Math.Min(BufSize, count);
                rng.GetBytes(buf);
                fs.Write(buf, 0, n);
                count -= n;
                if (report) BytesDone(n);
            }
        }

        // Renames the item a few times to random names so the original name is overwritten in the directory index.
        static string ScrubName(string path, bool isDir)
        {
            string dir = Path.GetDirectoryName(path);
            string cur = path;
            int len = Math.Max(8, Math.Min(64, Path.GetFileName(path).Length));
            for (int i = 0; i < 3; i++)
            {
                string next = Path.Combine(dir, RandomName(len));
                try
                {
                    if (isDir) Directory.Move(cur, next); else File.Move(cur, next);
                    cur = next;
                }
                catch { break; }
            }
            return cur;
        }

        static string RandomName(int len)
        {
            const string chars = "abcdefghijklmnopqrstuvwxyz0123456789";
            byte[] b = new byte[len];
            using (RandomNumberGenerator r = RandomNumberGenerator.Create()) r.GetBytes(b);
            StringBuilder sb = new StringBuilder(len);
            foreach (byte x in b) sb.Append(chars[x % chars.Length]);
            return sb.ToString();
        }
    }

    // ------------------------------------------------------------------
    // Progress window
    // ------------------------------------------------------------------
    class WipeForm : Form
    {
        readonly List<string> targets;
        readonly long totalBytes;
        readonly Wiper wiper;
        long done;
        bool running;
        readonly ProgressBar bar = new ProgressBar();
        readonly Label status = new Label();
        readonly TextBox log = new TextBox();
        readonly Button button = new Button();

        public WipeForm(List<string> targets, long totalBytes, Dictionary<string, Plan> plans)
        {
            this.targets = targets;
            this.totalBytes = Math.Max(1, totalBytes);
            wiper = new Wiper(plans);

            Text = "Secure Wipe";
            Font = SystemFonts.MessageBoxFont;
            ClientSize = new Size(560, 300);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            status.SetBounds(12, 12, 536, 20);
            status.AutoEllipsis = true;
            bar.SetBounds(12, 36, 536, 22);
            bar.Maximum = 1000;
            log.SetBounds(12, 68, 536, 180);
            log.Multiline = true; log.ReadOnly = true; log.ScrollBars = ScrollBars.Vertical;
            button.SetBounds(448, 260, 100, 28);
            button.Text = "Stop";
            button.Click += delegate
            {
                if (running) { wiper.Cancel = true; button.Enabled = false; status.Text = "Stopping after the current file..."; }
                else Close();
            };
            Controls.AddRange(new Control[] { status, bar, log, button });

            wiper.Status = s => BeginInvoke((Action)(() => status.Text = "Wiping " + Path.GetFileName(s)));
            wiper.BytesDone = n =>
            {
                long d = Interlocked.Add(ref done, n);
                BeginInvoke((Action)(() => bar.Value = (int)Math.Min(1000, d * 1000 / this.totalBytes)));
            };
            foreach (Plan p in plans.Values) Log(p.Root + "  (" + p.Kind + ", " + p.FileSystem + ")  " + p.Describe());
        }

        void Log(string s) { log.AppendText(s + Environment.NewLine); }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            running = true;
            Thread t = new Thread(() =>
            {
                foreach (string p in targets) wiper.WipeTarget(p);
                BeginInvoke((Action)Finished);
            });
            t.IsBackground = false;
            t.Start();
        }

        void Finished()
        {
            running = false;
            bar.Value = wiper.Cancel ? bar.Value : 1000;
            status.Text = (wiper.Cancel ? "Stopped. " : "Done. ") + wiper.FilesWiped + " file(s) wiped, " +
                          wiper.FoldersRemoved + " folder(s) removed" +
                          (wiper.LinksRemoved > 0 ? ", " + wiper.LinksRemoved + " link(s) removed (targets untouched)" : "") + ".";
            foreach (string err in wiper.Errors) Log(err);
            if (wiper.Errors.Count == 0) Log("Completed with no errors.");
            button.Text = "Close";
            button.Enabled = true;
            Program.WriteLog(wiper);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (running) { e.Cancel = true; wiper.Cancel = true; button.Enabled = false; status.Text = "Stopping after the current file..."; }
            base.OnFormClosing(e);
        }
    }

    // ------------------------------------------------------------------
    // Entry point
    // ------------------------------------------------------------------
    static class Program
    {
        const string MutexName = @"Local\SecureWipe_Collector_v1";
        const string PipeName = "SecureWipe_Collector_v1";

        [STAThread]
        static int Main(string[] args)
        {
            bool yes = false, silent = false;
            List<string> paths = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "--yes") yes = true;
                else if (a == "--silent") { silent = true; yes = true; }
                else if (a == "--selftest") return SelfTest.Run(i + 1 < args.Length ? args[i + 1] : Path.GetTempPath());
                else if (a == "--install") { Application.EnableVisualStyles(); return Installer.Install(silent || args.Contains("--silent")); }
                else if (a == "--uninstall") { Application.EnableVisualStyles(); return Installer.Uninstall(silent || args.Contains("--silent")); }
                else paths.Add(a);
            }

            Application.EnableVisualStyles();
            if (paths.Count == 0) return Installer.Interactive(); // double-clicked: offer install / uninstall

            // Explorer starts one process per selected item. The first one collects the
            // others' paths over a named pipe so the user gets ONE confirmation.
            bool first;
            Mutex mutex = new Mutex(true, MutexName, out first);
            if (!first && !silent)
            {
                if (SendToPrimary(paths)) return 0;
                // Primary is busy wiping already; handle this selection ourselves.
            }
            else if (first && !silent)
            {
                CollectFromOthers(paths);
            }

            try { return Run(paths, yes, silent); }
            finally { if (first) { try { mutex.ReleaseMutex(); } catch { } } mutex.Dispose(); }
        }

        static bool SendToPrimary(List<string> paths)
        {
            try
            {
                using (NamedPipeClientStream c = new NamedPipeClientStream(".", PipeName, PipeDirection.Out))
                {
                    c.Connect(1500);
                    StreamWriter w = new StreamWriter(c, Encoding.UTF8);
                    foreach (string p in paths) w.WriteLine(Path.GetFullPath(p));
                    w.Flush();
                }
                return true;
            }
            catch { return false; }
        }

        static void CollectFromOthers(List<string> paths)
        {
            // Keep accepting until nobody has connected for 600 ms.
            while (true)
            {
                using (NamedPipeServerStream s = new NamedPipeServerStream(PipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, LocalOnlyPipeSecurity()))
                {
                    IAsyncResult ar = s.BeginWaitForConnection(null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(600)) return;
                    try
                    {
                        s.EndWaitForConnection(ar);
                        StreamReader r = new StreamReader(s, Encoding.UTF8);
                        string line;
                        while ((line = r.ReadLine()) != null) if (line.Length > 0) paths.Add(line);
                    }
                    catch { }
                }
            }
        }

        // Only the signed-in user may connect, and never over the network (SMB).
        static PipeSecurity LocalOnlyPipeSecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            return ps;
        }

        public static string RootOf(string path)
        {
            StringBuilder sb = new StringBuilder(1024);
            if (Native.GetVolumePathName(Path.GetFullPath(path), sb, sb.Capacity)) return sb.ToString();
            return Path.GetPathRoot(Path.GetFullPath(path));
        }

        static int Run(List<string> raw, bool yes, bool silent)
        {
            // Normalise, de-duplicate, drop items inside another selected folder.
            List<string> targets = new List<string>();
            List<string> refused = new List<string>();
            foreach (string r in raw.Select(p => Path.GetFullPath(p).TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!File.Exists(r) && !Directory.Exists(r)) continue;
                if (IsProtected(r)) { refused.Add(r); continue; }
                targets.Add(r);
            }
            targets = targets.Where(t => !targets.Any(o => o != t && t.StartsWith(o + "\\", StringComparison.OrdinalIgnoreCase))).ToList();

            if (refused.Count > 0 && !silent)
                MessageBox.Show("These are drives or system/profile folders and will not be wiped:\n\n" + string.Join("\n", refused),
                    "Secure Wipe", MessageBoxButtons.OK, MessageBoxIcon.Error);
            if (targets.Count == 0) return refused.Count > 0 ? 2 : 0;

            Dictionary<string, Plan> plans = new Dictionary<string, Plan>(StringComparer.OrdinalIgnoreCase);
            long bytes = 0; int files = 0;
            foreach (string t in targets)
            {
                string root = RootOf(t);
                if (!plans.ContainsKey(root)) plans[root] = Storage.Detect(root);
                Measure(t, ref bytes, ref files);
            }

            if (!yes && !Confirm(targets, plans, bytes, files)) return 1;

            if (silent)
            {
                Wiper w = new Wiper(plans);
                foreach (string t in targets) w.WipeTarget(t);
                WriteLog(w);
                return w.Errors.Count(e => !e.StartsWith("Warning")) == 0 ? 0 : 3;
            }
            Application.Run(new WipeForm(targets, bytes, plans));
            return 0;
        }

        static bool IsProtected(string p)
        {
            string full = p.TrimEnd('\\');
            if (Path.GetPathRoot(full + "\\").TrimEnd('\\').Equals(full, StringComparison.OrdinalIgnoreCase)) return true; // a drive root
            string[] sys = {
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetEnvironmentVariable("ProgramData"),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)), // C:\Users
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Path.GetDirectoryName(Application.ExecutablePath)
            };
            foreach (string s in sys)
            {
                if (string.IsNullOrEmpty(s)) continue;
                string sp = s.TrimEnd('\\');
                if (full.Equals(sp, StringComparison.OrdinalIgnoreCase)) return true;
                // Anything inside Windows / Program Files is off limits too.
                if ((sp.Equals(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ||
                     sp.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase)) &&
                    full.StartsWith(sp + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        static void Measure(string p, ref long bytes, ref int files)
        {
            try
            {
                FileAttributes a = File.GetAttributes(p);
                if ((a & FileAttributes.ReparsePoint) != 0) return;
                if ((a & FileAttributes.Directory) == 0) { bytes += new FileInfo(p).Length; files++; return; }
                foreach (string e in Directory.GetFileSystemEntries(p)) Measure(e, ref bytes, ref files);
            }
            catch { }
        }

        static bool Confirm(List<string> targets, Dictionary<string, Plan> plans, long bytes, int files)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("PERMANENTLY destroy the following? This cannot be undone and the data cannot be recovered.");
            sb.AppendLine();
            foreach (string t in targets.Take(10)) sb.AppendLine("   " + t);
            if (targets.Count > 10) sb.AppendLine("   ... and " + (targets.Count - 10) + " more");
            sb.AppendLine();
            sb.AppendLine(files + " file(s), " + FormatSize(bytes));
            sb.AppendLine();
            HashSet<string> warns = new HashSet<string>();
            foreach (Plan p in plans.Values)
            {
                sb.AppendLine("Method (" + p.Root + "): " + p.Describe());
                foreach (string w in p.Warnings) warns.Add(w);
            }
            foreach (string od in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
            {
                string v = Environment.GetEnvironmentVariable(od);
                if (!string.IsNullOrEmpty(v) && targets.Any(t => t.StartsWith(v.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
                    warns.Add("Some items are in OneDrive: copies in the cloud and in OneDrive's online recycle bin are not affected.");
            }
            if (warns.Count > 0)
            {
                sb.AppendLine();
                foreach (string w in warns) sb.AppendLine("Note: " + w);
            }
            return MessageBox.Show(sb.ToString(), "Secure Wipe", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                                   MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        static string FormatSize(long b)
        {
            string[] u = { "bytes", "KB", "MB", "GB", "TB" };
            double d = b; int i = 0;
            while (d >= 1024 && i < u.Length - 1) { d /= 1024; i++; }
            return i == 0 ? b + " bytes" : d.ToString("0.0") + " " + u[i];
        }

        // Deliberately logs counts only - never file names, which would defeat the point.
        public static void WriteLog(Wiper w)
        {
            try
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureWipe");
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "SecureWipe.log"),
                    DateTime.Now.ToString("s") + "  files=" + w.FilesWiped + " folders=" + w.FoldersRemoved +
                    " links=" + w.LinksRemoved + " errors=" + w.Errors.Count + (w.Cancel ? " (stopped)" : "") + Environment.NewLine);
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------
    // Installer: double-click the exe to add/remove the right-click entry.
    // Per-user only (HKCU + %LOCALAPPDATA%), no admin rights needed.
    // ------------------------------------------------------------------
    static class Installer
    {
        const string Title = "Secure Wipe";
        static readonly string[] MenuKeys = { @"Software\Classes\*\shell\SecureWipe", @"Software\Classes\Directory\shell\SecureWipe" };

        static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\SecureWipe"); }
        }
        static string InstalledExe { get { return Path.Combine(InstallDir, "SecureWipe.exe"); } }

        static bool IsInstalled()
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(MenuKeys[0])) return k != null;
        }

        public static int Interactive()
        {
            if (IsInstalled())
            {
                DialogResult r = MessageBox.Show(
                    "Secure Wipe is installed.\n\nTo use it, right-click any file or folder in Explorer and choose \"Secure Wipe\"." +
                    "\n(On Windows 11: right-click > Show more options.)\n\n" +
                    "Yes = reinstall / update\nNo = uninstall\nCancel = do nothing",
                    Title, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Information, MessageBoxDefaultButton.Button3);
                if (r == DialogResult.Yes) return Install(false);
                if (r == DialogResult.No) return Uninstall(false);
                return 0;
            }
            if (MessageBox.Show(
                    "Add \"Secure Wipe\" to the right-click menu for files and folders?\n\n" +
                    "- Installs for your user only (no admin needed)\n" +
                    "- Copies this program to " + InstallDir + "\n" +
                    "- No internet access, no background process\n\n" +
                    "Run this file again any time to uninstall.",
                    Title, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return 1;
            return Install(false);
        }

        public static int Install(bool silent)
        {
            try
            {
                Directory.CreateDirectory(InstallDir);
                string self = Application.ExecutablePath;
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase))
                    File.Copy(self, InstalledExe, true);

                foreach (string key in MenuKeys)
                {
                    using (RegistryKey k = Registry.CurrentUser.CreateSubKey(key))
                    {
                        k.SetValue("", "Secure Wipe");
                        k.SetValue("Icon", @"%SystemRoot%\System32\shell32.dll,31", RegistryValueKind.ExpandString);
                        k.SetValue("MultiSelectModel", "Player");
                        k.SetValue("Position", "Bottom");
                    }
                    using (RegistryKey c = Registry.CurrentUser.CreateSubKey(key + @"\command"))
                        c.SetValue("", "\"" + InstalledExe + "\" \"%1\"");
                }
                if (!silent)
                    MessageBox.Show("Installed!\n\nRight-click any file or folder in Explorer and choose \"Secure Wipe\".\n(On Windows 11: right-click > Show more options.)\n\nYou can delete the file you just ran; a copy has been installed.",
                        Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }
            catch (Exception ex)
            {
                if (!silent) MessageBox.Show("Install failed: " + ex.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 4;
            }
        }

        public static int Uninstall(bool silent)
        {
            foreach (string key in MenuKeys)
                try { Registry.CurrentUser.DeleteSubKeyTree(key, false); } catch { }

            bool leftover = false;
            try
            {
                if (string.Equals(Path.GetFullPath(Application.ExecutablePath), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase))
                    leftover = true; // a running program cannot delete itself
                else if (Directory.Exists(InstallDir))
                    Directory.Delete(InstallDir, true);
            }
            catch { leftover = true; }

            if (!silent)
                MessageBox.Show("Secure Wipe has been removed from the right-click menu." +
                    (leftover ? "\n\nYou can delete this leftover folder by hand:\n" + InstallDir : ""),
                    Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
    }

    // ------------------------------------------------------------------
    // Self-test: proves the overwrite actually replaces the bytes.
    // ------------------------------------------------------------------
    static class SelfTest
    {
        public static int Run(string dir)
        {
            string f = Path.Combine(dir, "securewipe_selftest.bin");
            byte[] secret = Enumerable.Repeat((byte)'A', 300000).ToArray();
            File.WriteAllBytes(f, secret);
            Plan plan = Storage.Detect(Program.RootOf(f));
            new Wiper(new Dictionary<string, Plan>()).OverwriteStream(f, plan, false);
            byte[] after = File.ReadAllBytes(f);
            File.Delete(f);
            int same = 0;
            for (int i = 0; i < Math.Min(after.Length, secret.Length); i++) if (after[i] == 'A') same++;
            // Random data matches 'A' ~1/256 of the time; anything near that is a pass.
            bool ok = after.Length >= secret.Length && same < secret.Length / 100;
            File.WriteAllText(Path.Combine(dir, "securewipe_selftest.txt"),
                (ok ? "PASS" : "FAIL") + " kind=" + plan.Kind + " fs=" + plan.FileSystem + " cluster=" + plan.ClusterSize +
                " sameBytes=" + same + "/" + secret.Length);
            return ok ? 0 : 1;
        }
    }

    // ------------------------------------------------------------------
    static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool GetDiskFreeSpace(string root, out uint sectorsPerCluster, out uint bytesPerSector, out uint free, out uint total);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool GetVolumePathName(string file, StringBuilder volume, int len);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_STREAM_DATA
        {
            public long StreamSize;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string cStreamName;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr FindFirstStreamW(string file, int level, out WIN32_FIND_STREAM_DATA data, int flags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool FindNextStreamW(IntPtr h, out WIN32_FIND_STREAM_DATA data);

        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);

        public static List<string> ListStreams(string path)
        {
            List<string> r = new List<string>();
            WIN32_FIND_STREAM_DATA d;
            IntPtr h = FindFirstStreamW(Long(path), 0, out d, 0);
            if (h == new IntPtr(-1)) return r;
            try { do r.Add(d.cStreamName); while (FindNextStreamW(h, out d)); }
            finally { FindClose(h); }
            return r;
        }

        // \\?\ prefix lifts the 260-character path limit for raw Win32 calls.
        public static string Long(string p)
        {
            if (p.StartsWith(@"\\?\")) return p;
            if (p.StartsWith(@"\\")) return @"\\?\UNC\" + p.Substring(2);
            return @"\\?\" + p;
        }
    }
}
