// ps3pupextractor GUI - PlayStation 3 firmware (PUP) unpacker + full explode.
// Avalonia (cross-platform) port of the original WinForms UI.
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Ps3PupExtractor
{
    public class MainWindow : Window
    {
        readonly TextBox txtPup, txtOut, txtLog;
        readonly Button btnPup, btnOut, btnExtract, btnBatch;
        readonly CheckBox chkExplode, chkDevFlash, chkVerify;
        readonly ProgressBar progress;
        readonly TextBlock lblStatus;

        public MainWindow()
        {
            Title = "PS3 PUP Extractor";
            Width = 760; Height = 520;
            MinWidth = 600; MinHeight = 420;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;

            txtPup = new TextBox();
            btnPup = new Button { Content = "Browse...", Width = 95 };
            btnPup.Click += async (_, _) => await BrowsePup();

            txtOut = new TextBox();
            btnOut = new Button { Content = "Browse...", Width = 95 };
            btnOut.Click += async (_, _) => await BrowseOut();

            chkExplode = new CheckBox { Content = "Full explode (decrypt SELF→ELF, unpkg, cosunpkg)", IsChecked = true };
            chkExplode.IsCheckedChanged += (_, _) => chkDevFlash.IsEnabled = chkExplode.IsChecked == true;
            chkDevFlash = new CheckBox { Content = "Include dev_flash (large)", IsChecked = false };
            chkVerify = new CheckBox { Content = "Verify HMAC", IsChecked = true };

            btnExtract = new Button { Content = "Extract", Width = 95 };
            btnExtract.Click += (_, _) => StartSingle();
            btnBatch = new Button { Content = "Batch...", Width = 95 };
            btnBatch.Click += async (_, _) => await StartBatch();

            txtLog = new TextBox
            {
                IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap,
                FontFamily = new FontFamily("Consolas, Menlo, DejaVu Sans Mono, monospace"), FontSize = 12,
                Background = new SolidColorBrush(Color.FromRgb(24, 24, 24)),
                Foreground = new SolidColorBrush(Colors.Gainsboro),
                VerticalContentAlignment = VerticalAlignment.Top
            };
            ScrollViewer.SetHorizontalScrollBarVisibility(txtLog, ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(txtLog, ScrollBarVisibility.Auto);

            progress = new ProgressBar { Minimum = 0, Maximum = 100, Height = 20 };
            lblStatus = new TextBlock { Text = "Ready", Width = 126, VerticalAlignment = VerticalAlignment.Center };

            // --- layout ---
            var grid = new Grid { Margin = new Thickness(12) };
            grid.ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto");
            grid.RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto,*,Auto");

            AddRow(grid, 0, "PUP file:", txtPup, btnPup);
            AddRow(grid, 1, "Output:", txtOut, btnOut);

            var opts = new WrapPanel { Orientation = Orientation.Horizontal };
            chkExplode.Margin = new Thickness(0, 0, 16, 0);
            chkDevFlash.Margin = new Thickness(0, 0, 16, 0);
            opts.Children.Add(chkExplode);
            opts.Children.Add(chkDevFlash);
            opts.Children.Add(chkVerify);
            Grid.SetRow(opts, 2); Grid.SetColumn(opts, 0); Grid.SetColumnSpan(opts, 2);
            opts.Margin = new Thickness(0, 6, 0, 0);
            grid.Children.Add(opts);

            var actions = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 6 };
            actions.Children.Add(btnExtract);
            actions.Children.Add(btnBatch);
            Grid.SetRow(actions, 3); Grid.SetColumn(actions, 0); Grid.SetColumnSpan(actions, 3);
            actions.Margin = new Thickness(0, 6, 0, 6);
            grid.Children.Add(actions);

            Grid.SetRow(txtLog, 4); Grid.SetColumn(txtLog, 0); Grid.SetColumnSpan(txtLog, 3);
            grid.Children.Add(txtLog);

            var bottom = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            bottom.ColumnDefinitions = new ColumnDefinitions("*,Auto");
            Grid.SetColumn(progress, 0);
            Grid.SetColumn(lblStatus, 1);
            lblStatus.Margin = new Thickness(8, 0, 0, 0);
            bottom.Children.Add(progress);
            bottom.Children.Add(lblStatus);
            Grid.SetRow(bottom, 5); Grid.SetColumn(bottom, 0); Grid.SetColumnSpan(bottom, 3);
            grid.Children.Add(bottom);

            Content = grid;

            // drag-drop
            AddHandler(DragDrop.DragOverEvent, (_, e) => e.DragEffects = DragDropEffects.Copy);
            AddHandler(DragDrop.DropEvent, (_, e) =>
            {
                var files = e.Data.GetFiles();
                if (files != null)
                    foreach (var f in files) { var p = f.TryGetLocalPath(); if (p != null) { SetPup(p); break; } }
            });
        }

        static void AddRow(Grid grid, int row, string label, TextBox tb, Button btn)
        {
            var lbl = new TextBlock { Text = label, Width = 70, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetRow(lbl, row); Grid.SetColumn(lbl, 0);
            tb.Margin = new Thickness(6, 3, 6, 3);
            Grid.SetRow(tb, row); Grid.SetColumn(tb, 1);
            Grid.SetRow(btn, row); Grid.SetColumn(btn, 2);
            grid.Children.Add(lbl); grid.Children.Add(tb); grid.Children.Add(btn);
        }

        async Task BrowsePup()
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Select PUP file",
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType("PS3 update package") { Patterns = new[] { "*.pup", "*.PUP" } },
                    new FilePickerFileType("All files") { Patterns = new[] { "*" } }
                }
            });
            if (files.Count > 0) { var p = files[0].TryGetLocalPath(); if (p != null) SetPup(p); }
        }

        public void SetPup(string path)
        {
            txtPup.Text = path;
            if (string.IsNullOrEmpty(txtOut.Text))
                txtOut.Text = Path.Combine(Path.GetDirectoryName(path), Path.GetFileNameWithoutExtension(path) + "_extracted");
        }

        async Task BrowseOut()
        {
            var dirs = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Choose output folder", AllowMultiple = false });
            if (dirs.Count > 0) { var p = dirs[0].TryGetLocalPath(); if (p != null) txtOut.Text = p; }
        }

        void Log(string s) => Dispatcher.UIThread.Post(() => txtLog.Text += s + "\n");
        void SetStatus(string s) => Dispatcher.UIThread.Post(() => lblStatus.Text = s);
        void SetBusy(bool busy) => Dispatcher.UIThread.Post(() =>
        {
            btnExtract.IsEnabled = btnBatch.IsEnabled = btnPup.IsEnabled = btnOut.IsEnabled =
                txtPup.IsEnabled = txtOut.IsEnabled = chkExplode.IsEnabled = chkVerify.IsEnabled = !busy;
            chkDevFlash.IsEnabled = !busy && chkExplode.IsChecked == true;
            progress.IsIndeterminate = busy;
            if (!busy) progress.Value = 0;
        });

        void StartSingle()
        {
            string pup = (txtPup.Text ?? "").Trim(), outDir = (txtOut.Text ?? "").Trim();
            if (pup.Length == 0 || !File.Exists(pup)) { Log("Select a valid PUP file."); return; }
            if (outDir.Length == 0) { outDir = Path.Combine(Path.GetDirectoryName(pup), Path.GetFileNameWithoutExtension(pup) + "_extracted"); txtOut.Text = outDir; }
            bool explode = chkExplode.IsChecked == true, dev = chkDevFlash.IsChecked == true, verify = chkVerify.IsChecked == true;
            txtLog.Text = ""; SetBusy(true); SetStatus("Working...");
            RunThread(() => RunOne(pup, outDir, explode, dev, verify));
        }

        async Task StartBatch()
        {
            var inDirs = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Choose the folder containing the PUP files to process", AllowMultiple = false });
            if (inDirs.Count == 0) return;
            string inDir = inDirs[0].TryGetLocalPath();
            if (inDir == null) return;

            string parent = (txtOut.Text ?? "").Trim();
            if (parent.Length == 0 || File.Exists(parent))
            {
                var outDirs = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Choose the output folder for all extracted PUPs", AllowMultiple = false });
                if (outDirs.Count == 0) return;
                parent = outDirs[0].TryGetLocalPath();
                if (parent == null) return;
                txtOut.Text = parent;
            }

            var list = new List<string>();
            try
            {
                foreach (string f in Directory.GetFiles(inDir, "*.pup", SearchOption.AllDirectories)) list.Add(f);
            }
            catch (Exception ex) { Log("Cannot read folder: " + ex.Message); return; }
            list.Sort(StringComparer.OrdinalIgnoreCase);
            if (list.Count == 0) { Log("No .pup files found in:\n" + inDir); return; }

            string[] files = list.ToArray();
            bool explode = chkExplode.IsChecked == true, dev = chkDevFlash.IsChecked == true, verify = chkVerify.IsChecked == true;
            string parentF = parent;
            txtLog.Text = ""; SetBusy(true); SetStatus("Batch...");
            Log(string.Format("Batch: {0} PUP(s) from {1}\n  -> {2}", files.Length, inDir, parentF));
            RunThread(() =>
            {
                int ok = 0, fail = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    string f = files[i];
                    string rel = GetRelDir(inDir, f);
                    string outDir = UniqueDir(Path.Combine(parentF, rel), Path.GetFileNameWithoutExtension(f) + "_extracted");
                    Log(string.Format("\n===== [{0}/{1}] {2} =====", i + 1, files.Length, Path.GetFileName(f)));
                    SetStatus(string.Format("Batch {0}/{1}", i + 1, files.Length));
                    try { if (explode) Exploder.Explode(f, outDir, dev, Log); else Pup.Split(f, outDir, verify, Log); ok++; }
                    catch (Exception ex) { Log("  ERROR: " + ex.Message); fail++; }
                }
                Log(string.Format("\nBatch done. OK={0} FAIL={1}", ok, fail));
                Done(fail == 0);
            });
        }

        void RunOne(string pup, string outDir, bool explode, bool dev, bool verify)
        {
            try
            {
                if (explode) Exploder.Explode(pup, outDir, dev, Log);
                else { Pup.Split(pup, outDir, verify, Log); Log("\nDone (container split)."); }
                Done(true);
            }
            catch (Exception ex) { Log("\nERROR: " + ex.Message); Done(false); }
        }

        static string GetRelDir(string root, string file)
        {
            string dir = Path.GetFullPath(Path.GetDirectoryName(file));
            root = Path.GetFullPath(root).TrimEnd('\\', '/');
            if (dir.Length <= root.Length) return "";
            return dir.Substring(root.Length).Trim('\\', '/');
        }

        static string UniqueDir(string parent, string name)
        {
            string p = Path.Combine(parent, name);
            if (!Directory.Exists(p) || !Directory.EnumerateFileSystemEntries(p).GetEnumerator().MoveNext()) return p;
            for (int k = 2; ; k++) { string q = Path.Combine(parent, name + "_" + k); if (!Directory.Exists(q)) return q; }
        }

        void RunThread(ThreadStart work) { var t = new Thread(work) { IsBackground = true }; t.Start(); }
        void Done(bool ok) { SetBusy(false); SetStatus(ok ? "Done" : "Finished with errors"); }
    }
}
