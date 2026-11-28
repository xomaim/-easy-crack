// Entry point: command-line interface and a simple WinForms GUI.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace NetDecompiler
{
    public static class Engine
    {
        /// <summary>Decompiles an assembly. Returns 0 on success, 1 on error, 2 if the file is not a .NET assembly.</summary>
        public static int Run(Options o, Action<string> log)
        {
            try
            {
                if (!File.Exists(o.InputPath)) { log("ERROR: file not found: " + o.InputPath); return 1; }
                log("Reading " + o.InputPath + " (as raw bytes - the file is NOT executed or loaded)");
                byte[] data = File.ReadAllBytes(o.InputPath);
                var pe = new PEFile(data);
                log("PE format: " + (pe.Is64 ? "PE32+" : "PE32") + ", machine " + pe.MachineName + ", " + (pe.IsDll ? "DLL" : "EXE") + ", " + pe.Sections.Count + " sections");
                if (!pe.IsManaged)
                {
                    log("RESULT: This is NOT a .NET managed assembly (no CLR runtime header in data directory 14).");
                    log("It is native machine code (e.g. C/C++/Delphi/Go/Rust). Native code cannot be decompiled to C# - that would require a disassembler and produces assembly language, not C#.");
                    return 2;
                }
                log(".NET assembly detected. CLR header v" + pe.RuntimeMajor + "." + pe.RuntimeMinor + (pe.IsILOnly ? ", IL-only" : ", MIXED-MODE (native parts will be skipped)"));
                var md = new MetadataReader(pe);
                log("Metadata version: " + md.VersionString);
                var model = new Model(md);
                foreach (var w in model.Warnings) log("WARNING: " + w);
                log("Assembly: " + model.AssemblyName + " - " + model.Types.Length + " types, " + model.Methods.Length + " methods, " + model.Fields.Length + " fields");

                if (string.IsNullOrEmpty(o.OutputDir))
                    o.OutputDir = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "output"), SafeDir(model.AssemblyName.Length > 0 ? model.AssemblyName : Path.GetFileNameWithoutExtension(o.InputPath)));
                log("Writing C# files to " + o.OutputDir);
                var report = new Report();
                var writer = new CSharpWriter(model, o, report, log);
                writer.WriteAll();
                WriteReport(o, model, report);
                log("");
                log("Done. " + report.Files.Count + " files, " + report.Types + " types.");
                log("Methods: " + report.Methods + " total, " + report.MethodsOk + " fully reconstructed, " + report.MethodsWithProblems + " partially (see NOTE comments), " + report.MethodsFailed + " failed (raw IL emitted instead).");
                if (report.Unsupported.Count > 0)
                {
                    log("Unsupported IL constructs encountered:");
                    foreach (var kv in report.Unsupported) log("   " + kv.Key + " x" + kv.Value);
                }
                log("Full report: " + Path.Combine(o.OutputDir, "_decompile_report.txt"));
                return 0;
            }
            catch (DecompilerException ex) { log("ERROR: " + ex.Message); return 1; }
            catch (Exception ex) { log("UNEXPECTED ERROR: " + ex.GetType().Name + ": " + ex.Message); log(ex.StackTrace ?? ""); return 1; }
        }

        static string SafeDir(string s)
        {
            foreach (char c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
            return s;
        }

        static void WriteReport(Options o, Model m, Report r)
        {
            var sb = new StringBuilder();
            sb.AppendLine("NetDecompiler report");
            sb.AppendLine("Input:  " + o.InputPath);
            sb.AppendLine("Date:   " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("Types:  " + r.Types);
            sb.AppendLine("Methods total: " + r.Methods);
            sb.AppendLine("  fully reconstructed:     " + r.MethodsOk);
            sb.AppendLine("  partially reconstructed: " + r.MethodsWithProblems);
            sb.AppendLine("  failed (raw IL emitted): " + r.MethodsFailed);
            sb.AppendLine();
            sb.AppendLine("Unsupported IL constructs (reported, never silently skipped):");
            if (r.Unsupported.Count == 0) sb.AppendLine("  none");
            foreach (var kv in r.Unsupported) sb.AppendLine("  " + kv.Key + " x" + kv.Value);
            sb.AppendLine();
            sb.AppendLine("Per-method problems:");
            if (r.Lines.Count == 0) sb.AppendLine("  none");
            foreach (var l in r.Lines) sb.AppendLine("  " + l);
            foreach (var w in m.Warnings) sb.AppendLine("  [warning] " + w);
            sb.AppendLine();
            sb.AppendLine("Files written:");
            foreach (var f in r.Files) sb.AppendLine("  " + f);
            File.WriteAllText(Path.Combine(o.OutputDir, "_decompile_report.txt"), sb.ToString(), Encoding.UTF8);
        }
    }

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--gui"))
            {
                try
                {
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    Application.Run(new MainForm());
                    return 0;
                }
                catch (Exception ex) { Console.Error.WriteLine("Could not start GUI: " + ex.Message); return 1; }
            }

            var o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "-h" || a == "--help" || a == "/?") { PrintHelp(); return 0; }
                else if ((a == "-o" || a == "--out") && i + 1 < args.Length) o.OutputDir = args[++i];
                else if (a == "--il") o.IncludeIL = true;
                else if (o.InputPath == null) o.InputPath = a;
                else { Console.Error.WriteLine("Unknown argument: " + a); PrintHelp(); return 1; }
            }
            if (o.InputPath == null) { PrintHelp(); return 1; }
            o.InputPath = Path.GetFullPath(o.InputPath);
            if (o.OutputDir != null) o.OutputDir = Path.GetFullPath(o.OutputDir);
            return Engine.Run(o, Console.WriteLine);
        }

        static void PrintHelp()
        {
            Console.WriteLine("NetDecompiler - reconstructs C# from .NET assemblies using only built-in Windows components.");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  Decompiler.exe                         start the graphical interface");
            Console.WriteLine("  Decompiler.exe <file.exe|file.dll> [-o <output folder>] [--il]");
            Console.WriteLine();
            Console.WriteLine("  -o, --out   output folder (default: output\\<AssemblyName> next to Decompiler.exe)");
            Console.WriteLine("  --il        also include the raw IL of every method as a comment");
            Console.WriteLine();
            Console.WriteLine("Exit codes: 0 = success, 1 = error, 2 = not a .NET assembly.");
        }
    }

    public sealed class MainForm : Form
    {
        readonly TextBox inputBox = new TextBox();
        readonly TextBox outputBox = new TextBox();
        readonly CheckBox ilBox = new CheckBox();
        readonly Button decompileButton = new Button();
        readonly Button openButton = new Button();
        readonly TextBox logBox = new TextBox();
        string lastOutput;

        public MainForm()
        {
            Text = "NetDecompiler - .NET to C# (built-in Windows tools only)";
            Width = 900; Height = 620;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9f);

            var l1 = new Label { Text = "Assembly (.exe / .dll):", Left = 12, Top = 15, Width = 150 };
            inputBox.SetBounds(165, 12, 600, 24);
            inputBox.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            var browseIn = new Button { Text = "Browse...", Left = 775, Top = 10, Width = 95, Anchor = AnchorStyles.Right | AnchorStyles.Top };
            browseIn.Click += delegate
            {
                using (var d = new OpenFileDialog { Filter = ".NET assemblies (*.exe;*.dll)|*.exe;*.dll|All files (*.*)|*.*", Title = "Select a .NET assembly" })
                    if (d.ShowDialog(this) == DialogResult.OK)
                    {
                        inputBox.Text = d.FileName;
                        outputBox.Text = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "output"), Path.GetFileNameWithoutExtension(d.FileName));
                    }
            };

            var l2 = new Label { Text = "Output folder:", Left = 12, Top = 47, Width = 150 };
            outputBox.SetBounds(165, 44, 600, 24);
            outputBox.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            var browseOut = new Button { Text = "Browse...", Left = 775, Top = 42, Width = 95, Anchor = AnchorStyles.Right | AnchorStyles.Top };
            browseOut.Click += delegate
            {
                using (var d = new FolderBrowserDialog { Description = "Folder for reconstructed C# files" })
                    if (d.ShowDialog(this) == DialogResult.OK) outputBox.Text = d.SelectedPath;
            };

            ilBox.Text = "Include raw IL as comments";
            ilBox.SetBounds(165, 76, 250, 24);
            decompileButton.Text = "Decompile";
            decompileButton.SetBounds(165, 104, 120, 30);
            decompileButton.Click += delegate { Start(); };
            openButton.Text = "Open output folder";
            openButton.SetBounds(295, 104, 150, 30);
            openButton.Enabled = false;
            openButton.Click += delegate
            {
                if (lastOutput != null && Directory.Exists(lastOutput)) Process.Start("explorer.exe", "\"" + lastOutput + "\"");
            };

            logBox.Multiline = true;
            logBox.ScrollBars = ScrollBars.Both;
            logBox.WordWrap = false;
            logBox.ReadOnly = true;
            logBox.Font = new Font("Consolas", 9f);
            logBox.SetBounds(12, 145, 858, 420);
            logBox.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top | AnchorStyles.Bottom;

            Controls.AddRange(new Control[] { l1, inputBox, browseIn, l2, outputBox, browseOut, ilBox, decompileButton, openButton, logBox });
            AllowDrop = true;
            DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
            DragDrop += (s, e) =>
            {
                var files = (string[])e.Data.GetData(DataFormats.FileDrop);
                if (files != null && files.Length > 0) inputBox.Text = files[0];
            };
            Log("Select a .NET .exe or .dll (or drag one onto this window) and press Decompile.");
            Log("The selected file is only read as bytes; it is never executed.");
        }

        void Log(string s)
        {
            if (InvokeRequired) { BeginInvoke(new Action<string>(Log), s); return; }
            logBox.AppendText(s + Environment.NewLine);
        }

        void Start()
        {
            if (inputBox.Text.Trim().Length == 0) { MessageBox.Show(this, "Please choose an .exe or .dll first.", "NetDecompiler"); return; }
            var o = new Options
            {
                InputPath = inputBox.Text.Trim().Trim('"'),
                OutputDir = outputBox.Text.Trim().Length > 0 ? outputBox.Text.Trim().Trim('"') : null,
                IncludeIL = ilBox.Checked
            };
            decompileButton.Enabled = false;
            logBox.Clear();
            var th = new Thread(delegate ()
            {
                int code = Engine.Run(o, Log);
                BeginInvoke(new Action(delegate
                {
                    decompileButton.Enabled = true;
                    if (code == 0) { lastOutput = o.OutputDir; openButton.Enabled = true; }
                }));
            });
            th.IsBackground = true;
            th.Start();
        }
    }
}
