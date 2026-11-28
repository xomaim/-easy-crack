// Writes reconstructed types as .cs files: one file per top-level type, folders per namespace.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace NetDecompiler
{
    public sealed class Options
    {
        public string InputPath;
        public string OutputDir;
        public bool IncludeIL;
    }

    public sealed class Report
    {
        public int Types, Methods, MethodsOk, MethodsWithProblems, MethodsFailed;
        public readonly List<string> Lines = new List<string>();
        public readonly Dictionary<string, int> Unsupported = new Dictionary<string, int>();
        public readonly List<string> Files = new List<string>();
    }

    public sealed class CSharpWriter
    {
        readonly Model M;
        readonly Options O;
        readonly Report R;
        StringBuilder sb;
        int indent;
        readonly HashSet<int> consumedMethods = new HashSet<int>();
        readonly HashSet<int> hiddenFields = new HashSet<int>();
        readonly Action<string> log;

        static readonly HashSet<string> NoiseAttributes = new HashSet<string>(new string[] {
            "System.Runtime.CompilerServices.CompilerGeneratedAttribute", "System.Diagnostics.DebuggerBrowsableAttribute",
            "System.Diagnostics.DebuggerHiddenAttribute", "System.Diagnostics.DebuggerStepThroughAttribute",
            "System.Runtime.CompilerServices.AsyncStateMachineAttribute", "System.Runtime.CompilerServices.IteratorStateMachineAttribute",
            "System.Runtime.CompilerServices.ExtensionAttribute", "System.ParamArrayAttribute",
            "System.Runtime.CompilerServices.NullableContextAttribute", "System.Runtime.CompilerServices.NullableAttribute",
            "System.Runtime.CompilerServices.IsReadOnlyAttribute", "System.Runtime.CompilerServices.TupleElementNamesAttribute",
            "System.Reflection.DefaultMemberAttribute", "System.Runtime.CompilerServices.CompilationRelaxationsAttribute",
            "System.Runtime.CompilerServices.RuntimeCompatibilityAttribute", "System.Diagnostics.DebuggableAttribute",
            "System.Runtime.CompilerServices.RefSafetyRulesAttribute", "System.Runtime.CompilerServices.DecimalConstantAttribute",
            "System.Runtime.CompilerServices.IsByRefLikeAttribute", "System.Runtime.CompilerServices.NullablePublicOnlyAttribute",
            "System.Runtime.CompilerServices.EmbeddedAttribute" });

        public CSharpWriter(Model m, Options o, Report r, Action<string> log)
        {
            M = m; O = o; R = r; this.log = log;
        }

        void Line(string s)
        {
            for (int i = 0; i < indent; i++) sb.Append("    ");
            sb.Append(s).Append("\r\n");
        }

        static string SafeFileName(string s)
        {
            foreach (char c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
            if (s.Length > 120) s = s.Substring(0, 120);
            return s.Length == 0 ? "_" : s;
        }

        public void WriteAll()
        {
            Directory.CreateDirectory(O.OutputDir);
            var usedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in M.Types)
            {
                if (t.DeclaringType != null) continue;
                if (t.Name == "<Module>" && t.Fields.Count == 0 && t.Methods.Count == 0) continue;
                M.CurrentNamespace = t.Namespace;
                sb = new StringBuilder();
                indent = 0;
                Line("// Reconstructed by NetDecompiler (built-in-Windows-only .NET decompiler)");
                Line("// Source assembly: " + Path.GetFileName(O.InputPath) + "   Type: " + M.FullName(TableId.TypeDef, t.Row));
                Line("// This is a best-effort reconstruction from CIL, not the original source. See _decompile_report.txt.");
                foreach (var u in new string[] { "System", "System.Collections", "System.Collections.Generic", "System.IO", "System.Text", "System.Threading", "System.Threading.Tasks" })
                    Line("using " + u + ";");
                Line("");
                bool hasNs = t.Namespace.Length > 0;
                if (hasNs) { Line("namespace " + Model.QualifyNamespace(t.Namespace)); Line("{"); indent++; }
                try { WriteType(t); }
                catch (Exception ex)
                {
                    Line("// ERROR: type could not be written: " + ex.Message);
                    R.Lines.Add("[type error] " + M.FullName(TableId.TypeDef, t.Row) + ": " + ex.Message);
                }
                if (hasNs) { indent--; Line("}"); }

                string dir = O.OutputDir;
                if (hasNs) foreach (var part in t.Namespace.Split('.')) dir = Path.Combine(dir, SafeFileName(part));
                Directory.CreateDirectory(dir);
                string baseName = SafeFileName(t.Name == "<Module>" ? "_Module_" : Model.StripArity(t.Name));
                string arity = t.Name != Model.StripArity(t.Name) ? "`" + t.Name.Substring(Model.StripArity(t.Name).Length + 1) : "";
                string file = Path.Combine(dir, baseName + (arity.Length > 0 ? "_" + arity.Substring(1) : "") + ".cs");
                int k = 2;
                while (usedPaths.Contains(file)) file = Path.Combine(dir, baseName + "_" + (k++) + ".cs");
                usedPaths.Add(file);
                File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
                R.Files.Add(file);
            }
            WriteAssemblyInfo();
        }

        void WriteAssemblyInfo()
        {
            M.CurrentNamespace = "";
            sb = new StringBuilder();
            indent = 0;
            Line("// Assembly-level information reconstructed from metadata");
            Line("using System;");
            Line("using System.Reflection;");
            Line("");
            var md = M.MD;
            if (md.RowCounts[TableId.Assembly] > 0)
            {
                Line("// Assembly: " + M.AssemblyName + ", Version=" + md.Get(TableId.Assembly, 1, 1) + "." + md.Get(TableId.Assembly, 1, 2) + "." + md.Get(TableId.Assembly, 1, 3) + "." + md.Get(TableId.Assembly, 1, 4));
                foreach (int ca in M.AttributesOf(TableId.Assembly, 1))
                {
                    string full = M.AttributeTypeFullName(ca);
                    if (NoiseAttributes.Contains(full)) continue;
                    string a = SafeAttr(ca);
                    if (a != null) Line("[assembly: " + a + "]");
                }
            }
            Line("// Metadata runtime version: " + md.VersionString);
            Line("// Machine: " + md.PE.MachineName + (md.PE.Is64 ? " (PE32+)" : " (PE32)") + (md.PE.IsILOnly ? ", IL-only" : ", MIXED-MODE (contains native code that cannot be decompiled)"));
            if (md.PE.EntryPointToken != 0 && (md.PE.EntryPointToken >> 24) == TableId.MethodDef)
            {
                var ep = M.Methods[(md.PE.EntryPointToken & 0xFFFFFF) - 1];
                Line("// Entry point: " + (ep.Owner != null ? M.FullName(TableId.TypeDef, ep.Owner.Row) : "?") + "." + ep.Name);
            }
            Line("// Referenced assemblies:");
            for (int r = 1; r <= md.RowCounts[TableId.AssemblyRef]; r++)
                Line("//   " + md.GetString(md.Get(TableId.AssemblyRef, r, 6)) + " " + md.Get(TableId.AssemblyRef, r, 0) + "." + md.Get(TableId.AssemblyRef, r, 1) + "." + md.Get(TableId.AssemblyRef, r, 2) + "." + md.Get(TableId.AssemblyRef, r, 3));
            if (md.RowCounts[TableId.ManifestResource] > 0)
            {
                Line("// Embedded/linked resources (not extracted):");
                for (int r = 1; r <= md.RowCounts[TableId.ManifestResource]; r++) Line("//   " + md.GetString(md.Get(TableId.ManifestResource, r, 2)));
            }
            string file = Path.Combine(O.OutputDir, "AssemblyInfo.cs");
            File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
            R.Files.Add(file);
        }

        string SafeAttr(int ca)
        {
            try { return M.AttributeText(ca); }
            catch (Exception ex) { return null == ex ? null : "/* attribute unreadable: " + ex.Message.Replace("*/", "") + " */ Obsolete"; }
        }

        void WriteAttributes(int table, int row)
        {
            foreach (int ca in M.AttributesOf(table, row))
            {
                string full;
                try { full = M.AttributeTypeFullName(ca); } catch { continue; }
                if (NoiseAttributes.Contains(full)) continue;
                string a = SafeAttr(ca);
                if (a != null) Line("[" + a + "]");
            }
        }

        // -------------------------------------------------------------- types

        static string TypeAccess(uint f)
        {
            switch (f & 7)
            {
                case 0: return "internal";
                case 1: case 2: return "public";
                case 3: return "private";
                case 4: return "protected";
                case 5: return "internal";
                case 6: return "private protected";
                default: return "protected internal";
            }
        }

        string[] OwnGenericParams(TypeDefInfo t, out GenericParamInfo[] gps)
        {
            int skip = t.DeclaringType != null ? t.DeclaringType.GenericParams.Length : 0;
            var l = new List<GenericParamInfo>();
            for (int i = skip; i < t.GenericParams.Length; i++) l.Add(t.GenericParams[i]);
            gps = l.ToArray();
            var names = new string[gps.Length];
            for (int i = 0; i < gps.Length; i++)
            {
                string v = (gps[i].Flags & 3) == 1 ? "out " : (gps[i].Flags & 3) == 2 ? "in " : "";
                names[i] = v + gps[i].Name;
            }
            return names;
        }

        void WriteConstraints(GenericParamInfo[] gps, GenericContext ctx)
        {
            indent++;
            foreach (var gp in gps)
            {
                var c = M.ConstraintsFor(gp, ctx);
                if (c.Count > 0) Line("where " + gp.Name + " : " + string.Join(", ", c.ToArray()));
            }
            indent--;
        }

        void WriteType(TypeDefInfo t)
        {
            R.Types++;
            WriteAttributes(TableId.TypeDef, t.Row);
            if ((t.Flags & 0x2000) != 0) Line("[Serializable]");
            string access = TypeAccess(t.Flags);
            GenericParamInfo[] gps;
            string[] gnames = OwnGenericParams(t, out gps);
            string gtext = gnames.Length > 0 ? "<" + string.Join(", ", gnames) + ">" : "";
            string name = t.Name == "<Module>" ? "_Module_" : Model.Ident(t.Name);

            if (t.Kind == "delegate") { WriteDelegate(t, access, name, gtext, gps); return; }
            if (t.Kind == "enum") { WriteEnum(t, access, name); return; }

            var mods = new List<string> { access };
            if (t.Kind == "class")
            {
                bool abs = (t.Flags & 0x80) != 0, sealedF = (t.Flags & 0x100) != 0;
                if (abs && sealedF) mods.Add("static");
                else if (abs) mods.Add("abstract");
                else if (sealedF) mods.Add("sealed");
            }
            if (t.Name == "<Module>") mods = new List<string> { "internal", "static" };
            mods.Add(t.Kind == "struct" ? "struct" : t.Kind == "interface" ? "interface" : "class");

            var bases = new List<string>();
            if (t.Kind == "class" && t.ExtendsTable >= 0 && t.BaseFullName != "System.Object")
                bases.Add(M.TypeName(t.ExtendsTable, t.ExtendsRow, t.Ctx));
            foreach (int ii in t.Interfaces)
            {
                int it, ir; M.MD.DecodeCoded(CodedIndex.TypeDefOrRef, M.MD.Get(TableId.InterfaceImpl, ii, 1), out it, out ir);
                bases.Add(M.TypeName(it, ir, t.Ctx));
            }
            Line(string.Join(" ", mods.ToArray()) + " " + name + gtext + (bases.Count > 0 ? " : " + string.Join(", ", bases.ToArray()) : ""));
            WriteConstraints(gps, t.Ctx);
            Line("{");
            indent++;

            // properties/events first so their accessors and backing fields can be hidden
            var propBlocks = new List<KeyValuePair<int, StringBuilder>>();
            foreach (int pr in t.Properties) MarkProperty(M.Props[pr - 1]);
            foreach (int er in t.Events) MarkEvent(M.Events[er - 1]);

            foreach (int fr in t.Fields)
            {
                if (hiddenFields.Contains(fr)) continue;
                WriteField(M.Fields[fr - 1], t);
            }
            if (t.Fields.Count > 0) Line("");
            foreach (int er in t.Events) WriteEvent(M.Events[er - 1], t);
            foreach (int pr in t.Properties) WriteProperty(M.Props[pr - 1], t);
            foreach (int mr in t.Methods)
            {
                if (consumedMethods.Contains(mr)) continue;
                WriteMethod(M.Methods[mr - 1], t);
            }
            foreach (var n in t.Nested)
            {
                try { WriteType(n); Line(""); }
                catch (Exception ex) { Line("// ERROR writing nested type " + n.Name + ": " + ex.Message); }
            }
            indent--;
            Line("}");
        }

        void WriteDelegate(TypeDefInfo t, string access, string name, string gtext, GenericParamInfo[] gps)
        {
            MethodDefInfo invoke = null;
            foreach (int mr in t.Methods) if (M.Methods[mr - 1].Name == "Invoke") invoke = M.Methods[mr - 1];
            if (invoke == null) { Line(access + " delegate void " + name + gtext + "(); // Invoke method not found"); return; }
            Line(access + " delegate " + RetType(invoke) + " " + name + gtext + "(" + ParamList(invoke) + ");");
        }

        void WriteEnum(TypeDefInfo t, string access, string name)
        {
            string underlying = "int";
            foreach (int fr in t.Fields) { var f = M.Fields[fr - 1]; if (!f.IsStatic) underlying = f.Type.Name; }
            Line(access + " enum " + name + (underlying != "int" ? " : " + underlying : ""));
            Line("{");
            indent++;
            var items = new List<string>();
            foreach (int fr in t.Fields)
            {
                var f = M.Fields[fr - 1];
                if (!f.IsStatic) continue;
                string v = M.ConstantFor(TableId.Field, fr);
                items.Add(Model.Sanitize(f.Name) + (v != null ? " = " + v : ""));
            }
            for (int i = 0; i < items.Count; i++) Line(items[i] + (i < items.Count - 1 ? "," : ""));
            indent--;
            Line("}");
        }

        // -------------------------------------------------------------- members

        static string MemberAccess(int f)
        {
            switch (f & 7)
            {
                case 1: return "private";
                case 2: return "private protected";
                case 3: return "internal";
                case 4: return "protected";
                case 5: return "protected internal";
                case 6: return "public";
                default: return "private";
            }
        }

        static int AccessRank(int f)
        {
            switch (f & 7) { case 6: return 5; case 5: return 4; case 4: return 3; case 3: return 2; case 2: return 1; default: return 0; }
        }

        void WriteField(FieldDefInfo f, TypeDefInfo t)
        {
            WriteAttributes(TableId.Field, f.Row);
            var mods = new List<string> { MemberAccess(f.Flags) };
            string init = "";
            if ((f.Flags & 0x40) != 0)
            {
                mods.Add("const");
                string c = M.ConstantFor(TableId.Field, f.Row);
                init = " = " + (c ?? "default(" + f.Type.Name + ")");
            }
            else
            {
                if (f.IsStatic) mods.Add("static");
                if ((f.Flags & 0x20) != 0) mods.Add("readonly");
            }
            string note = (f.Flags & 0x100) != 0 ? " // has initial data (RVA)" : "";
            Line(string.Join(" ", mods.ToArray()) + " " + f.Type.Name + " " + Model.Sanitize(f.Name) + init + ";" + note);
        }

        FieldDefInfo FindField(TypeDefInfo t, string name)
        {
            foreach (int fr in t.Fields) if (M.Fields[fr - 1].Name == name) return M.Fields[fr - 1];
            return null;
        }

        void MarkProperty(PropertyDefInfo p)
        {
            if (p == null) return;
            if (p.Getter > 0) consumedMethods.Add(p.Getter);
            if (p.Setter > 0) consumedMethods.Add(p.Setter);
            var bf = FindField(p.Owner, "<" + p.Name + ">k__BackingField");
            if (bf != null) hiddenFields.Add(bf.Row);
        }

        void MarkEvent(EventDefInfo e)
        {
            if (e == null) return;
            if (e.Adder > 0) consumedMethods.Add(e.Adder);
            if (e.Remover > 0) consumedMethods.Add(e.Remover);
            var bf = FindField(e.Owner, e.Name);
            if (bf != null) hiddenFields.Add(bf.Row);
        }

        string MethodModifiers(MethodDefInfo m, TypeDefInfo t, bool forAccessorList)
        {
            var mods = new List<string>();
            if (t.IsInterface) { if (m.IsStatic) mods.Add("static"); return string.Join(" ", mods.ToArray()); }
            if (m.Name.IndexOf('.') > 0 && !m.Name.StartsWith(".")) return ""; // explicit interface implementation
            mods.Add(MemberAccess(m.Flags));
            if (m.IsStatic) mods.Add("static");
            bool isAbstract = (m.Flags & 0x400) != 0, isVirtual = (m.Flags & 0x40) != 0, newSlot = (m.Flags & 0x100) != 0, final = (m.Flags & 0x20) != 0;
            if (isAbstract) { mods.Add("abstract"); if (!newSlot) mods.Add("override"); }
            else if (isVirtual)
            {
                if (newSlot) { if (!final && t.Kind == "class" && (t.Flags & 0x100) == 0) mods.Add("virtual"); }
                else { if (final) mods.Add("sealed"); mods.Add("override"); }
            }
            if ((m.Flags & 0x2000) != 0) mods.Add("extern");
            else if ((m.ImplFlags & 0x1000) != 0 || ((m.ImplFlags & 3) == 3 && t.Kind != "delegate")) mods.Add("extern");
            return string.Join(" ", mods.ToArray());
        }

        string RetType(MethodDefInfo m)
        {
            var r = m.Sig.Return;
            return (r.ByRef ? "ref " : "") + r.Name;
        }

        string ParamList(MethodDefInfo m) { return ParamList(m, m.Sig.Params.Count); }

        string ParamList(MethodDefInfo m, int count)
        {
            var parts = new List<string>();
            bool ext = M.HasAttribute(TableId.MethodDef, m.Row, "System.Runtime.CompilerServices.ExtensionAttribute");
            var seen = new HashSet<string>();
            for (int i = 0; i < count; i++)
            {
                var pt = m.Sig.Params[i];
                ushort pf = m.ParamFlags[i];
                string mod = "";
                if (pt.ByRef) mod = ((pf & 2) != 0 && (pf & 1) == 0) ? "out " : "ref ";
                int prow = m.ParamRows[i];
                if (prow > 0 && M.HasAttribute(TableId.Param, prow, "System.ParamArrayAttribute")) mod = "params ";
                if (i == 0 && ext) mod = "this " + mod;
                string n = m.ParamNames[i];
                n = string.IsNullOrEmpty(n) ? "p" + i : Model.Sanitize(n);
                if (seen.Contains(n)) n = n + "_" + i;
                seen.Add(n);
                string def = "";
                if ((pf & 0x1000) != 0 && prow > 0)
                {
                    string c = M.ConstantFor(TableId.Param, prow);
                    if (c != null) def = " = " + (c == "null" && pt.VT ? "default(" + pt.Name + ")" : c);
                }
                parts.Add(mod + pt.Name + " " + n + def);
            }
            return string.Join(", ", parts.ToArray());
        }

        static readonly Dictionary<string, string> OperatorNames = new Dictionary<string, string> {
            {"op_Addition","+"},{"op_Subtraction","-"},{"op_Multiply","*"},{"op_Division","/"},{"op_Modulus","%"},
            {"op_Equality","=="},{"op_Inequality","!="},{"op_LessThan","<"},{"op_GreaterThan",">"},{"op_LessThanOrEqual","<="},
            {"op_GreaterThanOrEqual",">="},{"op_BitwiseAnd","&"},{"op_BitwiseOr","|"},{"op_ExclusiveOr","^"},{"op_LeftShift","<<"},
            {"op_RightShift",">>"},{"op_UnaryNegation","-"},{"op_UnaryPlus","+"},{"op_LogicalNot","!"},{"op_OnesComplement","~"},
            {"op_Increment","++"},{"op_Decrement","--"},{"op_True","true"},{"op_False","false"} };

        void WriteMethod(MethodDefInfo m, TypeDefInfo t)
        {
            R.Methods++;
            WriteAttributes(TableId.MethodDef, m.Row);
            string pinv = (m.Flags & 0x2000) != 0 ? M.PInvokeInfo(m.Row) : null;
            if (pinv != null) Line(pinv);
            string mods = MethodModifiers(m, t, false);
            string typeName = t.Name == "<Module>" ? "_Module_" : Model.Ident(t.Name);
            string head;
            GenericParamInfo[] gps = m.GenericParams;
            string gtext = m.GenericNames.Length > 0 ? "<" + string.Join(", ", m.GenericNames) + ">" : "";
            bool isOp = (m.Flags & 0x800) != 0 && OperatorNames.ContainsKey(m.Name);
            if (m.Name == ".ctor") head = mods + " " + typeName + "(" + ParamList(m) + ")";
            else if (m.Name == ".cctor") head = "static " + typeName + "()";
            else if (m.Name == "Finalize" && m.Sig.Params.Count == 0 && (m.Flags & 0x40) != 0 && (m.Flags & 0x100) == 0 && t.Kind == "class") head = "~" + typeName + "()";
            else if (isOp) head = mods + " " + RetType(m) + " operator " + OperatorNames[m.Name] + "(" + ParamList(m) + ")";
            else if ((m.Flags & 0x800) != 0 && (m.Name == "op_Implicit" || m.Name == "op_Explicit"))
                head = mods + " " + (m.Name == "op_Implicit" ? "implicit" : "explicit") + " operator " + RetType(m) + "(" + ParamList(m) + ")";
            else
            {
                string nm = (m.Name.IndexOf('.') > 0 && !m.Name.StartsWith(".")) ? ExplicitName(m.Name) : Model.Sanitize(m.Name);
                head = (mods.Length > 0 ? mods + " " : "") + RetType(m) + " " + nm + gtext + "(" + ParamList(m) + ")";
            }
            head = head.Trim();

            bool noBody = (m.Flags & 0x400) != 0 || t.IsInterface || m.Rva == 0 || (m.Flags & 0x2000) != 0;
            if (noBody)
            {
                Line(head + ";");
                if (gps.Length > 0) WriteConstraints(gps, m.Ctx);
                Line("");
                R.MethodsOk++;
                return;
            }
            if ((m.ImplFlags & 3) == 1)
            {
                Line(head);
                Line("{");
                Line("    // Native (unmanaged) method body - this is machine code, not CIL, and cannot be decompiled to C#.");
                Line("    throw new NotImplementedException();");
                Line("}");
                R.MethodsFailed++;
                R.Lines.Add("[native] " + Describe(m) + ": native code body");
                return;
            }
            WriteBody(m, head, gps, null);
        }

        static string ExplicitName(string raw)
        {
            int dot = raw.LastIndexOf('.');
            string iface = raw.Substring(0, dot), member = raw.Substring(dot + 1);
            var sb = new StringBuilder();
            foreach (char c in iface) sb.Append(char.IsLetterOrDigit(c) || c == '_' || c == '.' || c == '<' || c == '>' || c == ',' ? c : '_');
            string s = sb.ToString().Replace(",", ", ");
            return Model.StripArity(s) + "." + Model.Sanitize(member);
        }

        string Describe(MethodDefInfo m)
        {
            return (m.Owner != null ? M.FullName(TableId.TypeDef, m.Owner.Row) : "?") + "::" + m.Name;
        }

        /// <summary>Decompiles and writes a body. If accessorKeyword is set, writes "get { ... }" style.</summary>
        void WriteBody(MethodDefInfo m, string head, GenericParamInfo[] gps, string accessorKeyword)
        {
            if (O.IncludeIL) WriteILComment(m);
            DecompiledBody body = null;
            string error = null;
            try
            {
                var dec = new MethodDecompiler(M, m);
                body = dec.Run();
                foreach (var kv in dec.Unsupported)
                {
                    int n; R.Unsupported.TryGetValue(kv.Key, out n); R.Unsupported[kv.Key] = n + kv.Value;
                }
            }
            catch (Exception ex) { error = ex.Message; }

            if (body == null)
            {
                Line((accessorKeyword ?? head));
                if (accessorKeyword == null && gps.Length > 0) WriteConstraints(gps, m.Ctx);
                Line("{");
                indent++;
                Line("// DECOMPILATION FAILED: " + error);
                Line("// Raw IL for this method:");
                WriteILLines(m);
                Line("throw new NotImplementedException(\"Decompilation failed - see IL above.\");");
                indent--;
                Line("}");
                if (accessorKeyword == null) Line("");
                R.MethodsFailed++;
                R.Lines.Add("[failed] " + Describe(m) + ": " + error);
                return;
            }
            string h = accessorKeyword ?? head;
            if (accessorKeyword == null && !string.IsNullOrEmpty(body.CtorInitializer)) h += " : " + body.CtorInitializer;
            Line(h);
            if (accessorKeyword == null && gps.Length > 0) WriteConstraints(gps, m.Ctx);
            Line("{");
            indent++;
            foreach (var p in body.Problems) Line("// NOTE: " + p);
            foreach (var d in body.Declarations) Line(d);
            if (body.Declarations.Count > 0 && body.Body.Count > 0) Line("");
            var inner = new StringBuilder();
            new Printer(inner, body.Refs).Print(body.Body, indent);
            sb.Append(inner.ToString());
            indent--;
            Line("}");
            if (accessorKeyword == null) Line("");
            if (body.Problems.Count > 0)
            {
                R.MethodsWithProblems++;
                foreach (var p in body.Problems) R.Lines.Add("[partial] " + Describe(m) + ": " + p);
            }
            else R.MethodsOk++;
        }

        void WriteILComment(MethodDefInfo m)
        {
            Line("/* IL:");
            WriteILLines(m);
            Line("*/");
        }

        void WriteILLines(MethodDefInfo m)
        {
            try
            {
                var body = MethodBody.Read(M.MD.PE, m.Rva);
                foreach (var c in body.Clauses)
                    Line("//   .try IL_" + c.TryOffset.ToString("x4") + "-IL_" + (c.TryOffset + c.TryLength).ToString("x4") + " " + (c.IsFinally ? "finally" : c.IsFault ? "fault" : c.IsFilter ? "filter" : "catch") + " IL_" + c.HandlerOffset.ToString("x4") + "-IL_" + c.HandlerEnd.ToString("x4"));
                foreach (var i in ILReader.Decode(body.Code)) Line("//   " + ILReader.Format(i, M, m.Ctx).Replace("*/", "* /"));
            }
            catch (Exception ex) { Line("//   (IL could not be read: " + ex.Message + ")"); }
        }

        void WriteProperty(PropertyDefInfo p, TypeDefInfo t)
        {
            if (p == null) return;
            MethodDefInfo g = p.Getter > 0 ? M.Methods[p.Getter - 1] : null;
            MethodDefInfo s = p.Setter > 0 ? M.Methods[p.Setter - 1] : null;
            var any = g ?? s;
            if (any == null) { Line("// property " + p.Name + " has no accessors"); return; }
            WriteAttributes(TableId.Property, p.Row);
            bool indexer = p.Sig.Params.Count > 0;
            string name;
            bool explicitImpl = p.Name.IndexOf('.') > 0;
            if (indexer)
            {
                string plist = g != null ? ParamList(g) : ParamList(s, s.Sig.Params.Count - 1);
                name = (explicitImpl ? ExplicitName(p.Name.Substring(0, p.Name.LastIndexOf('.')) + ".x").TrimEnd('x') : "") + "this[" + plist + "]";
            }
            else name = explicitImpl ? ExplicitName(p.Name) : Model.Sanitize(p.Name);

            MethodDefInfo main = any;
            if (g != null && s != null && AccessRank(s.Flags) > AccessRank(g.Flags)) main = s;
            string mods = MethodModifiers(main, t, false);
            string type = (p.Sig.Return.ByRef ? "ref " : "") + p.Sig.Return.Name;
            Line(((mods.Length > 0 ? mods + " " : "") + type + " " + name).Trim());

            string gAcc = g != null && g != main && (g.Flags & 7) != (main.Flags & 7) && !t.IsInterface ? MemberAccess(g.Flags) + " " : "";
            string sAcc = s != null && s != main && (s.Flags & 7) != (main.Flags & 7) && !t.IsInterface ? MemberAccess(s.Flags) + " " : "";

            bool isAuto = FindField(t, "<" + p.Name + ">k__BackingField") != null;
            bool noBodies = t.IsInterface || (any.Flags & 0x400) != 0 || any.Rva == 0;
            if (isAuto || noBodies)
            {
                Line("{ " + (g != null ? gAcc + "get; " : "") + (s != null ? sAcc + "set; " : "") + "}");
                Line("");
                R.Methods += (g != null ? 1 : 0) + (s != null ? 1 : 0);
                R.MethodsOk += (g != null ? 1 : 0) + (s != null ? 1 : 0);
                return;
            }
            Line("{");
            indent++;
            if (g != null) { R.Methods++; WriteBody(g, null, g.GenericParams, gAcc + "get"); }
            if (s != null) { R.Methods++; WriteBody(s, null, s.GenericParams, sAcc + "set"); }
            indent--;
            Line("}");
            Line("");
        }

        void WriteEvent(EventDefInfo e, TypeDefInfo t)
        {
            if (e == null) return;
            MethodDefInfo add = e.Adder > 0 ? M.Methods[e.Adder - 1] : null;
            MethodDefInfo rem = e.Remover > 0 ? M.Methods[e.Remover - 1] : null;
            var any = add ?? rem;
            WriteAttributes(TableId.Event, e.Row);
            string mods = any != null ? MethodModifiers(any, t, false) : "public";
            string name = e.Name.IndexOf('.') > 0 ? ExplicitName(e.Name) : Model.Sanitize(e.Name);
            bool fieldLike = FindField(t, e.Name) != null || t.IsInterface || (any != null && ((any.Flags & 0x400) != 0 || any.Rva == 0));
            if (fieldLike || any == null)
            {
                Line(((mods.Length > 0 ? mods + " " : "") + "event " + e.TypeName + " " + name + ";").Trim());
                Line("");
                return;
            }
            Line(((mods.Length > 0 ? mods + " " : "") + "event " + e.TypeName + " " + name).Trim());
            Line("{");
            indent++;
            if (add != null) { R.Methods++; WriteBody(add, null, add.GenericParams, "add"); }
            if (rem != null) { R.Methods++; WriteBody(rem, null, rem.GenericParams, "remove"); }
            indent--;
            Line("}");
            Line("");
        }
    }
}
