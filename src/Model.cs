// Builds a type model from metadata tables and decodes signatures into C# type names.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace NetDecompiler
{
    public sealed class GenericContext
    {
        public readonly string[] TypeParams;
        public readonly string[] MethodParams;
        public GenericContext(string[] typeParams, string[] methodParams) { TypeParams = typeParams; MethodParams = methodParams; }
        public static readonly GenericContext Empty = new GenericContext(null, null);
    }

    public sealed class TypeSig
    {
        public string Name;
        public bool ByRef, Pinned, VT;
        public TypeSig(string name, bool vt) { Name = name; VT = vt; }
        public override string ToString() { return Name; }
    }

    public sealed class MethodSig
    {
        public byte CallConv;
        public bool HasThis, ExplicitThis;
        public int GenericParamCount;
        public TypeSig Return;
        public readonly List<TypeSig> Params = new List<TypeSig>();
        public bool IsVarArg { get { return (CallConv & 0x0F) == 5; } }
    }

    public sealed class GenericParamInfo { public int Row, Number; public ushort Flags; public string Name; }

    public sealed class TypeDefInfo
    {
        public int Row;
        public string Name, Namespace;
        public uint Flags;
        public TypeDefInfo DeclaringType;
        public readonly List<TypeDefInfo> Nested = new List<TypeDefInfo>();
        public readonly List<int> Fields = new List<int>(), Methods = new List<int>(), Properties = new List<int>(), Events = new List<int>();
        public readonly List<int> Interfaces = new List<int>(); // InterfaceImpl rows
        public GenericParamInfo[] GenericParams = new GenericParamInfo[0];
        public string[] GenericNames = new string[0];
        public int ExtendsTable = -1, ExtendsRow;
        public string BaseFullName = "";
        public string Kind = "class";
        public GenericContext Ctx;
        public bool IsInterface { get { return (Flags & 0x20) != 0; } }
    }

    public sealed class FieldDefInfo
    {
        public int Row; public string Name; public ushort Flags; public TypeSig Type; public TypeDefInfo Owner;
        public bool IsStatic { get { return (Flags & 0x10) != 0; } }
    }

    public sealed class MethodDefInfo
    {
        public int Row; public string Name; public uint Rva; public ushort ImplFlags, Flags; public uint SigBlob;
        public MethodSig Sig; public TypeDefInfo Owner;
        public GenericParamInfo[] GenericParams = new GenericParamInfo[0];
        public string[] GenericNames = new string[0];
        public string[] ParamNames; public ushort[] ParamFlags; public int[] ParamRows;
        public GenericContext Ctx;
        public bool IsStatic { get { return (Flags & 0x10) != 0; } }
    }

    public sealed class PropertyDefInfo { public int Row; public string Name; public ushort Flags; public MethodSig Sig; public int Getter, Setter; public TypeDefInfo Owner; }
    public sealed class EventDefInfo { public int Row; public string Name; public string TypeName; public int Adder, Remover, Raiser; public TypeDefInfo Owner; }

    /// <summary>A resolved method or field reference used by IL (MethodDef, MemberRef, MethodSpec, Field).</summary>
    public sealed class MemberRefInfo
    {
        public string DeclType = "";
        public string DeclFullName = "";
        public string Name = "";
        public bool IsField;
        public MethodSig MSig;
        public TypeSig FType;
        public MethodDefInfo Def;
        public FieldDefInfo FDef;
        public TypeDefInfo DeclDef;
        public string[] MethodGenArgs;
    }

    public static class Lit
    {
        public static string Str(string s)
        {
            var sb = new StringBuilder("\"");
            foreach (char c in s) AppendChar(sb, c, '"');
            return sb.Append('"').ToString();
        }

        public static string Char(char c)
        {
            var sb = new StringBuilder("'");
            AppendChar(sb, c, '\'');
            return sb.Append('\'').ToString();
        }

        static void AppendChar(StringBuilder sb, char c, char quote)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); return;
                case '\n': sb.Append("\\n"); return;
                case '\r': sb.Append("\\r"); return;
                case '\t': sb.Append("\\t"); return;
                case '\0': sb.Append("\\0"); return;
            }
            if (c == quote) { sb.Append('\\').Append(c); return; }
            if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || char.IsSurrogate(c) || c == (char)0x2028 || c == (char)0x2029 || c == (char)0xFFFF || c == (char)0xFFFE)
            { sb.Append("\\u").Append(((int)c).ToString("X4")); return; }
            sb.Append(c);
        }

        public static string Float(float f)
        {
            if (float.IsNaN(f)) return "float.NaN";
            if (float.IsPositiveInfinity(f)) return "float.PositiveInfinity";
            if (float.IsNegativeInfinity(f)) return "float.NegativeInfinity";
            return f.ToString("R", CultureInfo.InvariantCulture) + "f";
        }

        public static string Double(double v)
        {
            if (double.IsNaN(v)) return "double.NaN";
            if (double.IsPositiveInfinity(v)) return "double.PositiveInfinity";
            if (double.IsNegativeInfinity(v)) return "double.NegativeInfinity";
            string s = v.ToString("R", CultureInfo.InvariantCulture);
            if (s.IndexOf('.') < 0 && s.IndexOf('E') < 0) s += ".0";
            return s;
        }
    }

    public sealed class Model
    {
        public readonly MetadataReader MD;
        public TypeDefInfo[] Types;
        public FieldDefInfo[] Fields;
        public MethodDefInfo[] Methods;
        public PropertyDefInfo[] Props;
        public EventDefInfo[] Events;
        public string CurrentNamespace = "";
        public string AssemblyName = "";
        public readonly List<string> Warnings = new List<string>();

        public static readonly HashSet<string> AutoUsings = new HashSet<string>(new string[] {
            "System", "System.Collections", "System.Collections.Generic", "System.IO", "System.Text", "System.Threading", "System.Threading.Tasks" });

        readonly Dictionary<long, List<GenericParamInfo>> genericParams = new Dictionary<long, List<GenericParamInfo>>();
        readonly Dictionary<int, List<int>> gpConstraints = new Dictionary<int, List<int>>();
        readonly Dictionary<long, int> constants = new Dictionary<long, int>();
        readonly Dictionary<long, List<int>> customAttrs = new Dictionary<long, List<int>>();
        readonly Dictionary<int, int> fieldRva = new Dictionary<int, int>();
        readonly Dictionary<int, int> implMap = new Dictionary<int, int>();

        static readonly HashSet<string> Keywords = new HashSet<string>(("abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while").Split(' '));

        static readonly Dictionary<string, string> Aliases = new Dictionary<string, string> {
            {"System.Void","void"},{"System.Boolean","bool"},{"System.Char","char"},{"System.SByte","sbyte"},{"System.Byte","byte"},
            {"System.Int16","short"},{"System.UInt16","ushort"},{"System.Int32","int"},{"System.UInt32","uint"},{"System.Int64","long"},
            {"System.UInt64","ulong"},{"System.Single","float"},{"System.Double","double"},{"System.String","string"},
            {"System.Object","object"},{"System.Decimal","decimal"} };

        static readonly HashSet<string> ValuePrims = new HashSet<string>(new string[] {
            "bool","char","sbyte","byte","short","ushort","int","uint","long","ulong","float","double","decimal","IntPtr","UIntPtr" });
        static readonly HashSet<string> Numeric = new HashSet<string>(new string[] {
            "char","sbyte","byte","short","ushort","int","uint","long","ulong","float","double","decimal" });

        public static bool IsPrimitiveValue(string t) { return t != null && ValuePrims.Contains(t); }
        public static bool IsNumeric(string t) { return t != null && Numeric.Contains(t); }

        public Model(MetadataReader md)
        {
            MD = md;
            if (md.RowCounts[TableId.Assembly] > 0) AssemblyName = md.GetString(md.Get(TableId.Assembly, 1, 7));
            else if (md.RowCounts[TableId.Module] > 0) AssemblyName = md.GetString(md.Get(TableId.Module, 1, 1));
            Build();
        }

        static long Key(int table, int row) { return ((long)table << 32) | (uint)row; }

        void Build()
        {
            // Generic parameters
            for (int r = 1; r <= MD.RowCounts[TableId.GenericParam]; r++)
            {
                int ot, orow;
                MD.DecodeCoded(CodedIndex.TypeOrMethodDef, MD.Get(TableId.GenericParam, r, 2), out ot, out orow);
                var gp = new GenericParamInfo { Row = r, Number = (int)MD.Get(TableId.GenericParam, r, 0), Flags = (ushort)MD.Get(TableId.GenericParam, r, 1), Name = Sanitize(MD.GetString(MD.Get(TableId.GenericParam, r, 3))) };
                List<GenericParamInfo> l;
                if (!genericParams.TryGetValue(Key(ot, orow), out l)) genericParams[Key(ot, orow)] = l = new List<GenericParamInfo>();
                l.Add(gp);
            }
            foreach (var l in genericParams.Values) l.Sort((a, b) => a.Number.CompareTo(b.Number));
            for (int r = 1; r <= MD.RowCounts[TableId.GenericParamConstraint]; r++)
            {
                int owner = (int)MD.Get(TableId.GenericParamConstraint, r, 0);
                List<int> l;
                if (!gpConstraints.TryGetValue(owner, out l)) gpConstraints[owner] = l = new List<int>();
                l.Add(r);
            }
            for (int r = 1; r <= MD.RowCounts[TableId.Constant]; r++)
            {
                int t, row; MD.DecodeCoded(CodedIndex.HasConstant, MD.Get(TableId.Constant, r, 1), out t, out row);
                constants[Key(t, row)] = r;
            }
            for (int r = 1; r <= MD.RowCounts[TableId.CustomAttribute]; r++)
            {
                int t, row; MD.DecodeCoded(CodedIndex.HasCustomAttribute, MD.Get(TableId.CustomAttribute, r, 0), out t, out row);
                List<int> l;
                if (!customAttrs.TryGetValue(Key(t, row), out l)) customAttrs[Key(t, row)] = l = new List<int>();
                l.Add(r);
            }
            for (int r = 1; r <= MD.RowCounts[TableId.FieldRVA]; r++) fieldRva[(int)MD.Get(TableId.FieldRVA, r, 1)] = r;
            for (int r = 1; r <= MD.RowCounts[TableId.ImplMap]; r++)
            {
                int t, row; MD.DecodeCoded(CodedIndex.MemberForwarded, MD.Get(TableId.ImplMap, r, 1), out t, out row);
                if (t == TableId.MethodDef) implMap[row] = r;
            }

            int nt = MD.RowCounts[TableId.TypeDef];
            Types = new TypeDefInfo[nt];
            Fields = new FieldDefInfo[MD.RowCounts[TableId.Field]];
            Methods = new MethodDefInfo[MD.RowCounts[TableId.MethodDef]];
            for (int r = 1; r <= nt; r++)
            {
                var t = new TypeDefInfo { Row = r };
                t.Flags = MD.Get(TableId.TypeDef, r, 0);
                t.Name = MD.GetString(MD.Get(TableId.TypeDef, r, 1));
                t.Namespace = MD.GetString(MD.Get(TableId.TypeDef, r, 2));
                uint ext = MD.Get(TableId.TypeDef, r, 3);
                if (ext != 0) MD.DecodeCoded(CodedIndex.TypeDefOrRef, ext, out t.ExtendsTable, out t.ExtendsRow);
                List<GenericParamInfo> gps;
                if (genericParams.TryGetValue(Key(TableId.TypeDef, r), out gps)) t.GenericParams = gps.ToArray();
                t.GenericNames = new string[t.GenericParams.Length];
                for (int i = 0; i < t.GenericNames.Length; i++) t.GenericNames[i] = t.GenericParams[i].Name;
                t.Ctx = new GenericContext(t.GenericNames, null);
                Types[r - 1] = t;

                int fs = (int)MD.Get(TableId.TypeDef, r, 4), fe = MD.ListEnd(TableId.TypeDef, r, 4, TableId.FieldPtr, TableId.Field);
                for (int i = fs; i < fe; i++)
                {
                    int fr = MD.FieldAt(i);
                    if (fr < 1 || fr > Fields.Length) continue;
                    Fields[fr - 1] = new FieldDefInfo { Row = fr, Owner = t };
                    t.Fields.Add(fr);
                }
                int ms = (int)MD.Get(TableId.TypeDef, r, 5), me = MD.ListEnd(TableId.TypeDef, r, 5, TableId.MethodPtr, TableId.MethodDef);
                for (int i = ms; i < me; i++)
                {
                    int mr = MD.MethodAt(i);
                    if (mr < 1 || mr > Methods.Length) continue;
                    Methods[mr - 1] = new MethodDefInfo { Row = mr, Owner = t };
                    t.Methods.Add(mr);
                }
            }
            for (int r = 1; r <= MD.RowCounts[TableId.NestedClass]; r++)
            {
                int nested = (int)MD.Get(TableId.NestedClass, r, 0), enc = (int)MD.Get(TableId.NestedClass, r, 1);
                if (nested < 1 || nested > nt || enc < 1 || enc > nt) continue;
                Types[nested - 1].DeclaringType = Types[enc - 1];
                Types[enc - 1].Nested.Add(Types[nested - 1]);
            }
            for (int r = 1; r <= MD.RowCounts[TableId.InterfaceImpl]; r++)
            {
                int cls = (int)MD.Get(TableId.InterfaceImpl, r, 0);
                if (cls >= 1 && cls <= nt) Types[cls - 1].Interfaces.Add(r);
            }
            foreach (var t in Types)
            {
                t.BaseFullName = t.ExtendsTable >= 0 ? FullName(t.ExtendsTable, t.ExtendsRow) : "";
                string full = FullName(TableId.TypeDef, t.Row);
                if (t.IsInterface) t.Kind = "interface";
                else if (t.BaseFullName == "System.Enum") t.Kind = "enum";
                else if (t.BaseFullName == "System.ValueType" && full != "System.Enum") t.Kind = "struct";
                else if (t.BaseFullName == "System.MulticastDelegate") t.Kind = "delegate";
                else t.Kind = "class";
            }

            // Fields
            for (int i = 0; i < Fields.Length; i++)
            {
                var f = Fields[i];
                if (f == null) { f = Fields[i] = new FieldDefInfo { Row = i + 1, Owner = null }; }
                f.Flags = (ushort)MD.Get(TableId.Field, f.Row, 0);
                f.Name = MD.GetString(MD.Get(TableId.Field, f.Row, 1));
                try
                {
                    byte[] sig = MD.GetBlob(MD.Get(TableId.Field, f.Row, 2));
                    int p = 1;
                    f.Type = DecodeType(sig, ref p, f.Owner != null ? f.Owner.Ctx : GenericContext.Empty);
                }
                catch (Exception ex) { f.Type = new TypeSig("object /* bad signature: " + ex.Message.Replace("*/", "") + " */", false); }
            }

            // Methods + params
            for (int i = 0; i < Methods.Length; i++)
            {
                var m = Methods[i];
                if (m == null) { m = Methods[i] = new MethodDefInfo { Row = i + 1 }; }
                int r = m.Row;
                m.Rva = MD.Get(TableId.MethodDef, r, 0);
                m.ImplFlags = (ushort)MD.Get(TableId.MethodDef, r, 1);
                m.Flags = (ushort)MD.Get(TableId.MethodDef, r, 2);
                m.Name = MD.GetString(MD.Get(TableId.MethodDef, r, 3));
                m.SigBlob = MD.Get(TableId.MethodDef, r, 4);
                List<GenericParamInfo> gps;
                if (genericParams.TryGetValue(Key(TableId.MethodDef, r), out gps)) m.GenericParams = gps.ToArray();
                m.GenericNames = new string[m.GenericParams.Length];
                for (int k = 0; k < m.GenericNames.Length; k++) m.GenericNames[k] = m.GenericParams[k].Name;
                m.Ctx = new GenericContext(m.Owner != null ? m.Owner.GenericNames : null, m.GenericNames);
                try { m.Sig = DecodeMethodSig(MD.GetBlob(m.SigBlob), m.Ctx); }
                catch (Exception ex)
                {
                    m.Sig = new MethodSig { Return = new TypeSig("void", false), HasThis = (m.Flags & 0x10) == 0 };
                    Warnings.Add("Bad signature on method " + m.Name + ": " + ex.Message);
                }
                int n = m.Sig.Params.Count;
                m.ParamNames = new string[n]; m.ParamFlags = new ushort[n]; m.ParamRows = new int[n];
                int ps = (int)MD.Get(TableId.MethodDef, r, 5), pe = MD.ListEnd(TableId.MethodDef, r, 5, TableId.ParamPtr, TableId.Param);
                for (int k = ps; k < pe; k++)
                {
                    int pr = MD.ParamAt(k);
                    if (pr < 1 || pr > MD.RowCounts[TableId.Param]) continue;
                    int seq = (int)MD.Get(TableId.Param, pr, 1);
                    if (seq < 1 || seq > n) continue;
                    m.ParamFlags[seq - 1] = (ushort)MD.Get(TableId.Param, pr, 0);
                    m.ParamNames[seq - 1] = MD.GetString(MD.Get(TableId.Param, pr, 2));
                    m.ParamRows[seq - 1] = pr;
                }
            }

            // Properties
            Props = new PropertyDefInfo[MD.RowCounts[TableId.Property]];
            for (int r = 1; r <= MD.RowCounts[TableId.PropertyMap]; r++)
            {
                int parent = (int)MD.Get(TableId.PropertyMap, r, 0);
                int s = (int)MD.Get(TableId.PropertyMap, r, 1), e = MD.ListEnd(TableId.PropertyMap, r, 1, TableId.PropertyPtr, TableId.Property);
                for (int k = s; k < e; k++)
                {
                    int pr = MD.PropertyAt(k);
                    if (pr < 1 || pr > Props.Length || parent < 1 || parent > nt) continue;
                    var owner = Types[parent - 1];
                    var p = new PropertyDefInfo { Row = pr, Owner = owner };
                    p.Flags = (ushort)MD.Get(TableId.Property, pr, 0);
                    p.Name = MD.GetString(MD.Get(TableId.Property, pr, 1));
                    try { p.Sig = DecodeMethodSig(MD.GetBlob(MD.Get(TableId.Property, pr, 2)), owner.Ctx); }
                    catch { p.Sig = new MethodSig { Return = new TypeSig("object", false) }; }
                    Props[pr - 1] = p;
                    owner.Properties.Add(pr);
                }
            }
            // Events
            Events = new EventDefInfo[MD.RowCounts[TableId.Event]];
            for (int r = 1; r <= MD.RowCounts[TableId.EventMap]; r++)
            {
                int parent = (int)MD.Get(TableId.EventMap, r, 0);
                int s = (int)MD.Get(TableId.EventMap, r, 1), e = MD.ListEnd(TableId.EventMap, r, 1, TableId.EventPtr, TableId.Event);
                for (int k = s; k < e; k++)
                {
                    int er = MD.EventAt(k);
                    if (er < 1 || er > Events.Length || parent < 1 || parent > nt) continue;
                    var owner = Types[parent - 1];
                    var ev = new EventDefInfo { Row = er, Owner = owner };
                    ev.Name = MD.GetString(MD.Get(TableId.Event, er, 1));
                    int tt, tr; MD.DecodeCoded(CodedIndex.TypeDefOrRef, MD.Get(TableId.Event, er, 2), out tt, out tr);
                    ev.TypeName = TypeName(tt, tr, owner.Ctx);
                    Events[er - 1] = ev;
                    owner.Events.Add(er);
                }
            }
            // Accessors
            for (int r = 1; r <= MD.RowCounts[TableId.MethodSemantics]; r++)
            {
                int sem = (int)MD.Get(TableId.MethodSemantics, r, 0);
                int method = (int)MD.Get(TableId.MethodSemantics, r, 1);
                int at, ar; MD.DecodeCoded(CodedIndex.HasSemantics, MD.Get(TableId.MethodSemantics, r, 2), out at, out ar);
                if (at == TableId.Property && ar >= 1 && ar <= Props.Length && Props[ar - 1] != null)
                {
                    if ((sem & 0x1) != 0) Props[ar - 1].Setter = method;
                    if ((sem & 0x2) != 0) Props[ar - 1].Getter = method;
                }
                else if (at == TableId.Event && ar >= 1 && ar <= Events.Length && Events[ar - 1] != null)
                {
                    if ((sem & 0x8) != 0) Events[ar - 1].Adder = method;
                    if ((sem & 0x10) != 0) Events[ar - 1].Remover = method;
                    if ((sem & 0x20) != 0) Events[ar - 1].Raiser = method;
                }
            }
        }

        // ---------------- names ----------------

        public static string Sanitize(string n)
        {
            if (string.IsNullOrEmpty(n)) return "_";
            var sb = new StringBuilder(n.Length);
            foreach (char c in n) sb.Append(char.IsLetterOrDigit(c) || c == '_' ? c : '_');
            string s = sb.ToString();
            if (char.IsDigit(s[0])) s = "_" + s;
            if (Keywords.Contains(s)) s = "@" + s;
            return s;
        }

        public static string StripArity(string n)
        {
            int i = n.LastIndexOf('`');
            if (i > 0)
            {
                bool digits = i + 1 < n.Length;
                for (int k = i + 1; k < n.Length; k++) if (!char.IsDigit(n[k])) digits = false;
                if (digits) return n.Substring(0, i);
            }
            return n;
        }

        public static string Ident(string n) { return Sanitize(StripArity(n)); }

        public static string QualifyNamespace(string ns)
        {
            var parts = ns.Split('.');
            for (int i = 0; i < parts.Length; i++) parts[i] = Sanitize(parts[i]);
            return string.Join(".", parts);
        }

        string Qualify(string ns, string name)
        {
            string full = ns.Length > 0 ? ns + "." + name : name;
            string alias;
            if (Aliases.TryGetValue(full, out alias)) return alias;
            string simple = Ident(name);
            if (ns.Length == 0 || ns == CurrentNamespace || AutoUsings.Contains(ns)) return simple;
            return "global::" + QualifyNamespace(ns) + "." + simple;
        }

        public string TypeDefName(int row)
        {
            var t = Types[row - 1];
            if (t.DeclaringType != null) return TypeDefName(t.DeclaringType.Row) + "." + Ident(t.Name);
            return Qualify(t.Namespace, t.Name);
        }

        public string TypeRefName(int row)
        {
            int st, sr; MD.DecodeCoded(CodedIndex.ResolutionScope, MD.Get(TableId.TypeRef, row, 0), out st, out sr);
            string name = MD.GetString(MD.Get(TableId.TypeRef, row, 1));
            string ns = MD.GetString(MD.Get(TableId.TypeRef, row, 2));
            if (st == TableId.TypeRef && sr > 0) return TypeRefName(sr) + "." + Ident(name);
            return Qualify(ns, name);
        }

        public string FullName(int table, int row)
        {
            if (row <= 0) return "";
            if (table == TableId.TypeDef)
            {
                var t = Types[row - 1];
                if (t.DeclaringType != null) return FullName(TableId.TypeDef, t.DeclaringType.Row) + "/" + t.Name;
                return t.Namespace.Length > 0 ? t.Namespace + "." + t.Name : t.Name;
            }
            if (table == TableId.TypeRef)
            {
                int st, sr; MD.DecodeCoded(CodedIndex.ResolutionScope, MD.Get(TableId.TypeRef, row, 0), out st, out sr);
                string name = MD.GetString(MD.Get(TableId.TypeRef, row, 1));
                string ns = MD.GetString(MD.Get(TableId.TypeRef, row, 2));
                if (st == TableId.TypeRef && sr > 0) return FullName(TableId.TypeRef, sr) + "/" + name;
                return ns.Length > 0 ? ns + "." + name : name;
            }
            if (table == TableId.TypeSpec)
            {
                byte[] b = MD.GetBlob(MD.Get(TableId.TypeSpec, row, 0));
                if (b.Length > 2 && b[0] == 0x15)
                {
                    int p = 2; uint tok = MetadataReader.ReadCompressedUInt(b, ref p);
                    int tt, tr; DecodeTypeDefOrRefEncoded(tok, out tt, out tr);
                    return FullName(tt, tr);
                }
            }
            return "";
        }

        public string TypeName(int table, int row, GenericContext ctx)
        {
            if (row <= 0) return "object";
            if (table == TableId.TypeDef) return TypeDefName(row);
            if (table == TableId.TypeRef) return TypeRefName(row);
            if (table == TableId.TypeSpec) return TypeSpec(row, ctx).Name;
            return "object";
        }

        public TypeSig TypeSpec(int row, GenericContext ctx)
        {
            byte[] b = MD.GetBlob(MD.Get(TableId.TypeSpec, row, 0));
            int p = 0;
            return DecodeType(b, ref p, ctx);
        }

        public bool IsValueTypeDef(int table, int row)
        {
            if (table == TableId.TypeDef && row > 0) { var k = Types[row - 1].Kind; return k == "struct" || k == "enum"; }
            return false;
        }

        public string TypeFromToken(uint token, GenericContext ctx)
        {
            int table = (int)(token >> 24), row = (int)(token & 0xFFFFFF);
            return TypeName(table, row, ctx);
        }

        public TypeSig TypeSigFromToken(uint token, GenericContext ctx)
        {
            int table = (int)(token >> 24), row = (int)(token & 0xFFFFFF);
            if (table == TableId.TypeSpec) return TypeSpec(row, ctx);
            string n = TypeName(table, row, ctx);
            string full = FullName(table, row);
            bool vt = IsPrimitiveValue(n) || IsValueTypeDef(table, row) || full == "System.ValueType";
            return new TypeSig(n, vt);
        }

        public void DecodeTypeDefOrRefEncoded(uint v, out int table, out int row)
        {
            int tag = (int)(v & 3);
            row = (int)(v >> 2);
            table = tag == 0 ? TableId.TypeDef : tag == 1 ? TableId.TypeRef : TableId.TypeSpec;
        }

        // ---------------- signatures ----------------

        static string GP(string[] names, int n, string prefix)
        {
            if (names != null && n < names.Length) return names[n];
            return prefix + n;
        }

        public TypeSig DecodeType(byte[] b, ref int p, GenericContext ctx)
        {
            bool byRef = false, pinned = false;
            while (p < b.Length)
            {
                byte e = b[p];
                if (e == 0x1F || e == 0x20) { p++; MetadataReader.ReadCompressedUInt(b, ref p); continue; }
                if (e == 0x10) { p++; byRef = true; continue; }
                if (e == 0x45) { p++; pinned = true; continue; }
                if (e == 0x41) { p++; continue; }
                break;
            }
            TypeSig t = DecodeCore(b, ref p, ctx);
            if (byRef || pinned) t = new TypeSig(t.Name, t.VT) { ByRef = byRef, Pinned = pinned };
            return t;
        }

        TypeSig DecodeCore(byte[] b, ref int p, GenericContext ctx)
        {
            if (p >= b.Length) throw new DecompilerException("Signature ended unexpectedly.");
            if (ctx == null) ctx = GenericContext.Empty;
            byte e = b[p++];
            switch (e)
            {
                case 0x01: return new TypeSig("void", false);
                case 0x02: return new TypeSig("bool", true);
                case 0x03: return new TypeSig("char", true);
                case 0x04: return new TypeSig("sbyte", true);
                case 0x05: return new TypeSig("byte", true);
                case 0x06: return new TypeSig("short", true);
                case 0x07: return new TypeSig("ushort", true);
                case 0x08: return new TypeSig("int", true);
                case 0x09: return new TypeSig("uint", true);
                case 0x0A: return new TypeSig("long", true);
                case 0x0B: return new TypeSig("ulong", true);
                case 0x0C: return new TypeSig("float", true);
                case 0x0D: return new TypeSig("double", true);
                case 0x0E: return new TypeSig("string", false);
                case 0x16: return new TypeSig("TypedReference", true);
                case 0x18: return new TypeSig("IntPtr", true);
                case 0x19: return new TypeSig("UIntPtr", true);
                case 0x1C: return new TypeSig("object", false);
                case 0x0F: { var inner = DecodeType(b, ref p, ctx); return new TypeSig(inner.Name + "*", true); }
                case 0x11:
                case 0x12:
                    {
                        uint tok = MetadataReader.ReadCompressedUInt(b, ref p);
                        int tt, tr; DecodeTypeDefOrRefEncoded(tok, out tt, out tr);
                        return new TypeSig(TypeName(tt, tr, ctx), e == 0x11);
                    }
                case 0x13: { int n = (int)MetadataReader.ReadCompressedUInt(b, ref p); return new TypeSig(GP(ctx.TypeParams, n, "T"), false); }
                case 0x1E: { int n = (int)MetadataReader.ReadCompressedUInt(b, ref p); return new TypeSig(GP(ctx.MethodParams, n, "M"), false); }
                case 0x14:
                    {
                        var et = DecodeType(b, ref p, ctx);
                        int rank = (int)MetadataReader.ReadCompressedUInt(b, ref p);
                        int ns = (int)MetadataReader.ReadCompressedUInt(b, ref p);
                        for (int i = 0; i < ns; i++) MetadataReader.ReadCompressedUInt(b, ref p);
                        int nl = (int)MetadataReader.ReadCompressedUInt(b, ref p);
                        for (int i = 0; i < nl; i++) MetadataReader.ReadCompressedInt(b, ref p);
                        return new TypeSig(et.Name + "[" + new string(',', Math.Max(0, rank - 1)) + "]", false);
                    }
                case 0x1D: { var et = DecodeType(b, ref p, ctx); return new TypeSig(et.Name + "[]", false); }
                case 0x15:
                    {
                        byte kind = b[p++];
                        uint tok = MetadataReader.ReadCompressedUInt(b, ref p);
                        int n = (int)MetadataReader.ReadCompressedUInt(b, ref p);
                        var args = new List<string>();
                        for (int i = 0; i < n; i++) args.Add(DecodeType(b, ref p, ctx).Name);
                        int tt, tr; DecodeTypeDefOrRefEncoded(tok, out tt, out tr);
                        string full = FullName(tt, tr);
                        if (full == "System.Nullable`1" && n == 1) return new TypeSig(args[0] + "?", true);
                        return new TypeSig(GenericInstName(tt, tr, args, ctx), kind == 0x11);
                    }
                case 0x1B: { DecodeMethodSig(b, ref p, ctx); return new TypeSig("IntPtr /* function pointer */", true); }
                default:
                    throw new DecompilerException("Unsupported element type 0x" + e.ToString("X2") + " in signature.");
            }
        }

        // Nested generic types carry their parent's arguments first: Outer`1/Inner`1 with <A,B> => Outer<A>.Inner<B>
        string GenericInstName(int table, int row, List<string> args, GenericContext ctx)
        {
            var chain = new List<KeyValuePair<string, int>>(); // name, arity
            string prefix = null;
            if (table == TableId.TypeDef)
            {
                var t = Types[row - 1];
                var stack = new List<TypeDefInfo>();
                for (var x = t; x != null; x = x.DeclaringType) stack.Insert(0, x);
                prefix = Qualify(stack[0].Namespace, stack[0].Name);
                foreach (var x in stack) chain.Add(new KeyValuePair<string, int>(x.Name, Arity(x.Name)));
            }
            else if (table == TableId.TypeRef)
            {
                var stack = new List<int>();
                int cur = row;
                while (true)
                {
                    stack.Insert(0, cur);
                    int st, sr; MD.DecodeCoded(CodedIndex.ResolutionScope, MD.Get(TableId.TypeRef, cur, 0), out st, out sr);
                    if (st == TableId.TypeRef && sr > 0) cur = sr; else break;
                }
                string ns0 = MD.GetString(MD.Get(TableId.TypeRef, stack[0], 2));
                string n0 = MD.GetString(MD.Get(TableId.TypeRef, stack[0], 1));
                prefix = Qualify(ns0, n0);
                foreach (int r in stack) { string nm = MD.GetString(MD.Get(TableId.TypeRef, r, 1)); chain.Add(new KeyValuePair<string, int>(nm, Arity(nm))); }
            }
            else return TypeName(table, row, ctx) + "<" + string.Join(", ", args.ToArray()) + ">";

            var sb = new StringBuilder();
            int used = 0;
            for (int i = 0; i < chain.Count; i++)
            {
                if (i == 0) sb.Append(prefix); else sb.Append('.').Append(Ident(chain[i].Key));
                int a = chain[i].Value;
                if (a > 0 && used + a <= args.Count)
                {
                    sb.Append('<').Append(string.Join(", ", args.GetRange(used, a).ToArray())).Append('>');
                    used += a;
                }
            }
            if (used == 0 && args.Count > 0) sb.Append('<').Append(string.Join(", ", args.ToArray())).Append('>');
            return sb.ToString();
        }

        static int Arity(string n)
        {
            int i = n.LastIndexOf('`');
            int a;
            if (i > 0 && int.TryParse(n.Substring(i + 1), out a)) return a;
            return 0;
        }

        public MethodSig DecodeMethodSig(byte[] b, GenericContext ctx)
        {
            int p = 0;
            return DecodeMethodSig(b, ref p, ctx);
        }

        public MethodSig DecodeMethodSig(byte[] b, ref int p, GenericContext ctx)
        {
            var s = new MethodSig();
            s.CallConv = b[p++];
            s.HasThis = (s.CallConv & 0x20) != 0;
            s.ExplicitThis = (s.CallConv & 0x40) != 0;
            if ((s.CallConv & 0x10) != 0) s.GenericParamCount = (int)MetadataReader.ReadCompressedUInt(b, ref p);
            int n = (int)MetadataReader.ReadCompressedUInt(b, ref p);
            s.Return = DecodeType(b, ref p, ctx);
            for (int i = 0; i < n; i++)
            {
                if (p < b.Length && b[p] == 0x41) p++;
                s.Params.Add(DecodeType(b, ref p, ctx));
            }
            return s;
        }

        public List<TypeSig> DecodeLocals(uint token, GenericContext ctx)
        {
            var list = new List<TypeSig>();
            if (token == 0) return list;
            int row = (int)(token & 0xFFFFFF);
            byte[] b = MD.GetBlob(MD.Get(TableId.StandAloneSig, row, 0));
            if (b.Length == 0 || b[0] != 0x07) throw new DecompilerException("Local variable signature is not a LOCAL_SIG.");
            int p = 1;
            int n = (int)MetadataReader.ReadCompressedUInt(b, ref p);
            for (int i = 0; i < n; i++)
            {
                if (p < b.Length && b[p] == 0x16) { p++; list.Add(new TypeSig("TypedReference", true)); continue; }
                list.Add(DecodeType(b, ref p, ctx));
            }
            return list;
        }

        public MethodSig StandAloneMethodSig(uint token, GenericContext ctx)
        {
            int row = (int)(token & 0xFFFFFF);
            return DecodeMethodSig(MD.GetBlob(MD.Get(TableId.StandAloneSig, row, 0)), ctx);
        }

        string[] TypeSpecGenericArgs(int row, GenericContext ctx)
        {
            byte[] b = MD.GetBlob(MD.Get(TableId.TypeSpec, row, 0));
            if (b.Length < 2 || b[0] != 0x15) return null;
            int p = 2;
            MetadataReader.ReadCompressedUInt(b, ref p);
            int n = (int)MetadataReader.ReadCompressedUInt(b, ref p);
            var r = new string[n];
            for (int i = 0; i < n; i++) r[i] = DecodeType(b, ref p, ctx).Name;
            return r;
        }

        // ---------------- member resolution for IL ----------------

        public MemberRefInfo ResolveMember(uint token, GenericContext ctx, string[] methodGenArgs)
        {
            if (ctx == null) ctx = GenericContext.Empty;
            int table = (int)(token >> 24), row = (int)(token & 0xFFFFFF);
            var info = new MemberRefInfo();
            switch (table)
            {
                case TableId.MethodDef:
                    {
                        var m = Methods[row - 1];
                        info.Def = m; info.Name = m.Name; info.DeclDef = m.Owner;
                        info.DeclType = m.Owner != null ? TypeDefName(m.Owner.Row) : "";
                        info.DeclFullName = m.Owner != null ? FullName(TableId.TypeDef, m.Owner.Row) : "";
                        info.MSig = m.Sig;
                        if (methodGenArgs != null)
                            info.MSig = DecodeMethodSig(MD.GetBlob(m.SigBlob), new GenericContext(m.Owner != null ? m.Owner.GenericNames : null, methodGenArgs));
                        return info;
                    }
                case TableId.Field:
                    {
                        var f = Fields[row - 1];
                        info.IsField = true; info.FDef = f; info.Name = f.Name; info.FType = f.Type; info.DeclDef = f.Owner;
                        info.DeclType = f.Owner != null ? TypeDefName(f.Owner.Row) : "";
                        info.DeclFullName = f.Owner != null ? FullName(TableId.TypeDef, f.Owner.Row) : "";
                        return info;
                    }
                case TableId.MemberRef:
                    {
                        int pt, pr; MD.DecodeCoded(CodedIndex.MemberRefParent, MD.Get(TableId.MemberRef, row, 0), out pt, out pr);
                        info.Name = MD.GetString(MD.Get(TableId.MemberRef, row, 1));
                        byte[] sig = MD.GetBlob(MD.Get(TableId.MemberRef, row, 2));
                        string[] typeArgs = null;
                        if (pt == TableId.TypeDef) { info.DeclDef = Types[pr - 1]; info.DeclType = TypeDefName(pr); typeArgs = Types[pr - 1].GenericNames; }
                        else if (pt == TableId.TypeRef) info.DeclType = TypeRefName(pr);
                        else if (pt == TableId.TypeSpec)
                        {
                            info.DeclType = TypeSpec(pr, ctx).Name;
                            typeArgs = TypeSpecGenericArgs(pr, ctx);
                            int ft = -1, fr = 0;
                            byte[] tsb = MD.GetBlob(MD.Get(TableId.TypeSpec, pr, 0));
                            if (tsb.Length > 2 && tsb[0] == 0x15) { int q = 2; uint tok = MetadataReader.ReadCompressedUInt(tsb, ref q); DecodeTypeDefOrRefEncoded(tok, out ft, out fr); if (ft == TableId.TypeDef) info.DeclDef = Types[fr - 1]; }
                        }
                        else if (pt == TableId.MethodDef) { var m = Methods[pr - 1]; info.DeclDef = m.Owner; info.DeclType = m.Owner != null ? TypeDefName(m.Owner.Row) : ""; }
                        info.DeclFullName = (pt == TableId.TypeDef || pt == TableId.TypeRef || pt == TableId.TypeSpec) ? FullName(pt, pr) : "";
                        var mctx = new GenericContext(typeArgs, methodGenArgs);
                        if (sig.Length > 0 && (sig[0] & 0x0F) == 0x06)
                        {
                            info.IsField = true;
                            int p = 1;
                            info.FType = DecodeType(sig, ref p, mctx);
                        }
                        else info.MSig = DecodeMethodSig(sig, mctx);
                        return info;
                    }
                case TableId.MethodSpec:
                    {
                        uint m = MD.Get(TableId.MethodSpec, row, 0);
                        byte[] inst = MD.GetBlob(MD.Get(TableId.MethodSpec, row, 1));
                        int p = 1;
                        int n = (int)MetadataReader.ReadCompressedUInt(inst, ref p);
                        var args = new string[n];
                        for (int i = 0; i < n; i++) args[i] = DecodeType(inst, ref p, ctx).Name;
                        int mt, mr; MD.DecodeCoded(CodedIndex.MethodDefOrRef, m, out mt, out mr);
                        var r = ResolveMember(((uint)mt << 24) | (uint)mr, ctx, args);
                        r.MethodGenArgs = args;
                        return r;
                    }
            }
            throw new DecompilerException("Unexpected member token 0x" + token.ToString("X8"));
        }

        // ---------------- constants / attributes / misc ----------------

        public string ConstantFor(int table, int row)
        {
            int cr;
            if (!constants.TryGetValue(Key(table, row), out cr)) return null;
            int type = (int)(MD.Get(TableId.Constant, cr, 0) & 0xFF);
            byte[] v = MD.GetBlob(MD.Get(TableId.Constant, cr, 2));
            try
            {
                switch (type)
                {
                    case 0x02: return v[0] != 0 ? "true" : "false";
                    case 0x03: return Lit.Char((char)BitConverter.ToUInt16(v, 0));
                    case 0x04: return ((sbyte)v[0]).ToString(CultureInfo.InvariantCulture);
                    case 0x05: return v[0].ToString(CultureInfo.InvariantCulture);
                    case 0x06: return BitConverter.ToInt16(v, 0).ToString(CultureInfo.InvariantCulture);
                    case 0x07: return BitConverter.ToUInt16(v, 0).ToString(CultureInfo.InvariantCulture);
                    case 0x08: return BitConverter.ToInt32(v, 0).ToString(CultureInfo.InvariantCulture);
                    case 0x09: return BitConverter.ToUInt32(v, 0).ToString(CultureInfo.InvariantCulture) + "u";
                    case 0x0A: return BitConverter.ToInt64(v, 0).ToString(CultureInfo.InvariantCulture) + "L";
                    case 0x0B: return BitConverter.ToUInt64(v, 0).ToString(CultureInfo.InvariantCulture) + "UL";
                    case 0x0C: return Lit.Float(BitConverter.ToSingle(v, 0));
                    case 0x0D: return Lit.Double(BitConverter.ToDouble(v, 0));
                    case 0x0E: return Lit.Str(Encoding.Unicode.GetString(v));
                    case 0x12: return "null";
                }
            }
            catch { }
            return "/* unreadable constant */ default";
        }

        public List<int> AttributesOf(int table, int row)
        {
            List<int> l;
            return customAttrs.TryGetValue(Key(table, row), out l) ? l : new List<int>();
        }

        public string AttributeTypeFullName(int caRow)
        {
            int t, r; MD.DecodeCoded(CodedIndex.CustomAttributeType, MD.Get(TableId.CustomAttribute, caRow, 1), out t, out r);
            if (t == TableId.MethodDef) { var m = Methods[r - 1]; return m.Owner != null ? FullName(TableId.TypeDef, m.Owner.Row) : ""; }
            if (t == TableId.MemberRef)
            {
                int pt, pr; MD.DecodeCoded(CodedIndex.MemberRefParent, MD.Get(TableId.MemberRef, r, 0), out pt, out pr);
                return FullName(pt, pr);
            }
            return "";
        }

        public bool HasAttribute(int table, int row, string fullName)
        {
            foreach (int ca in AttributesOf(table, row)) if (AttributeTypeFullName(ca) == fullName) return true;
            return false;
        }

        public string AttributeText(int caRow)
        {
            int t, r; MD.DecodeCoded(CodedIndex.CustomAttributeType, MD.Get(TableId.CustomAttribute, caRow, 1), out t, out r);
            string typeName; MethodSig ctor;
            if (t == TableId.MethodDef) { var m = Methods[r - 1]; typeName = m.Owner != null ? TypeDefName(m.Owner.Row) : "?"; ctor = m.Sig; }
            else if (t == TableId.MemberRef) { var mr = ResolveMember(((uint)TableId.MemberRef << 24) | (uint)r, GenericContext.Empty, null); typeName = mr.DeclType; ctor = mr.MSig; }
            else return null;
            if (typeName.EndsWith("Attribute") && typeName.Length > 9) typeName = typeName.Substring(0, typeName.Length - 9);
            byte[] b = MD.GetBlob(MD.Get(TableId.CustomAttribute, caRow, 2));
            var args = new List<string>();
            try
            {
                if (b.Length >= 2)
                {
                    if (b[0] != 1 || b[1] != 0) throw new DecompilerException("bad prolog");
                    int p = 2;
                    foreach (var pt in ctor.Params) args.Add(ReadCaValue(b, ref p, pt.Name, pt.VT));
                    int named = b[p] | (b[p + 1] << 8); p += 2;
                    for (int i = 0; i < named; i++)
                    {
                        p++; // 0x53 field / 0x54 property
                        string tname = ReadCaFieldType(b, ref p);
                        string name = ReadSerString(b, ref p);
                        args.Add(Sanitize(name) + " = " + ReadCaValue(b, ref p, tname, false));
                    }
                }
            }
            catch
            {
                return typeName + "(/* attribute arguments could not be decoded */)";
            }
            return args.Count == 0 ? typeName : typeName + "(" + string.Join(", ", args.ToArray()) + ")";
        }

        static string ReadSerString(byte[] b, ref int p)
        {
            if (b[p] == 0xFF) { p++; return null; }
            int len = (int)MetadataReader.ReadCompressedUInt(b, ref p);
            string s = Encoding.UTF8.GetString(b, p, len);
            p += len;
            return s;
        }

        static string ReadCaFieldType(byte[] b, ref int p)
        {
            byte e = b[p++];
            switch (e)
            {
                case 0x02: return "bool"; case 0x03: return "char"; case 0x04: return "sbyte"; case 0x05: return "byte";
                case 0x06: return "short"; case 0x07: return "ushort"; case 0x08: return "int"; case 0x09: return "uint";
                case 0x0A: return "long"; case 0x0B: return "ulong"; case 0x0C: return "float"; case 0x0D: return "double";
                case 0x0E: return "string"; case 0x50: return "Type"; case 0x51: return "object";
                case 0x1D: return ReadCaFieldType(b, ref p) + "[]";
            }
            throw new DecompilerException("unsupported attribute field type"); // enums (0x55) need the underlying type of external types
        }

        string ReadCaValue(byte[] b, ref int p, string type, bool vt)
        {
            if (type.EndsWith("[]"))
            {
                uint n = BitConverter.ToUInt32(b, p); p += 4;
                if (n == 0xFFFFFFFF) return "null";
                string et = type.Substring(0, type.Length - 2);
                var items = new List<string>();
                for (uint i = 0; i < n; i++) items.Add(ReadCaValue(b, ref p, et, false));
                return "new " + type + " { " + string.Join(", ", items.ToArray()) + " }";
            }
            switch (type)
            {
                case "bool": return b[p++] != 0 ? "true" : "false";
                case "char": { char c = (char)BitConverter.ToUInt16(b, p); p += 2; return Lit.Char(c); }
                case "sbyte": return ((sbyte)b[p++]).ToString(CultureInfo.InvariantCulture);
                case "byte": return b[p++].ToString(CultureInfo.InvariantCulture);
                case "short": { var v = BitConverter.ToInt16(b, p); p += 2; return v.ToString(CultureInfo.InvariantCulture); }
                case "ushort": { var v = BitConverter.ToUInt16(b, p); p += 2; return v.ToString(CultureInfo.InvariantCulture); }
                case "int": { var v = BitConverter.ToInt32(b, p); p += 4; return v.ToString(CultureInfo.InvariantCulture); }
                case "uint": { var v = BitConverter.ToUInt32(b, p); p += 4; return v.ToString(CultureInfo.InvariantCulture) + "u"; }
                case "long": { var v = BitConverter.ToInt64(b, p); p += 8; return v.ToString(CultureInfo.InvariantCulture) + "L"; }
                case "ulong": { var v = BitConverter.ToUInt64(b, p); p += 8; return v.ToString(CultureInfo.InvariantCulture) + "UL"; }
                case "float": { var v = BitConverter.ToSingle(b, p); p += 4; return Lit.Float(v); }
                case "double": { var v = BitConverter.ToDouble(b, p); p += 8; return Lit.Double(v); }
                case "string": { string s = ReadSerString(b, ref p); return s == null ? "null" : Lit.Str(s); }
                case "Type": { string s = ReadSerString(b, ref p); if (s == null) return "null"; int c = s.IndexOf(','); if (c > 0) s = s.Substring(0, c); return "typeof(" + s.Replace('+', '.') + ")"; }
                case "object": { string ft = ReadCaFieldType(b, ref p); return ReadCaValue(b, ref p, ft, false); }
            }
            if (vt)
            {
                // Enum argument: assume a 32-bit underlying type (by far the most common).
                var v = BitConverter.ToInt32(b, p); p += 4;
                return "(" + type + ")" + v.ToString(CultureInfo.InvariantCulture);
            }
            throw new DecompilerException("unsupported attribute argument type " + type);
        }

        public byte[] FieldInitialData(int fieldRow, int size)
        {
            int r;
            if (!fieldRva.TryGetValue(fieldRow, out r)) return null;
            uint rva = MD.Get(TableId.FieldRVA, r, 0);
            int off = MD.PE.RvaToOffset(rva);
            MD.PE.Check(off, size);
            var b = new byte[size];
            Buffer.BlockCopy(MD.PE.Data, off, b, 0, size);
            return b;
        }

        public string PInvokeInfo(int methodRow)
        {
            int r;
            if (!implMap.TryGetValue(methodRow, out r)) return null;
            string entry = MD.GetString(MD.Get(TableId.ImplMap, r, 2));
            int mod = (int)MD.Get(TableId.ImplMap, r, 3);
            string lib = mod > 0 ? MD.GetString(MD.Get(TableId.ModuleRef, mod, 0)) : "?";
            string s = "[System.Runtime.InteropServices.DllImport(" + Lit.Str(lib);
            if (entry != Methods[methodRow - 1].Name) s += ", EntryPoint = " + Lit.Str(entry);
            return s + ")]";
        }

        public List<string> ConstraintsFor(GenericParamInfo gp, GenericContext ctx)
        {
            var list = new List<string>();
            if ((gp.Flags & 0x4) != 0) list.Add("class");
            if ((gp.Flags & 0x8) != 0) list.Add("struct");
            List<int> rows;
            if (gpConstraints.TryGetValue(gp.Row, out rows))
            {
                foreach (int r in rows)
                {
                    int t, row; MD.DecodeCoded(CodedIndex.TypeDefOrRef, MD.Get(TableId.GenericParamConstraint, r, 1), out t, out row);
                    string n = TypeName(t, row, ctx);
                    if (n == "ValueType" && list.Contains("struct")) continue;
                    list.Add(n);
                }
            }
            if ((gp.Flags & 0x10) != 0 && (gp.Flags & 0x8) == 0) list.Add("new()");
            return list;
        }
    }
}
