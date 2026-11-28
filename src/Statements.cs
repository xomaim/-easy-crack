// Expression / statement model, control-flow structuring (goto -> if/else/while/do) and C# printing.
using System;
using System.Collections.Generic;
using System.Text;

namespace NetDecompiler
{
    public sealed class Expr
    {
        public string Text;
        public string Type;
        public bool VT;
        public bool SideEffects;
        public bool IsAddress;
        public bool IsConstInt;
        public long IntVal;
        public bool IsNull;
        public string CmpOp; public Expr CmpL, CmpR;
        public string InstType; public Expr InstObj;
        public string FtnName; public Expr FtnTarget; public bool FtnVirtual;
        public string TypeOfName;
        public int FieldTokenRow;
        public string NewArrElem; public long NewArrLen = -1; public string[] ArrInit;

        public Expr(string text, string type) { Text = text; Type = type; VT = Model.IsPrimitiveValue(type); }
        public Expr(string text, TypeSig t) { Text = text; if (t != null) { Type = t.Name; VT = t.VT; } }
    }

    public static class ExprOps
    {
        static readonly Dictionary<string, string> Inv = new Dictionary<string, string> {
            { "==", "!=" }, { "!=", "==" }, { "<", ">=" }, { ">=", "<" }, { ">", "<=" }, { "<=", ">" } };

        public static Expr MakeCmp(Expr l, Expr r, string op, string lt, string rt)
        {
            var e = new Expr("(" + lt + " " + op + " " + rt + ")", "bool");
            e.CmpOp = op; e.CmpL = l; e.CmpR = r;
            e.SideEffects = l.SideEffects || r.SideEffects;
            return e;
        }

        public static Expr Not(Expr e)
        {
            if (e.CmpOp != null && Inv.ContainsKey(e.CmpOp))
            {
                string inner = e.Text.Substring(1, e.Text.Length - 2);
                int idx = FindTopLevelOp(inner, " " + e.CmpOp + " ");
                if (idx > 0)
                {
                    string lt = inner.Substring(0, idx), rt = inner.Substring(idx + e.CmpOp.Length + 2);
                    return MakeCmp(e.CmpL, e.CmpR, Inv[e.CmpOp], lt, rt);
                }
            }
            if (e.Text.StartsWith("!") && IsWrapped(e.Text.Substring(1)))
                return new Expr(e.Text.Substring(1), "bool") { SideEffects = e.SideEffects };
            if (e.InstType != null) return new Expr("!(" + StripOuter(e.InstObj.Text) + " is " + e.InstType + ")", "bool");
            if (e.Text == "true") return new Expr("false", "bool");
            if (e.Text == "false") return new Expr("true", "bool");
            return new Expr("!" + Wrap(e.Text), "bool") { SideEffects = e.SideEffects };
        }

        static int FindTopLevelOp(string s, string op)
        {
            int depth = 0; bool inStr = false, inChr = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (inStr) { if (c == '\\') i++; else if (c == '"') inStr = false; continue; }
                if (inChr) { if (c == '\\') i++; else if (c == '\'') inChr = false; continue; }
                if (c == '"') { inStr = true; continue; }
                if (c == '\'') { inChr = true; continue; }
                if (c == '(' || c == '[' || c == '{') depth++;
                else if (c == ')' || c == ']' || c == '}') depth--;
                else if (depth == 0 && string.CompareOrdinal(s, i, op, 0, op.Length) == 0) return i;
            }
            return -1;
        }

        public static bool IsWrapped(string s)
        {
            if (s.Length < 2 || s[0] != '(' || s[s.Length - 1] != ')') return false;
            int depth = 0; bool inStr = false, inChr = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (inStr) { if (c == '\\') i++; else if (c == '"') inStr = false; continue; }
                if (inChr) { if (c == '\\') i++; else if (c == '\'') inChr = false; continue; }
                if (c == '"') { inStr = true; continue; }
                if (c == '\'') { inChr = true; continue; }
                if (c == '(') depth++;
                else if (c == ')') { depth--; if (depth == 0 && i != s.Length - 1) return false; }
            }
            return true;
        }

        public static bool IsAtomic(string s)
        {
            if (IsWrapped(s)) return true;
            if (s.Length == 0) return false;
            if (s[0] == '"' || s[0] == '\'') return true;
            int depth = 0; bool inStr = false, inChr = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (inStr) { if (c == '\\') i++; else if (c == '"') inStr = false; continue; }
                if (inChr) { if (c == '\\') i++; else if (c == '\'') inChr = false; continue; }
                if (c == '"') { inStr = true; continue; }
                if (c == '\'') { inChr = true; continue; }
                if (c == '(' || c == '[' || c == '<') depth++;
                else if (c == ')' || c == ']' || c == '>') depth--;
                else if (depth == 0 && !(char.IsLetterOrDigit(c) || c == '_' || c == '.' || c == '@' || c == ':')) return false;
            }
            return true;
        }

        public static string Wrap(string s) { return IsAtomic(s) ? s : "(" + s + ")"; }

        public static string StripOuter(string s)
        {
            while (IsWrapped(s)) s = s.Substring(1, s.Length - 2);
            return s;
        }
    }

    public enum SK { Plain, Label, Goto, IfGoto, Switch, Block, Open, Mid, Close }

    public sealed class Part
    {
        public string Header;
        public List<Stmt> Body = new List<Stmt>();
        public Part(string h) { Header = h; }
    }

    public sealed class Stmt
    {
        public SK Kind;
        public string Text;
        public string Target;
        public Expr Cond;
        public string[] Targets;
        public List<Part> Parts;
        public string Footer;

        public static Stmt Plain(string t) { return new Stmt { Kind = SK.Plain, Text = t }; }
        public static Stmt Label(string l) { return new Stmt { Kind = SK.Label, Target = l }; }
        public static Stmt Goto(string l) { return new Stmt { Kind = SK.Goto, Target = l }; }
        public static Stmt IfGoto(Expr c, string l) { return new Stmt { Kind = SK.IfGoto, Cond = c, Target = l }; }
        public static Stmt Block(string header, List<Stmt> body)
        {
            var p = new Part(header) { Body = body };
            return new Stmt { Kind = SK.Block, Parts = new List<Part> { p } };
        }
    }

    /// <summary>Turns goto-based statement lists into if / if-else / while / do-while blocks where it is provably safe.</summary>
    public sealed class Structurer
    {
        readonly Dictionary<string, int> refs = new Dictionary<string, int>();

        public int Refs(string l) { int v; return refs.TryGetValue(l, out v) ? v : 0; }
        void Add(string l, int d) { refs[l] = Refs(l) + d; }

        public void Run(List<Stmt> root)
        {
            Count(root, refs);
            Structure(root);
        }

        public int TotalRefs()
        {
            int n = 0;
            foreach (var v in refs.Values) n += v;
            return n;
        }

        static void Count(List<Stmt> list, Dictionary<string, int> d)
        {
            foreach (var s in list)
            {
                switch (s.Kind)
                {
                    case SK.Goto: case SK.IfGoto: Inc(d, s.Target); break;
                    case SK.Switch: foreach (var t in s.Targets) Inc(d, t); break;
                    case SK.Block: foreach (var p in s.Parts) Count(p.Body, d); break;
                }
            }
        }

        static void Inc(Dictionary<string, int> d, string l) { int v; d.TryGetValue(l, out v); d[l] = v + 1; }

        static void CollectLabels(List<Stmt> list, int from, int to, List<string> labels)
        {
            for (int k = from; k < to; k++)
            {
                var s = list[k];
                if (s.Kind == SK.Label) labels.Add(s.Target);
                else if (s.Kind == SK.Block) foreach (var p in s.Parts) CollectLabels(p.Body, 0, p.Body.Count, labels);
            }
        }

        bool SelfContained(List<Stmt> list, int from, int to)
        {
            var labels = new List<string>();
            CollectLabels(list, from, to, labels);
            if (labels.Count == 0) return true;
            var inner = new Dictionary<string, int>();
            Count(list.GetRange(from, to - from), inner);
            foreach (var l in labels)
            {
                int v; inner.TryGetValue(l, out v);
                if (v != Refs(l)) return false;
            }
            return true;
        }

        static int IndexOfLabel(List<Stmt> list, string name, int start)
        {
            for (int k = start; k < list.Count; k++) if (list[k].Kind == SK.Label && list[k].Target == name) return k;
            return -1;
        }

        void Structure(List<Stmt> list)
        {
            foreach (var s in list) if (s.Kind == SK.Block) foreach (var p in s.Parts) Structure(p.Body);
            int guard = 0;
            while (guard++ < 100000)
            {
                if (TryWhile(list) || TryLoop(list) || TryIfElse(list) || TryIf(list)) continue;
                break;
            }
        }

        bool TryIf(List<Stmt> list)
        {
            for (int i = 0; i < list.Count; i++)
            {
                var s = list[i];
                if (s.Kind != SK.IfGoto) continue;
                int j = IndexOfLabel(list, s.Target, i + 1);
                if (j <= i + 1) continue;
                if (!SelfContained(list, i + 1, j)) continue;
                var body = list.GetRange(i + 1, j - i - 1);
                list.RemoveRange(i, j - i);
                list.Insert(i, Stmt.Block("if (" + ExprOps.StripOuter(ExprOps.Not(s.Cond).Text) + ")", body));
                Add(s.Target, -1);
                Structure(body);
                return true;
            }
            return false;
        }

        bool TryIfElse(List<Stmt> list)
        {
            for (int i = 0; i < list.Count; i++)
            {
                var s = list[i];
                if (s.Kind != SK.IfGoto) continue;
                int j = IndexOfLabel(list, s.Target, i + 1);
                if (j < i + 2 || Refs(s.Target) != 1) continue;
                var g = list[j - 1];
                if (g.Kind != SK.Goto) continue;
                int k = IndexOfLabel(list, g.Target, j + 1);
                if (k <= j + 1) continue;
                if (!SelfContained(list, i + 1, j - 1) || !SelfContained(list, j + 1, k)) continue;
                var thenBody = list.GetRange(i + 1, j - 1 - (i + 1));
                var elseBody = list.GetRange(j + 1, k - (j + 1));
                list.RemoveRange(i, k - i);
                Stmt blk;
                if (thenBody.Count == 0)
                    blk = Stmt.Block("if (" + ExprOps.StripOuter(s.Cond.Text) + ")", elseBody);
                else
                {
                    blk = Stmt.Block("if (" + ExprOps.StripOuter(ExprOps.Not(s.Cond).Text) + ")", thenBody);
                    blk.Parts.Add(new Part("else") { Body = elseBody });
                }
                list.Insert(i, blk);
                Add(s.Target, -1);
                Add(g.Target, -1);
                Structure(thenBody);
                Structure(elseBody);
                return true;
            }
            return false;
        }

        // goto C; B: body; C: if (cond) goto B;   =>   while (cond) { body }
        bool TryWhile(List<Stmt> list)
        {
            for (int i = 0; i + 1 < list.Count; i++)
            {
                var g = list[i];
                if (g.Kind != SK.Goto || list[i + 1].Kind != SK.Label) continue;
                string B = list[i + 1].Target, C = g.Target;
                int j = IndexOfLabel(list, C, i + 2);
                if (j < 0 || j + 1 >= list.Count) continue;
                var test = list[j + 1];
                if (test.Kind != SK.IfGoto || test.Target != B || Refs(B) != 1) continue;
                Add(C, -1);
                bool keepC = Refs(C) > 0;
                int bodyEnd = keepC ? j + 1 : j;
                if (!SelfContained(list, i + 2, bodyEnd)) { Add(C, 1); continue; }
                var body = list.GetRange(i + 2, bodyEnd - (i + 2));
                list.RemoveRange(i, j + 2 - i);
                list.Insert(i, Stmt.Block("while (" + ExprOps.StripOuter(test.Cond.Text) + ")", body));
                Add(B, -1);
                Structure(body);
                return true;
            }
            return false;
        }

        // B: body; if (cond) goto B;  => do { body } while (cond);      B: body; goto B; => while (true) { body }
        bool TryLoop(List<Stmt> list)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (list[i].Kind != SK.Label) continue;
                string B = list[i].Target;
                if (Refs(B) != 1) continue;
                for (int j = i + 1; j < list.Count; j++)
                {
                    var s = list[j];
                    if ((s.Kind != SK.IfGoto && s.Kind != SK.Goto) || s.Target != B) continue;
                    if (!SelfContained(list, i + 1, j)) break;
                    var body = list.GetRange(i + 1, j - (i + 1));
                    list.RemoveRange(i, j + 1 - i);
                    Stmt blk;
                    if (s.Kind == SK.IfGoto)
                    {
                        blk = Stmt.Block("do", body);
                        blk.Footer = "while (" + ExprOps.StripOuter(s.Cond.Text) + ");";
                    }
                    else blk = Stmt.Block("while (true)", body);
                    list.Insert(i, blk);
                    Add(B, -1);
                    Structure(body);
                    return true;
                }
            }
            return false;
        }
    }

    public sealed class Printer
    {
        readonly StringBuilder sb;
        readonly Structurer refs;
        readonly string indentUnit = "    ";

        public Printer(StringBuilder sb, Structurer refs) { this.sb = sb; this.refs = refs; }

        void Line(int indent, string text)
        {
            for (int i = 0; i < indent; i++) sb.Append(indentUnit);
            sb.Append(text).Append("\r\n");
        }

        public void Print(List<Stmt> list, int indent)
        {
            for (int k = 0; k < list.Count; k++)
            {
                var s = list[k];
                switch (s.Kind)
                {
                    case SK.Plain:
                        foreach (var line in s.Text.Split('\n')) Line(indent, line.TrimEnd('\r'));
                        break;
                    case SK.Label:
                        if (refs.Refs(s.Target) > 0)
                        {
                            bool last = true;
                            for (int q = k + 1; q < list.Count; q++)
                                if (!(list[q].Kind == SK.Label && refs.Refs(list[q].Target) == 0)) { last = false; break; }
                            Line(Math.Max(0, indent - 1), s.Target + ":" + (last ? " ;" : ""));
                        }
                        break;
                    case SK.Goto: Line(indent, "goto " + s.Target + ";"); break;
                    case SK.IfGoto: Line(indent, "if (" + ExprOps.StripOuter(s.Cond.Text) + ") goto " + s.Target + ";"); break;
                    case SK.Switch:
                        Line(indent, "switch (" + ExprOps.StripOuter(s.Cond.Text) + ")");
                        Line(indent, "{");
                        for (int c = 0; c < s.Targets.Length; c++) Line(indent + 1, "case " + c + ": goto " + s.Targets[c] + ";");
                        Line(indent, "}");
                        break;
                    case SK.Block:
                        PrintBlock(s, indent, null);
                        break;
                    default:
                        Line(indent, "/* unbalanced block marker */");
                        break;
                }
            }
        }

        void PrintBlock(Stmt s, int indent, string prefix)
        {
            for (int p = 0; p < s.Parts.Count; p++)
            {
                var part = s.Parts[p];
                string header = (p == 0 && prefix != null) ? prefix + part.Header : part.Header;
                // "else { if (...) {...} }"  =>  "else if (...) {...}"
                if (part.Header == "else" && part.Body.Count == 1 && part.Body[0].Kind == SK.Block && part.Body[0].Footer == null
                    && part.Body[0].Parts[0].Header.StartsWith("if ("))
                {
                    PrintBlock(part.Body[0], indent, "else ");
                    continue;
                }
                Line(indent, header);
                Line(indent, "{");
                Print(part.Body, indent + 1);
                Line(indent, "}");
            }
            if (s.Footer != null) Line(indent, s.Footer);
        }
    }
}
