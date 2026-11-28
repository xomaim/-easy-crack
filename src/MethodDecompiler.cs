// Converts one method's CIL into C# statements by symbolic execution of the evaluation stack.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NetDecompiler
{
    public sealed class DecompiledBody
    {
        public List<Stmt> Body;
        public List<string> Declarations = new List<string>();
        public string CtorInitializer;
        public Structurer Refs;
        public List<string> Problems = new List<string>();
    }

    public sealed class MethodDecompiler
    {
        readonly Model M;
        readonly MethodDefInfo Method;
        readonly GenericContext Ctx;
        readonly List<Stmt> stmts = new List<Stmt>();
        readonly List<Expr> stack = new List<Expr>();
        readonly Dictionary<int, int> knownDepth = new Dictionary<int, int>();
        readonly Dictionary<int, string> slotTypes = new Dictionary<int, string>();
        readonly HashSet<string> usedNames = new HashSet<string>();
        readonly List<string> problems = new List<string>();
        readonly List<string> extraDecls = new List<string>();
        string[] argNames; TypeSig[] argTypes;
        string[] localNames; TypeSig[] localTypes;
        int tempCounter;
        string ctorInit;
        bool onlyFieldInitsSoFar = true;
        string constrainedType;
        public readonly Dictionary<string, int> Unsupported = new Dictionary<string, int>();

        public MethodDecompiler(Model m, MethodDefInfo method)
        {
            M = m; Method = method; Ctx = method.Ctx;
        }

        void Problem(string p) { if (!problems.Contains(p)) problems.Add(p); }

        void UnsupportedOp(ILInstruction i, string detail)
        {
            int n; Unsupported.TryGetValue(i.Name, out n); Unsupported[i.Name] = n + 1;
            string msg = "UNSUPPORTED instruction '" + i.Name + "' at IL_" + i.Offset.ToString("x4") + (detail != null ? " (" + detail + ")" : "");
            Problem(msg);
            stmts.Add(Stmt.Plain("/* " + msg + " */"));
        }

        static string Label(int off) { return "IL_" + off.ToString("x4"); }

        // ---------------------------------------------------------------- setup

        string UniqueName(string baseName)
        {
            string n = baseName; int k = 2;
            while (usedNames.Contains(n)) n = baseName + (k++);
            usedNames.Add(n);
            return n;
        }

        static string NameForType(string t)
        {
            if (t == null) return "local";
            switch (t)
            {
                case "int": case "uint": case "long": case "ulong": case "short": case "ushort": case "byte": case "sbyte":
                case "float": case "double": case "decimal": return "num";
                case "bool": return "flag";
                case "string": return "text";
                case "char": return "c";
                case "object": return "obj";
            }
            if (t.EndsWith("*")) return "ptr";
            if (t.EndsWith("?")) return NameForType(t.TrimEnd('?'));
            bool arr = t.EndsWith("]");
            string s = t;
            int lt = s.IndexOf('<'); if (lt > 0) s = s.Substring(0, lt);
            int br = s.IndexOf('['); if (br > 0) s = s.Substring(0, br);
            int dot = s.LastIndexOf('.'); if (dot >= 0) s = s.Substring(dot + 1);
            s = s.TrimStart('@');
            if (s.Length == 0) return "local";
            if (s.Length > 1 && s[0] == 'I' && char.IsUpper(s[1])) s = s.Substring(1);
            s = char.ToLowerInvariant(s[0]) + s.Substring(1);
            if (arr) s += "Array";
            s = Model.Sanitize(s);
            if (s.StartsWith("@")) s = s.Substring(1) + "Value";
            return s;
        }

        void Setup(MethodBody body)
        {
            bool hasThis = Method.Sig.HasThis;
            int n = Method.Sig.Params.Count;
            int total = n + (hasThis ? 1 : 0);
            argNames = new string[total]; argTypes = new TypeSig[total];
            usedNames.Add("this"); usedNames.Add("value");
            int k = 0;
            if (hasThis)
            {
                argNames[0] = "this";
                string tn = Method.Owner != null ? M.TypeDefName(Method.Owner.Row) : "object";
                if (Method.Owner != null && Method.Owner.GenericNames.Length > 0)
                    tn += "<" + string.Join(", ", Method.Owner.GenericNames) + ">";
                argTypes[0] = new TypeSig(tn, Method.Owner != null && (Method.Owner.Kind == "struct" || Method.Owner.Kind == "enum"));
                k = 1;
            }
            for (int i = 0; i < n; i++)
            {
                string pn = Method.ParamNames[i];
                pn = string.IsNullOrEmpty(pn) ? "p" + i : Model.Sanitize(pn);
                if (usedNames.Contains(pn) && pn != "value") pn = UniqueName(pn); else usedNames.Add(pn);
                argNames[k + i] = pn;
                argTypes[k + i] = Method.Sig.Params[i];
            }
            var locals = M.DecodeLocals(body.LocalSigToken, Ctx);
            localNames = new string[locals.Count];
            localTypes = locals.ToArray();
            for (int i = 0; i < locals.Count; i++) localNames[i] = UniqueName(NameForType(locals[i].Name));
        }

        // ---------------------------------------------------------------- stack helpers

        Expr Pop()
        {
            if (stack.Count == 0) { Problem("evaluation stack underflow (unusual IL or obfuscation)"); return new Expr("/* stack underflow */ default(object)", (string)null); }
            var e = stack[stack.Count - 1];
            stack.RemoveAt(stack.Count - 1);
            return e;
        }

        void Push(Expr e) { stack.Add(e); }

        void SpillSideEffects()
        {
            for (int i = 0; i < stack.Count; i++)
            {
                var e = stack[i];
                if (!e.SideEffects) continue;
                string name = UniqueName("tmp" + (++tempCounter));
                stmts.Add(Stmt.Plain(DeclareTemp(name, e) + ";"));
                var ne = new Expr(name, e.Type) { VT = e.VT };
                stack[i] = ne;
            }
        }

        string DeclareTemp(string name, Expr e)
        {
            string t = e.Type;
            if (t == null || e.IsNull) t = "var";
            return t + " " + name + " = " + ExprOps.StripOuter(e.Text);
        }

        void SpillReferencing(string ident)
        {
            if (string.IsNullOrEmpty(ident)) return;
            var rx = new Regex(@"(?<![\w@])" + Regex.Escape(ident) + @"(?!\w)");
            for (int i = 0; i < stack.Count; i++)
            {
                var e = stack[i];
                if (e.IsAddress || !rx.IsMatch(e.Text)) continue;
                string name = UniqueName("tmp" + (++tempCounter));
                stmts.Add(Stmt.Plain(DeclareTemp(name, e) + ";"));
                stack[i] = new Expr(name, e.Type) { VT = e.VT };
            }
        }

        void Emit(string text)
        {
            SpillSideEffects();
            stmts.Add(Stmt.Plain(text));
            if (!(text.StartsWith("this.") && text.Contains(" = "))) onlyFieldInitsSoFar = false;
        }

        void EmitStmt(Stmt s)
        {
            SpillSideEffects();
            stmts.Add(s);
            onlyFieldInitsSoFar = false;
        }

        void NoteSlot(int k, string type)
        {
            string old;
            if (!slotTypes.TryGetValue(k, out old)) slotTypes[k] = type ?? "object";
            else if (old != type && type != null) slotTypes[k] = "object";
        }

        void SpillForBranch(int target)
        {
            SpillSideEffects();
            for (int k = 0; k < stack.Count; k++)
            {
                string slot = "S" + k;
                if (stack[k].Text != slot)
                {
                    stmts.Add(Stmt.Plain(slot + " = " + ExprOps.StripOuter(stack[k].Text) + ";"));
                    NoteSlot(k, stack[k].Type);
                }
                var se = new Expr(slot, stack[k].Type) { VT = stack[k].VT };
                stack[k] = se;
            }
            if (!knownDepth.ContainsKey(target)) knownDepth[target] = stack.Count;
        }

        void ResetToSlots(int depth)
        {
            stack.Clear();
            for (int k = 0; k < depth; k++)
            {
                string t; slotTypes.TryGetValue(k, out t);
                if (t == null) { t = "object"; slotTypes[k] = t; }
                Push(new Expr("S" + k, t == "object" ? null : t));
            }
        }

        // ---------------------------------------------------------------- typing / coercion

        string Coerce(Expr v, string target, bool targetVT)
        {
            if (target == null) return v.Text;
            if (v.IsConstInt)
            {
                if (target == "bool") return v.IntVal != 0 ? "true" : "false";
                if (target == "char") return Lit.Char((char)v.IntVal);
                if (target == "float" || target == "double" || target == "long" || target == "int" || target == "object") return v.Text;
                if (target == "uint" || target == "ulong" || target == "ushort" || target == "byte" || target == "short" || target == "sbyte")
                {
                    if (!InRange(v.IntVal, target)) return "unchecked((" + target + ")" + v.Text + ")";
                    return v.Text;
                }
                if (target == "IntPtr" || target == "UIntPtr") return "new " + target + "(" + v.Text + ")";
                if (targetVT && !Model.IsPrimitiveValue(target) && !target.EndsWith("?")) return "((" + target + ")" + v.Text + ")";
                if (!targetVT && v.IntVal == 0 && target != "object" && !target.EndsWith("*") && !Model.IsNumeric(target)) return v.Text;
            }
            if (target == "bool" && Model.IsNumeric(v.Type) && v.Type != "bool") return "(" + v.Text + " != 0)";
            return v.Text;
        }

        static bool InRange(long v, string t)
        {
            switch (t)
            {
                case "uint": return v >= 0 && v <= uint.MaxValue;
                case "ulong": return v >= 0;
                case "ushort": return v >= 0 && v <= ushort.MaxValue;
                case "byte": return v >= 0 && v <= 255;
                case "short": return v >= short.MinValue && v <= short.MaxValue;
                case "sbyte": return v >= -128 && v <= 127;
            }
            return true;
        }

        Expr AsBool(Expr v)
        {
            if (v.Type == "bool") return v;
            if (v.InstType != null) return new Expr("(" + ExprOps.StripOuter(v.InstObj.Text) + " is " + v.InstType + ")", "bool");
            if (v.IsNull) return new Expr("false", "bool");
            if (v.IsConstInt) return new Expr(v.IntVal != 0 ? "true" : "false", "bool");
            if (v.Type == "IntPtr" || v.Type == "UIntPtr") return ExprOps.MakeCmp(v, new Expr(v.Type + ".Zero", v.Type), "!=", v.Text, v.Type + ".Zero");
            if (Model.IsNumeric(v.Type) || (v.VT && v.Type != null && !v.Type.EndsWith("?")))
                return ExprOps.MakeCmp(v, IntConst(0), "!=", v.Text, "0");
            if (v.Type != null && v.Type.EndsWith("*")) return ExprOps.MakeCmp(v, new Expr("null", (string)null), "!=", v.Text, "null");
            return ExprOps.MakeCmp(v, new Expr("null", (string)null) { IsNull = true }, "!=", v.Text, "null");
        }

        static Expr IntConst(long v)
        {
            return new Expr(v.ToString(CultureInfo.InvariantCulture), "int") { IsConstInt = true, IntVal = v };
        }

        Expr Compare(Expr a, Expr b, string op)
        {
            if (op == "==" || op == "!=")
            {
                if (b.IsConstInt && a.Type == "bool") { bool t = (b.IntVal != 0) == (op == "=="); return t ? a : ExprOps.Not(a); }
                if (a.IsConstInt && b.Type == "bool") { bool t = (a.IntVal != 0) == (op == "=="); return t ? b : ExprOps.Not(b); }
                if (b.IsConstInt && b.IntVal == 0 && a.CmpOp != null) return op == "==" ? ExprOps.Not(a) : a;
                if (b.IsConstInt && b.IntVal == 0 && a.InstType != null) { var x = AsBool(a); return op == "==" ? ExprOps.Not(x) : x; }
                if (b.IsNull && a.InstType != null) { var x = AsBool(a); return op == "==" ? ExprOps.Not(x) : x; }
            }
            string lt = a.IsConstInt ? Coerce(a, b.Type, b.VT) : a.Text;
            string rt = b.IsConstInt ? Coerce(b, a.Type, a.VT) : b.Text;
            return ExprOps.MakeCmp(a, b, op, lt, rt);
        }

        static string BinType(Expr a, Expr b)
        {
            string ta = a.Type, tb = b.Type;
            if (ta == "double" || tb == "double") return "double";
            if (ta == "float" || tb == "float") return "float";
            if (ta == "ulong" || tb == "ulong") return "ulong";
            if (ta == "long" || tb == "long") return "long";
            if (ta == "bool" && (tb == "bool" || b.IsConstInt)) return "bool";
            if (tb == "bool" && a.IsConstInt) return "bool";
            if (ta == "uint" || tb == "uint") return "uint";
            if (Model.IsNumeric(ta) || Model.IsNumeric(tb)) return "int";
            if (a.VT && ta != null && !Model.IsPrimitiveValue(ta)) return ta; // enum flags
            return ta ?? tb;
        }

        // ---------------------------------------------------------------- main

        public DecompiledBody Run()
        {
            var result = new DecompiledBody();
            var body = MethodBody.Read(M.MD.PE, Method.Rva);
            Setup(body);
            var ins = ILReader.Decode(body.Code);

            var labels = new HashSet<int>();
            foreach (var i in ins) if (i.Targets != null) foreach (int t in i.Targets) labels.Add(t);

            // exception-handling layout
            var groups = new List<TryGroup>();
            foreach (var c in body.Clauses)
            {
                TryGroup g = null;
                foreach (var x in groups) if (x.TryStart == c.TryOffset && x.TryEnd == c.TryOffset + c.TryLength) g = x;
                if (g == null) { g = new TryGroup { TryStart = c.TryOffset, TryEnd = c.TryOffset + c.TryLength }; groups.Add(g); }
                g.Handlers.Add(c);
            }
            foreach (var g in groups) g.Handlers.Sort((a, b) => a.HandlerOffset.CompareTo(b.HandlerOffset));
            var filterRanges = new List<int[]>();
            foreach (var c in body.Clauses) if (c.IsFilter) filterRanges.Add(new int[] { c.FilterOffset, c.HandlerOffset });

            bool reachable = true;
            int exCounter = 0;
            foreach (var i in ins)
            {
                int off = i.Offset;
                bool inFilter = false;
                foreach (var fr in filterRanges) if (off >= fr[0] && off < fr[1]) inFilter = true;
                if (inFilter)
                {
                    Problem("exception filter block (C# 'when' clause) at IL_" + off.ToString("x4") + " is not decompiled");
                    int n; Unsupported.TryGetValue("exception-filter", out n); if (!Unsupported.ContainsKey("exception-filter")) Unsupported["exception-filter"] = 1;
                    reachable = false;
                    continue;
                }

                // 1. close finished try groups (innermost first)
                var closing = groups.FindAll(g => g.End == off);
                closing.Sort((a, b) => (a.End - a.TryStart).CompareTo(b.End - b.TryStart));
                foreach (var g in closing) { stmts.Add(new Stmt { Kind = SK.Close }); reachable = false; }

                // 2. handler starts
                bool handlerStarted = false;
                foreach (var g in groups)
                    foreach (var c in g.Handlers)
                        if (c.HandlerOffset == off)
                        {
                            string header;
                            stack.Clear();
                            if (c.IsFinally) header = "finally";
                            else if (c.IsFault) { header = "finally /* fault handler: original runs ONLY when an exception is thrown */"; Problem("fault handler rendered as finally"); }
                            else
                            {
                                string et = c.IsFilter ? "Exception" : M.TypeFromToken(c.ClassToken, Ctx);
                                string en = UniqueName(exCounter++ == 0 ? "ex" : "ex" + exCounter);
                                header = "catch (" + et + " " + en + ")" + (c.IsFilter ? " /* original had an exception filter ('when') that was not decompiled */" : "");
                                Push(new Expr(en, et));
                            }
                            stmts.Add(new Stmt { Kind = SK.Mid, Text = header });
                            handlerStarted = true;
                            reachable = true;
                        }

                // 3. label
                if (labels.Contains(off))
                {
                    if (reachable && !handlerStarted) SpillForBranch(off);
                    stmts.Add(Stmt.Label(Label(off)));
                    if (!handlerStarted)
                    {
                        int d;
                        if (!knownDepth.TryGetValue(off, out d)) d = 0;
                        ResetToSlots(d);
                    }
                    reachable = true;
                }

                // 4. try starts (outermost first)
                var opening = groups.FindAll(g => g.TryStart == off);
                opening.Sort((a, b) => (b.End - b.TryStart).CompareTo(a.End - a.TryStart));
                foreach (var g in opening) { stmts.Add(new Stmt { Kind = SK.Open, Text = "try" }); stack.Clear(); reachable = true; }

                if (!reachable) { stack.Clear(); reachable = true; }
                Process(i, ref reachable);
            }
            int codeEnd = body.Code.Length;
            var tail = groups.FindAll(g => g.End >= codeEnd);
            tail.Sort((a, b) => (a.End - a.TryStart).CompareTo(b.End - b.TryStart));
            foreach (var g in tail) stmts.Add(new Stmt { Kind = SK.Close });

            // build block tree from Open/Mid/Close markers
            var root = BuildTree(stmts);
            if (!Method.Sig.HasThis || Method.Sig.Return.Name == "void")
            {
                if (root.Count > 0 && root[root.Count - 1].Kind == SK.Plain && root[root.Count - 1].Text == "return;" &&
                    (root.Count < 2 || root[root.Count - 2].Kind != SK.Label) && Method.Sig.Return.Name == "void")
                    root.RemoveAt(root.Count - 1);
            }
            var st = new Structurer();
            st.Run(root);
            result.Refs = st;
            result.Body = root;
            result.CtorInitializer = ctorInit;

            bool gotosRemain = st.TotalRefs() > 0;
            for (int i = 0; i < localNames.Length; i++)
            {
                var t = localTypes[i];
                string tn = t.Name;
                string note = "";
                if (t.ByRef) note += " /* ref local */";
                if (t.Pinned) note += " /* pinned (fixed) */";
                string decl = tn + " " + localNames[i];
                if (gotosRemain || t.ByRef) decl += " = default(" + tn + ")";
                result.Declarations.Add(decl + ";" + note);
            }
            foreach (var kv in slotTypes)
                result.Declarations.Add(kv.Value + " S" + kv.Key + " = default(" + kv.Value + "); // merged evaluation-stack slot");
            result.Declarations.AddRange(extraDecls);
            result.Problems.AddRange(problems);
            return result;
        }

        sealed class TryGroup
        {
            public int TryStart, TryEnd;
            public readonly List<EHClause> Handlers = new List<EHClause>();
            public int End { get { int e = TryEnd; foreach (var h in Handlers) e = Math.Max(e, h.HandlerEnd); return e; } }
        }

        static List<Stmt> BuildTree(List<Stmt> flat)
        {
            var root = new List<Stmt>();
            var blocks = new Stack<Stmt>();
            var lists = new Stack<List<Stmt>>();
            lists.Push(root);
            foreach (var s in flat)
            {
                if (s.Kind == SK.Open)
                {
                    var blk = new Stmt { Kind = SK.Block, Parts = new List<Part> { new Part(s.Text) } };
                    lists.Peek().Add(blk);
                    blocks.Push(blk);
                    lists.Push(blk.Parts[0].Body);
                }
                else if (s.Kind == SK.Mid)
                {
                    if (blocks.Count == 0) throw new DecompilerException("Exception handler without matching try block.");
                    lists.Pop();
                    var part = new Part(s.Text);
                    blocks.Peek().Parts.Add(part);
                    lists.Push(part.Body);
                }
                else if (s.Kind == SK.Close)
                {
                    if (blocks.Count == 0) throw new DecompilerException("Unbalanced exception-handling regions.");
                    blocks.Pop();
                    lists.Pop();
                }
                else lists.Peek().Add(s);
            }
            if (blocks.Count != 0) throw new DecompilerException("Unclosed exception-handling region.");
            return root;
        }

        // ---------------------------------------------------------------- instruction semantics

        string ArgName(int n) { return n >= 0 && n < argNames.Length ? argNames[n] : "arg" + n; }
        TypeSig ArgType(int n) { return n >= 0 && n < argTypes.Length ? argTypes[n] : null; }
        string LocName(int n) { return n >= 0 && n < localNames.Length ? localNames[n] : "V_" + n; }
        TypeSig LocType(int n) { return n >= 0 && n < localTypes.Length ? localTypes[n] : null; }

        void LoadArg(int n)
        {
            var t = ArgType(n);
            var e = new Expr(ArgName(n), t);
            if (t != null && t.ByRef) e.IsAddress = true;
            Push(e);
        }

        void StoreTo(string target, TypeSig t, Expr v)
        {
            SpillReferencing(target);
            string val = t != null ? Coerce(v, t.Name, t.VT) : v.Text;
            Emit(target + " = " + ExprOps.StripOuter(val) + ";");
        }

        static string ConvType(string op)
        {
            string s = op.Replace("conv.ovf.", "").Replace("conv.", "").Replace(".un", "");
            switch (s)
            {
                case "i1": return "sbyte"; case "i2": return "short"; case "i4": return "int"; case "i8": return "long";
                case "u1": return "byte"; case "u2": return "ushort"; case "u4": return "uint"; case "u8": return "ulong";
                case "r4": return "float"; case "r8": case "r": return "double";
                case "i": return "IntPtr"; case "u": return "UIntPtr";
            }
            return "int";
        }

        static string ElemType(string op)
        {
            int dot = op.IndexOf('.');
            string s = dot >= 0 ? op.Substring(dot + 1) : "";
            switch (s)
            {
                case "i1": return "sbyte"; case "u1": return "byte"; case "i2": return "short"; case "u2": return "ushort";
                case "i4": return "int"; case "u4": return "uint"; case "i8": return "long"; case "i": return "IntPtr";
                case "r4": return "float"; case "r8": return "double";
            }
            return null; // ref / token-based
        }

        string ObjText(Expr obj)
        {
            if (obj.IsConstInt || obj.IsNull) return "((object)" + obj.Text + ")";
            return ExprOps.Wrap(obj.Text);
        }

        string[] ArgTexts(Expr[] args, MethodSig sig, MethodDefInfo def)
        {
            var r = new string[args.Length];
            for (int k = 0; k < args.Length; k++)
            {
                var pt = k < sig.Params.Count ? sig.Params[k] : null;
                var a = args[k];
                if (pt != null && pt.ByRef)
                {
                    bool isOut = def != null && k < def.ParamFlags.Length && (def.ParamFlags[k] & 2) != 0 && (def.ParamFlags[k] & 1) == 0;
                    r[k] = (isOut ? "out " : "ref ") + ExprOps.StripOuter(a.Text);
                }
                else r[k] = ExprOps.StripOuter(pt != null ? Coerce(a, pt.Name, pt.VT) : a.Text);
            }
            return r;
        }

        string MemberName(MemberRefInfo r, string name)
        {
            string n = name.IndexOf('.') > 0 && !name.StartsWith(".") ? Model.Sanitize(name.Substring(name.LastIndexOf('.') + 1)) : Model.Sanitize(name);
            if (r.MethodGenArgs != null) n += "<" + string.Join(", ", r.MethodGenArgs) + ">";
            return n;
        }

        string StaticQualifier(MemberRefInfo r)
        {
            if (r.DeclDef != null && Method.Owner != null && r.DeclDef == Method.Owner && r.DeclType == M.TypeDefName(Method.Owner.Row)) return "";
            if (r.DeclType.Length == 0) return "";
            return r.DeclType + ".";
        }

        static readonly Dictionary<string, string> BinOps = new Dictionary<string, string> {
            {"op_Addition","+"},{"op_Subtraction","-"},{"op_Multiply","*"},{"op_Division","/"},{"op_Modulus","%"},
            {"op_Equality","=="},{"op_Inequality","!="},{"op_LessThan","<"},{"op_GreaterThan",">"},{"op_LessThanOrEqual","<="},
            {"op_GreaterThanOrEqual",">="},{"op_BitwiseAnd","&"},{"op_BitwiseOr","|"},{"op_ExclusiveOr","^"},
            {"op_LeftShift","<<"},{"op_RightShift",">>"} };

        void Call(ILInstruction ins, bool virt)
        {
            var r = M.ResolveMember(ins.Token, Ctx, null);
            if (r.IsField) { UnsupportedOp(ins, "call target is a field"); return; }
            var sig = r.MSig;
            int n = sig.Params.Count;
            var args = new Expr[n];
            for (int k = n - 1; k >= 0; k--) args[k] = Pop();
            Expr obj = sig.HasThis ? Pop() : null;
            string[] at = ArgTexts(args, sig, r.Def);
            string argList = string.Join(", ", at);
            string name = r.Name;
            bool isVoid = sig.Return.Name == "void";
            string recv;
            bool viaBase = false;
            if (obj != null)
            {
                viaBase = !virt && obj.Text == "this" && Method.Owner != null && r.DeclDef != Method.Owner && name != ".ctor" && Method.Owner.Kind == "class";
                recv = viaBase ? "base." : ObjText(obj) + ".";
            }
            else recv = StaticQualifier(r);
            constrainedType = null;

            // constructor chaining / struct construction through "call .ctor"
            if (name == ".ctor")
            {
                if (obj != null && obj.Text == "this" && Method.Name == ".ctor")
                {
                    bool isBase = Method.Owner == null || r.DeclDef != Method.Owner;
                    if (ctorInit == null && onlyFieldInitsSoFar)
                    {
                        ctorInit = (isBase && n == 0) ? "" : (isBase ? "base(" : "this(") + argList + ")";
                        if (ctorInit == "" && !isBase) ctorInit = null;
                        onlyFieldInitsSoFar = false;
                        return;
                    }
                    Emit("/* constructor chain call after other statements: */ // " + (isBase ? "base" : "this") + "(" + argList + ");");
                    return;
                }
                if (obj != null) { StoreToText(ExprOps.StripOuter(obj.Text), "new " + r.DeclType + "(" + argList + ")"); return; }
            }

            // Type.GetTypeFromHandle(ldtoken T) => typeof(T)
            if (name == "GetTypeFromHandle" && r.DeclFullName == "System.Type" && n == 1 && args[0].TypeOfName != null)
            { Push(new Expr("typeof(" + args[0].TypeOfName + ")", "Type")); return; }

            // RuntimeHelpers.InitializeArray(array, fieldHandle) => array initializer
            if (name == "InitializeArray" && r.DeclFullName == "System.Runtime.CompilerServices.RuntimeHelpers" && n == 2)
            {
                if (TryArrayInit(args[0], args[1])) return;
            }

            // string.Concat(a, b, ...) => a + b + ...
            if (name == "Concat" && r.DeclFullName == "System.String" && !sig.HasThis && n >= 2 && n <= 4)
            {
                bool anyString = false, ok = true;
                foreach (var p in sig.Params) { if (p.Name == "string") anyString = true; else if (p.Name != "object") ok = false; }
                if (ok && (args[0].Type == "string" || args[1].Type == "string" || (anyString && sig.Params[0].Name == "string")))
                {
                    var parts = new List<string>();
                    for (int k = 0; k < n; k++) parts.Add(ExprOps.Wrap(at[k]));
                    Push(new Expr("(" + string.Join(" + ", parts.ToArray()) + ")", "string") { SideEffects = true });
                    return;
                }
            }

            string text = null;
            bool special = (r.Def == null || (r.Def.Flags & 0x800) != 0);
            if (special && name.StartsWith("get_") && name.Length > 4 && n == 0 && !isVoid)
                text = recv + Model.Sanitize(name.Substring(4));
            else if (special && name == "get_Item" && n >= 1 && obj != null && !viaBase)
                text = ObjText(obj) + "[" + argList + "]";
            else if (special && name.StartsWith("set_") && name.Length > 4 && n == 1 && isVoid && name != "set_Item")
            { StoreToText(recv + Model.Sanitize(name.Substring(4)), at[0]); return; }
            else if (special && name == "set_Item" && n >= 2 && isVoid && obj != null && !viaBase)
            {
                StoreToText(ObjText(obj) + "[" + string.Join(", ", at, 0, n - 1) + "]", at[n - 1]);
                return;
            }
            else if (special && name.StartsWith("add_") && n == 1 && isVoid)
            { Emit(recv + Model.Sanitize(name.Substring(4)) + " += " + at[0] + ";"); return; }
            else if (special && name.StartsWith("remove_") && n == 1 && isVoid)
            { Emit(recv + Model.Sanitize(name.Substring(7)) + " -= " + at[0] + ";"); return; }
            else if (!sig.HasThis && n == 2 && BinOps.ContainsKey(name))
            {
                string op = BinOps[name];
                text = "(" + ExprOps.Wrap(at[0]) + " " + op + " " + ExprOps.Wrap(at[1]) + ")";
            }
            else if (!sig.HasThis && n == 1 && (name == "op_Implicit" || name == "op_Explicit"))
                text = "((" + sig.Return.Name + ")" + ExprOps.Wrap(at[0]) + ")";
            else if (!sig.HasThis && n == 1 && name == "op_UnaryNegation") text = "(-" + ExprOps.Wrap(at[0]) + ")";
            else if (!sig.HasThis && n == 1 && name == "op_LogicalNot") text = "(!" + ExprOps.Wrap(at[0]) + ")";

            if (text == null) text = recv + MemberName(r, name) + "(" + argList + ")";

            if (isVoid) Emit(text + ";");
            else
            {
                var e = new Expr(text, sig.Return) { SideEffects = true };
                Push(e);
            }
        }

        void StoreToText(string target, string value)
        {
            SpillReferencing(target);
            Emit(target + " = " + ExprOps.StripOuter(value) + ";");
        }

        bool TryArrayInit(Expr arr, Expr fld)
        {
            if (arr.NewArrElem == null || arr.NewArrLen < 0 || fld.FieldTokenRow <= 0) return false;
            string et = arr.NewArrElem;
            int size;
            switch (et)
            {
                case "bool": case "byte": case "sbyte": size = 1; break;
                case "char": case "short": case "ushort": size = 2; break;
                case "int": case "uint": case "float": size = 4; break;
                case "long": case "ulong": case "double": size = 8; break;
                default: return false;
            }
            if (arr.NewArrLen > 100000) return false;
            byte[] data = M.FieldInitialData(fld.FieldTokenRow, (int)arr.NewArrLen * size);
            if (data == null) return false;
            var items = new string[arr.NewArrLen];
            for (int k = 0; k < arr.NewArrLen; k++)
            {
                int o = k * size;
                switch (et)
                {
                    case "bool": items[k] = data[o] != 0 ? "true" : "false"; break;
                    case "byte": items[k] = data[o].ToString(CultureInfo.InvariantCulture); break;
                    case "sbyte": items[k] = ((sbyte)data[o]).ToString(CultureInfo.InvariantCulture); break;
                    case "char": items[k] = Lit.Char((char)BitConverter.ToUInt16(data, o)); break;
                    case "short": items[k] = BitConverter.ToInt16(data, o).ToString(CultureInfo.InvariantCulture); break;
                    case "ushort": items[k] = BitConverter.ToUInt16(data, o).ToString(CultureInfo.InvariantCulture); break;
                    case "int": items[k] = BitConverter.ToInt32(data, o).ToString(CultureInfo.InvariantCulture); break;
                    case "uint": items[k] = BitConverter.ToUInt32(data, o).ToString(CultureInfo.InvariantCulture) + "u"; break;
                    case "float": items[k] = Lit.Float(BitConverter.ToSingle(data, o)); break;
                    case "long": items[k] = BitConverter.ToInt64(data, o).ToString(CultureInfo.InvariantCulture) + "L"; break;
                    case "ulong": items[k] = BitConverter.ToUInt64(data, o).ToString(CultureInfo.InvariantCulture) + "UL"; break;
                    case "double": items[k] = Lit.Double(BitConverter.ToDouble(data, o)); break;
                }
            }
            arr.ArrInit = items;
            arr.Text = "new " + et + "[] { " + string.Join(", ", items) + " }";
            return true;
        }

        void NewObj(ILInstruction ins)
        {
            var r = M.ResolveMember(ins.Token, Ctx, null);
            var sig = r.MSig;
            int n = sig.Params.Count;
            var args = new Expr[n];
            for (int k = n - 1; k >= 0; k--) args[k] = Pop();
            // delegate construction: new D(target, ldftn method)
            if (n == 2 && args[1].FtnName != null)
            {
                string target;
                if (args[0].IsNull) target = args[1].FtnName;
                else target = (args[0].Text == "this" ? "this" : ObjText(args[0])) + "." + args[1].FtnName.Substring(args[1].FtnName.LastIndexOf('.') + 1);
                Push(new Expr("new " + r.DeclType + "(" + target + ")", r.DeclType));
                return;
            }
            string[] at = ArgTexts(args, sig, r.Def);
            string t = r.DeclType;
            if (t.EndsWith("]") && t.IndexOf('[') > 0)
            {
                // multi-dimensional array constructor
                int b = t.IndexOf('[');
                Push(new Expr("new " + t.Substring(0, b) + "[" + string.Join(", ", at) + "]" + t.Substring(t.IndexOf(']', b) + 1), t));
                return;
            }
            bool vt = M.IsValueTypeDef(r.DeclDef != null ? TableId.TypeDef : -1, r.DeclDef != null ? r.DeclDef.Row : 0);
            Push(new Expr("new " + t + "(" + string.Join(", ", at) + ")", t) { SideEffects = true, VT = vt });
        }

        void Branch(ILInstruction i, Expr cond, ref bool reachable)
        {
            int target = i.Targets[0];
            SpillForBranch(target);
            if (cond == null)
            {
                EmitStmt(Stmt.Goto(Label(target)));
                reachable = false;
            }
            else EmitStmt(Stmt.IfGoto(cond, Label(target)));
        }

        void Process(ILInstruction i, ref bool reachable)
        {
            string op = i.Name;
            switch (op)
            {
                case "nop": case "volatile.": case "tail.": case "readonly.": case "unaligned.": case "no.": return;
                case "constrained.": constrainedType = M.TypeFromToken(i.Token, Ctx); return;
                case "break": Emit("System.Diagnostics.Debugger.Break();"); return;

                case "ldarg.0": case "ldarg.1": case "ldarg.2": case "ldarg.3": LoadArg(op[6] - '0'); return;
                case "ldarg.s": case "ldarg": LoadArg((int)i.Int); return;
                case "ldarga.s": case "ldarga": Push(new Expr(ArgName((int)i.Int), ArgType((int)i.Int)) { IsAddress = true }); return;
                case "starg.s": case "starg": StoreTo(ArgName((int)i.Int), ArgType((int)i.Int), Pop()); return;

                case "ldloc.0": case "ldloc.1": case "ldloc.2": case "ldloc.3": { int n = op[6] - '0'; Push(new Expr(LocName(n), LocType(n))); return; }
                case "ldloc.s": case "ldloc": Push(new Expr(LocName((int)i.Int), LocType((int)i.Int))); return;
                case "ldloca.s": case "ldloca": Push(new Expr(LocName((int)i.Int), LocType((int)i.Int)) { IsAddress = true }); return;
                case "stloc.0": case "stloc.1": case "stloc.2": case "stloc.3": { int n = op[6] - '0'; StoreTo(LocName(n), LocType(n), Pop()); return; }
                case "stloc.s": case "stloc": StoreTo(LocName((int)i.Int), LocType((int)i.Int), Pop()); return;

                case "ldnull": Push(new Expr("null", (string)null) { IsNull = true }); return;
                case "ldc.i4.m1": Push(IntConst(-1)); return;
                case "ldc.i4.0": case "ldc.i4.1": case "ldc.i4.2": case "ldc.i4.3": case "ldc.i4.4":
                case "ldc.i4.5": case "ldc.i4.6": case "ldc.i4.7": case "ldc.i4.8": Push(IntConst(op[7] - '0')); return;
                case "ldc.i4.s": case "ldc.i4": Push(IntConst(i.Int)); return;
                case "ldc.i8": Push(new Expr(i.Int.ToString(CultureInfo.InvariantCulture) + "L", "long") { IsConstInt = true, IntVal = i.Int }); return;
                case "ldc.r4": Push(new Expr(Lit.Float((float)i.Real), "float")); return;
                case "ldc.r8": Push(new Expr(Lit.Double(i.Real), "double")); return;
                case "ldstr": Push(new Expr(Lit.Str(M.MD.GetUserString(i.Token & 0xFFFFFF)), "string")); return;

                case "dup":
                    {
                        var v = Pop();
                        bool simple = !v.SideEffects && (ExprOps.IsAtomic(v.Text) && v.Text.IndexOf('(') < 0 || v.IsConstInt || v.IsNull || v.NewArrElem != null);
                        if (simple) { Push(v); Push(v); return; }
                        string name = UniqueName("tmp" + (++tempCounter));
                        if (v.IsAddress) { Push(v); Push(v); return; }
                        Emit(DeclareTemp(name, v) + ";");
                        var t = new Expr(name, v.Type) { VT = v.VT };
                        Push(t); Push(t);
                        return;
                    }
                case "pop":
                    {
                        var v = Pop();
                        if (v.SideEffects) Emit(ExprOps.StripOuter(v.Text) + ";");
                        return;
                    }

                case "call": Call(i, false); return;
                case "callvirt": Call(i, true); return;
                case "newobj": NewObj(i); return;
                case "calli":
                    {
                        var sig = M.StandAloneMethodSig(i.Token, Ctx);
                        var fn = Pop();
                        var args = new List<string>();
                        for (int k = 0; k < sig.Params.Count; k++) args.Insert(0, Pop().Text);
                        if (sig.HasThis) args.Insert(0, Pop().Text);
                        UnsupportedOp(i, "indirect call through function pointer");
                        string text = "/* calli */ ((dynamic)" + fn.Text + ")(" + string.Join(", ", args.ToArray()) + ")";
                        if (sig.Return.Name != "void") Push(new Expr(text, sig.Return) { SideEffects = true });
                        return;
                    }
                case "jmp": UnsupportedOp(i, "tail jump to another method"); reachable = false; return;

                case "ret":
                    {
                        string rt = Method.Sig.Return.Name;
                        if (rt == "void") EmitStmt(Stmt.Plain("return;"));
                        else
                        {
                            var v = Pop();
                            EmitStmt(Stmt.Plain("return " + ExprOps.StripOuter(Method.Sig.Return.ByRef ? "ref " + v.Text : Coerce(v, rt, Method.Sig.Return.VT)) + ";"));
                        }
                        reachable = false;
                        return;
                    }

                case "br": case "br.s": Branch(i, null, ref reachable); return;
                case "leave": case "leave.s":
                    stack.Clear();
                    EmitStmt(Stmt.Goto(Label(i.Targets[0])));
                    if (!knownDepth.ContainsKey(i.Targets[0])) knownDepth[i.Targets[0]] = 0;
                    reachable = false;
                    return;
                case "brfalse": case "brfalse.s": Branch(i, ExprOps.Not(AsBool(Pop())), ref reachable); return;
                case "brtrue": case "brtrue.s": Branch(i, AsBool(Pop()), ref reachable); return;
                case "beq": case "beq.s": case "bne.un": case "bne.un.s":
                case "bge": case "bge.s": case "bge.un": case "bge.un.s": case "bgt": case "bgt.s": case "bgt.un": case "bgt.un.s":
                case "ble": case "ble.s": case "ble.un": case "ble.un.s": case "blt": case "blt.s": case "blt.un": case "blt.un.s":
                    {
                        var b = Pop(); var a = Pop();
                        string bop = op.Replace(".s", "").Replace(".un", "");
                        string cop = bop == "beq" ? "==" : bop == "bne" ? "!=" : bop == "bge" ? ">=" : bop == "bgt" ? ">" : bop == "ble" ? "<=" : "<";
                        if (op.StartsWith("bne") && b.IsNull) cop = "!=";
                        Branch(i, Compare(a, b, cop), ref reachable);
                        return;
                    }
                case "switch":
                    {
                        var v = Pop();
                        foreach (int t in i.Targets) SpillForBranch(t);
                        var targets = new string[i.Targets.Length];
                        for (int k = 0; k < targets.Length; k++) targets[k] = Label(i.Targets[k]);
                        EmitStmt(new Stmt { Kind = SK.Switch, Cond = v, Targets = targets });
                        return;
                    }

                case "add": case "sub": case "mul": case "div": case "div.un": case "rem": case "rem.un":
                case "and": case "or": case "xor": case "shl": case "shr": case "shr.un":
                case "add.ovf": case "add.ovf.un": case "sub.ovf": case "sub.ovf.un": case "mul.ovf": case "mul.ovf.un":
                    {
                        var b = Pop(); var a = Pop();
                        string bop = op.Split('.')[0];
                        string sym;
                        switch (bop)
                        {
                            case "add": sym = "+"; break; case "sub": sym = "-"; break; case "mul": sym = "*"; break;
                            case "div": sym = "/"; break; case "rem": sym = "%"; break; case "and": sym = "&"; break;
                            case "or": sym = "|"; break; case "xor": sym = "^"; break; case "shl": sym = "<<"; break;
                            default: sym = ">>"; break;
                        }
                        string type = BinType(a, b);
                        string at = a.IsConstInt ? Coerce(a, b.Type, b.VT) : a.Text;
                        string bt = b.IsConstInt ? Coerce(b, a.Type, a.VT) : b.Text;
                        if (type == "bool") { at = Coerce(a, "bool", true); bt = Coerce(b, "bool", true); }
                        if (a.Type != null && a.Type.EndsWith("*") && b.IsConstInt == false && sym == "+") { }
                        string text = "(" + ExprOps.Wrap(at) + " " + sym + " " + ExprOps.Wrap(bt) + ")";
                        if (op.EndsWith(".un") && (op.StartsWith("div") || op.StartsWith("rem") || op.StartsWith("shr")) && (type == "int" || type == "long"))
                        {
                            string ut = type == "int" ? "uint" : "ulong";
                            text = "((" + type + ")(((" + ut + ")" + ExprOps.Wrap(at) + ") " + sym + " " + (sym == ">>" ? ExprOps.Wrap(bt) : "((" + ut + ")" + ExprOps.Wrap(bt) + ")") + "))";
                        }
                        if (op.Contains(".ovf")) text = "checked" + text;
                        Push(new Expr(text, type) { SideEffects = a.SideEffects || b.SideEffects, VT = a.VT || b.VT });
                        return;
                    }
                case "neg": { var a = Pop(); Push(new Expr("(-" + ExprOps.Wrap(a.Text) + ")", a.Type) { SideEffects = a.SideEffects }); return; }
                case "not": { var a = Pop(); Push(new Expr("(~" + ExprOps.Wrap(a.Text) + ")", a.Type) { SideEffects = a.SideEffects, VT = a.VT }); return; }

                case "ceq": { var b = Pop(); var a = Pop(); Push(Compare(a, b, "==")); return; }
                case "cgt": { var b = Pop(); var a = Pop(); Push(Compare(a, b, ">")); return; }
                case "cgt.un":
                    {
                        var b = Pop(); var a = Pop();
                        if (b.IsNull || (b.IsConstInt && b.IntVal == 0 && !Model.IsNumeric(a.Type))) { Push(a.InstType != null ? AsBool(a) : Compare(a, new Expr("null", (string)null) { IsNull = true }, "!=")); return; }
                        if (b.IsConstInt && b.IntVal == 0 && Model.IsNumeric(a.Type)) { Push(Compare(a, b, "!=")); return; }
                        Push(Compare(a, b, ">"));
                        return;
                    }
                case "clt": case "clt.un": { var b = Pop(); var a = Pop(); Push(Compare(a, b, "<")); return; }

                case "conv.i1": case "conv.i2": case "conv.i4": case "conv.i8": case "conv.u1": case "conv.u2": case "conv.u4": case "conv.u8":
                case "conv.r4": case "conv.r8": case "conv.r.un": case "conv.i": case "conv.u":
                case "conv.ovf.i1": case "conv.ovf.u1": case "conv.ovf.i2": case "conv.ovf.u2": case "conv.ovf.i4": case "conv.ovf.u4":
                case "conv.ovf.i8": case "conv.ovf.u8": case "conv.ovf.i": case "conv.ovf.u":
                case "conv.ovf.i1.un": case "conv.ovf.i2.un": case "conv.ovf.i4.un": case "conv.ovf.i8.un": case "conv.ovf.u1.un":
                case "conv.ovf.u2.un": case "conv.ovf.u4.un": case "conv.ovf.u8.un": case "conv.ovf.i.un": case "conv.ovf.u.un":
                    {
                        var a = Pop();
                        string t = ConvType(op);
                        if (a.Type == t && !op.Contains("ovf")) { Push(a); return; }
                        if (t == "int" && a.Type != null && (a.Text.EndsWith(".Length") || a.Type == "char" || a.Type == "bool" && false)) { a.Type = "int"; Push(a); return; }
                        if (a.IsConstInt && (t == "long" || t == "int")) { Push(new Expr(a.Text + (t == "long" && !a.Text.EndsWith("L") ? "L" : ""), t) { IsConstInt = true, IntVal = a.IntVal }); return; }
                        if (a.IsConstInt && (t == "double" || t == "float")) { Push(new Expr(t == "double" ? Lit.Double(a.IntVal) : Lit.Float(a.IntVal), t)); return; }
                        string text = "((" + t + ")" + ExprOps.Wrap(a.Text) + ")";
                        if (op.Contains("ovf")) text = "checked" + text;
                        Push(new Expr(text, t) { SideEffects = a.SideEffects });
                        return;
                    }

                case "ldind.i1": case "ldind.u1": case "ldind.i2": case "ldind.u2": case "ldind.i4": case "ldind.u4": case "ldind.i8":
                case "ldind.i": case "ldind.r4": case "ldind.r8": case "ldind.ref":
                    { var a = Pop(); Push(Deref(a, ElemType(op))); return; }
                case "ldobj": { var a = Pop(); Push(Deref(a, M.TypeFromToken(i.Token, Ctx))); return; }
                case "stind.ref": case "stind.i1": case "stind.i2": case "stind.i4": case "stind.i8": case "stind.r4": case "stind.r8": case "stind.i":
                case "stobj":
                    {
                        var v = Pop(); var a = Pop();
                        string target = a.IsAddress ? a.Text : "*" + ExprOps.Wrap(a.Text);
                        string tt = op == "stobj" ? M.TypeFromToken(i.Token, Ctx) : (a.Type ?? ElemType(op));
                        StoreToText(target, Coerce(v, tt, Model.IsPrimitiveValue(tt)));
                        return;
                    }

                case "ldfld": case "ldflda":
                    {
                        var r = M.ResolveMember(i.Token, Ctx, null);
                        var obj = Pop();
                        string text = (obj.IsAddress ? ExprOps.Wrap(obj.Text) : ObjText(obj)) + "." + Model.Sanitize(r.Name);
                        Push(new Expr(text, r.FType) { IsAddress = op == "ldflda", SideEffects = obj.SideEffects });
                        return;
                    }
                case "stfld":
                    {
                        var r = M.ResolveMember(i.Token, Ctx, null);
                        var v = Pop(); var obj = Pop();
                        string target = (obj.IsAddress ? ExprOps.Wrap(obj.Text) : ObjText(obj)) + "." + Model.Sanitize(r.Name);
                        SpillReferencing(Model.Sanitize(r.Name));
                        string val = r.FType != null ? Coerce(v, r.FType.Name, r.FType.VT) : v.Text;
                        bool wasFieldInit = onlyFieldInitsSoFar && obj.Text == "this";
                        Emit(target + " = " + ExprOps.StripOuter(val) + ";");
                        if (wasFieldInit) onlyFieldInitsSoFar = true;
                        return;
                    }
                case "ldsfld": case "ldsflda":
                    {
                        var r = M.ResolveMember(i.Token, Ctx, null);
                        Push(new Expr(StaticQualifier(r) + Model.Sanitize(r.Name), r.FType) { IsAddress = op == "ldsflda" });
                        return;
                    }
                case "stsfld":
                    {
                        var r = M.ResolveMember(i.Token, Ctx, null);
                        var v = Pop();
                        StoreTo(StaticQualifier(r) + Model.Sanitize(r.Name), r.FType, v);
                        return;
                    }

                case "castclass": case "unbox.any":
                    {
                        var a = Pop();
                        var t = M.TypeSigFromToken(i.Token, Ctx);
                        if (a.Type == t.Name) { Push(a); return; }
                        Push(new Expr("((" + t.Name + ")" + ExprOps.Wrap(a.Text) + ")", t) { SideEffects = a.SideEffects });
                        return;
                    }
                case "isinst":
                    {
                        var a = Pop();
                        var t = M.TypeSigFromToken(i.Token, Ctx);
                        string tn = t.Name;
                        string asType = (t.VT && !tn.EndsWith("?")) ? tn + "?" : tn;
                        Push(new Expr("(" + ExprOps.Wrap(a.Text) + " as " + asType + ")", asType) { InstType = tn, InstObj = a, SideEffects = a.SideEffects });
                        return;
                    }
                case "box":
                    {
                        var a = Pop();
                        var t = M.TypeSigFromToken(i.Token, Ctx);
                        string text = a.IsConstInt ? Coerce(a, t.Name, t.VT) : a.Text;
                        Push(new Expr(text, t) { SideEffects = a.SideEffects, VT = false });
                        return;
                    }
                case "unbox":
                    {
                        var a = Pop();
                        var t = M.TypeSigFromToken(i.Token, Ctx);
                        Push(new Expr("((" + t.Name + ")" + ExprOps.Wrap(a.Text) + ")", t) { IsAddress = true });
                        return;
                    }

                case "newarr":
                    {
                        var len = Pop();
                        string et = M.TypeFromToken(i.Token, Ctx);
                        int b = et.IndexOf('[');
                        string text = b > 0 ? "new " + et.Substring(0, b) + "[" + ExprOps.StripOuter(len.Text) + "]" + et.Substring(b)
                                            : "new " + et + "[" + ExprOps.StripOuter(len.Text) + "]";
                        var e = new Expr(text, et + "[]") { SideEffects = len.SideEffects };
                        e.NewArrElem = et;
                        if (len.IsConstInt) e.NewArrLen = len.IntVal;
                        Push(e);
                        return;
                    }
                case "ldlen": { var a = Pop(); Push(new Expr(ExprOps.Wrap(a.Text) + ".Length", "int") { SideEffects = a.SideEffects }); return; }
                case "ldelema":
                    {
                        var idx = Pop(); var a = Pop();
                        Push(new Expr(ExprOps.Wrap(a.Text) + "[" + ExprOps.StripOuter(idx.Text) + "]", M.TypeSigFromToken(i.Token, Ctx)) { IsAddress = true });
                        return;
                    }
                case "ldelem.i1": case "ldelem.u1": case "ldelem.i2": case "ldelem.u2": case "ldelem.i4": case "ldelem.u4": case "ldelem.i8":
                case "ldelem.i": case "ldelem.r4": case "ldelem.r8": case "ldelem.ref": case "ldelem":
                    {
                        var idx = Pop(); var a = Pop();
                        string et = op == "ldelem" ? M.TypeFromToken(i.Token, Ctx) : ElemType(op);
                        if (a.Type != null && a.Type.EndsWith("[]")) et = a.Type.Substring(0, a.Type.Length - 2);
                        Push(new Expr(ExprOps.Wrap(a.Text) + "[" + ExprOps.StripOuter(idx.Text) + "]", et) { SideEffects = a.SideEffects || idx.SideEffects, VT = Model.IsPrimitiveValue(et) });
                        return;
                    }
                case "stelem.i": case "stelem.i1": case "stelem.i2": case "stelem.i4": case "stelem.i8": case "stelem.r4": case "stelem.r8":
                case "stelem.ref": case "stelem":
                    {
                        var v = Pop(); var idx = Pop(); var a = Pop();
                        string et = a.NewArrElem ?? (a.Type != null && a.Type.EndsWith("[]") ? a.Type.Substring(0, a.Type.Length - 2) : (op == "stelem" ? M.TypeFromToken(i.Token, Ctx) : ElemType(op)));
                        string val = ExprOps.StripOuter(Coerce(v, et, Model.IsPrimitiveValue(et)));
                        // array initializer: new T[n] { ... } built in place on a dup'ed array
                        if (a.NewArrElem != null && a.NewArrLen >= 0 && a.NewArrLen <= 10000 && idx.IsConstInt && idx.IntVal >= 0 && idx.IntVal < a.NewArrLen && !v.SideEffects
                            && stack.Count > 0 && ReferenceEquals(stack[stack.Count - 1], a))
                        {
                            if (a.ArrInit == null)
                            {
                                a.ArrInit = new string[a.NewArrLen];
                                for (int k = 0; k < a.ArrInit.Length; k++) a.ArrInit[k] = Model.IsNumeric(et) ? (et == "char" ? "'\\0'" : "0") : et == "bool" ? "false" : "default(" + et + ")";
                            }
                            a.ArrInit[idx.IntVal] = val;
                            int b = et.IndexOf('[');
                            a.Text = (b > 0 ? "new " + et.Substring(0, b) + "[]" + et.Substring(b) : "new " + et + "[]") + " { " + string.Join(", ", a.ArrInit) + " }";
                            return;
                        }
                        StoreToText(ExprOps.Wrap(a.Text) + "[" + ExprOps.StripOuter(idx.Text) + "]", val);
                        return;
                    }

                case "throw": { var v = Pop(); EmitStmt(Stmt.Plain("throw " + ExprOps.StripOuter(v.Text) + ";")); reachable = false; return; }
                case "rethrow": EmitStmt(Stmt.Plain("throw;")); reachable = false; return;
                case "endfinally": case "endfilter": stack.Clear(); reachable = false; return;

                case "ldtoken":
                    {
                        int table = (int)(i.Token >> 24);
                        if (table == TableId.TypeDef || table == TableId.TypeRef || table == TableId.TypeSpec)
                        {
                            string tn = M.TypeFromToken(i.Token, Ctx);
                            Push(new Expr("typeof(" + tn + ").TypeHandle", "RuntimeTypeHandle") { TypeOfName = tn });
                        }
                        else if (table == TableId.Field)
                        {
                            var r = M.ResolveMember(i.Token, Ctx, null);
                            Push(new Expr("/* field handle */ " + Model.Sanitize(r.Name), "RuntimeFieldHandle") { FieldTokenRow = (int)(i.Token & 0xFFFFFF) });
                        }
                        else
                        {
                            UnsupportedOp(i, "method/member handle (no C# equivalent)");
                            Push(new Expr("default(RuntimeMethodHandle) /* ldtoken */", "RuntimeMethodHandle"));
                        }
                        return;
                    }
                case "ldftn": case "ldvirtftn":
                    {
                        var r = M.ResolveMember(i.Token, Ctx, null);
                        Expr target = op == "ldvirtftn" ? Pop() : null;
                        string nm = MemberName(r, r.Name);
                        string full = (r.MSig != null && !r.MSig.HasThis) ? StaticQualifier(r) + nm : nm;
                        Push(new Expr("/* ldftn */ " + full, "IntPtr") { FtnName = full, FtnTarget = target, FtnVirtual = target != null });
                        return;
                    }
                case "initobj":
                    {
                        var a = Pop();
                        string t = M.TypeFromToken(i.Token, Ctx);
                        string target = a.IsAddress ? a.Text : "*" + ExprOps.Wrap(a.Text);
                        StoreToText(target, "default(" + t + ")");
                        return;
                    }
                case "sizeof": Push(new Expr("sizeof(" + M.TypeFromToken(i.Token, Ctx) + ")", "int")); return;
                case "localloc":
                    {
                        var n = Pop();
                        Problem("stackalloc requires 'unsafe' context");
                        Push(new Expr("stackalloc byte[" + ExprOps.StripOuter(n.Text) + "]", "byte*"));
                        return;
                    }
                case "arglist": UnsupportedOp(i, "__arglist"); Push(new Expr("__arglist", "RuntimeArgumentHandle")); return;
                case "ckfinite": { var a = Pop(); UnsupportedOp(i, "finite check"); Push(a); return; }
                case "mkrefany": { var a = Pop(); UnsupportedOp(i, null); Push(new Expr("__makeref(" + a.Text + ")", "TypedReference")); return; }
                case "refanyval": { var a = Pop(); UnsupportedOp(i, null); Push(new Expr("__refvalue(" + a.Text + ", " + M.TypeFromToken(i.Token, Ctx) + ")", (string)null) { IsAddress = true }); return; }
                case "refanytype": { var a = Pop(); UnsupportedOp(i, null); Push(new Expr("__reftype(" + a.Text + ")", "Type")); return; }
                case "cpobj": { Pop(); Pop(); UnsupportedOp(i, "copy value type through pointers"); return; }
                case "cpblk": case "initblk": { Pop(); Pop(); Pop(); UnsupportedOp(i, "raw memory block operation"); return; }
            }
            UnsupportedOp(i, "no decompilation rule");
        }

        Expr Deref(Expr a, string type)
        {
            if (a.IsAddress) { var e = new Expr(a.Text, a.Type ?? type) { VT = a.VT, SideEffects = a.SideEffects }; return e; }
            return new Expr("*" + ExprOps.Wrap(a.Text), type ?? (a.Type != null && a.Type.EndsWith("*") ? a.Type.Substring(0, a.Type.Length - 1) : null));
        }
    }
}
