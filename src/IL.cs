// CIL/MSIL opcode table, instruction decoder and method-body (header + exception clauses) reader.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace NetDecompiler
{
    public enum OperandKind { None, I1, I4, I8, R4, R8, Token, BrS, Br, Switch, VarS, Var, U8 }

    public sealed class OpCodeInfo
    {
        public string Name; public OperandKind Operand; public int Value;
    }

    public sealed class ILInstruction
    {
        public int Offset, Length;
        public OpCodeInfo Op;
        public long Int;
        public double Real;
        public uint Token;
        public int[] Targets;
        public string Name { get { return Op.Name; } }
    }

    public sealed class EHClause
    {
        public int Flags, TryOffset, TryLength, HandlerOffset, HandlerLength, FilterOffset;
        public uint ClassToken;
        public bool IsCatch { get { return Flags == 0; } }
        public bool IsFilter { get { return (Flags & 1) != 0; } }
        public bool IsFinally { get { return (Flags & 2) != 0; } }
        public bool IsFault { get { return (Flags & 4) != 0; } }
        public int HandlerEnd { get { return HandlerOffset + HandlerLength; } }
    }

    public sealed class MethodBody
    {
        public byte[] Code;
        public int MaxStack;
        public uint LocalSigToken;
        public bool InitLocals;
        public readonly List<EHClause> Clauses = new List<EHClause>();

        public static MethodBody Read(PEFile pe, uint rva)
        {
            var mb = new MethodBody();
            int p = pe.RvaToOffset(rva);
            pe.Check(p, 1);
            byte h = pe.Data[p];
            if ((h & 3) == 2)
            {
                int size = h >> 2;
                pe.Check(p + 1, size);
                mb.Code = new byte[size];
                Buffer.BlockCopy(pe.Data, p + 1, mb.Code, 0, size);
                mb.MaxStack = 8;
                return mb;
            }
            if ((h & 3) != 3) throw new DecompilerException("Invalid method body header byte 0x" + h.ToString("X2"));
            ushort fl = pe.U16(p);
            int hsize = (fl >> 12) * 4;
            mb.MaxStack = pe.U16(p + 2);
            int codeSize = (int)pe.U32(p + 4);
            mb.LocalSigToken = pe.U32(p + 8);
            mb.InitLocals = (fl & 0x10) != 0;
            pe.Check(p + hsize, codeSize);
            mb.Code = new byte[codeSize];
            Buffer.BlockCopy(pe.Data, p + hsize, mb.Code, 0, codeSize);
            if ((fl & 0x8) != 0)
            {
                int s = p + hsize + codeSize;
                s = (s + 3) & ~3;
                bool more = true;
                while (more)
                {
                    pe.Check(s, 4);
                    byte kind = pe.Data[s];
                    if ((kind & 0x3F) != 1) throw new DecompilerException("Unsupported method data section kind 0x" + kind.ToString("X2"));
                    bool fat = (kind & 0x40) != 0;
                    more = (kind & 0x80) != 0;
                    int dataSize;
                    if (fat)
                    {
                        dataSize = pe.Data[s + 1] | (pe.Data[s + 2] << 8) | (pe.Data[s + 3] << 16);
                        int n = (dataSize - 4) / 24;
                        for (int i = 0; i < n; i++)
                        {
                            int c = s + 4 + i * 24;
                            var e = new EHClause();
                            e.Flags = (int)pe.U32(c); e.TryOffset = (int)pe.U32(c + 4); e.TryLength = (int)pe.U32(c + 8);
                            e.HandlerOffset = (int)pe.U32(c + 12); e.HandlerLength = (int)pe.U32(c + 16);
                            e.ClassToken = pe.U32(c + 20); e.FilterOffset = (int)e.ClassToken;
                            mb.Clauses.Add(e);
                        }
                    }
                    else
                    {
                        dataSize = pe.Data[s + 1];
                        int n = (dataSize - 4) / 12;
                        for (int i = 0; i < n; i++)
                        {
                            int c = s + 4 + i * 12;
                            var e = new EHClause();
                            e.Flags = pe.U16(c); e.TryOffset = pe.U16(c + 2); e.TryLength = pe.Data[c + 4];
                            e.HandlerOffset = pe.U16(c + 5); e.HandlerLength = pe.Data[c + 7];
                            e.ClassToken = pe.U32(c + 8); e.FilterOffset = (int)e.ClassToken;
                            mb.Clauses.Add(e);
                        }
                    }
                    if (dataSize < 4) break;
                    s += dataSize;
                    s = (s + 3) & ~3;
                }
            }
            return mb;
        }
    }

    public static class ILReader
    {
        static readonly OpCodeInfo[] One = new OpCodeInfo[256];
        static readonly OpCodeInfo[] Two = new OpCodeInfo[256];

        static void A(int v, string n, OperandKind k)
        {
            var o = new OpCodeInfo { Name = n, Operand = k, Value = v };
            if (v >= 0xFE00) Two[v & 0xFF] = o; else One[v] = o;
        }

        static ILReader()
        {
            const OperandKind N = OperandKind.None, T = OperandKind.Token, BS = OperandKind.BrS, B = OperandKind.Br;
            A(0x00, "nop", N); A(0x01, "break", N);
            A(0x02, "ldarg.0", N); A(0x03, "ldarg.1", N); A(0x04, "ldarg.2", N); A(0x05, "ldarg.3", N);
            A(0x06, "ldloc.0", N); A(0x07, "ldloc.1", N); A(0x08, "ldloc.2", N); A(0x09, "ldloc.3", N);
            A(0x0A, "stloc.0", N); A(0x0B, "stloc.1", N); A(0x0C, "stloc.2", N); A(0x0D, "stloc.3", N);
            A(0x0E, "ldarg.s", OperandKind.VarS); A(0x0F, "ldarga.s", OperandKind.VarS); A(0x10, "starg.s", OperandKind.VarS);
            A(0x11, "ldloc.s", OperandKind.VarS); A(0x12, "ldloca.s", OperandKind.VarS); A(0x13, "stloc.s", OperandKind.VarS);
            A(0x14, "ldnull", N); A(0x15, "ldc.i4.m1", N);
            for (int i = 0; i <= 8; i++) A(0x16 + i, "ldc.i4." + i, N);
            A(0x1F, "ldc.i4.s", OperandKind.I1); A(0x20, "ldc.i4", OperandKind.I4); A(0x21, "ldc.i8", OperandKind.I8);
            A(0x22, "ldc.r4", OperandKind.R4); A(0x23, "ldc.r8", OperandKind.R8);
            A(0x25, "dup", N); A(0x26, "pop", N); A(0x27, "jmp", T); A(0x28, "call", T); A(0x29, "calli", T); A(0x2A, "ret", N);
            string[] br = { "br", "brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt", "bne.un", "bge.un", "bgt.un", "ble.un", "blt.un" };
            for (int i = 0; i < br.Length; i++) { A(0x2B + i, br[i] + ".s", BS); A(0x38 + i, br[i], B); }
            A(0x45, "switch", OperandKind.Switch);
            string[] ldind = { "ldind.i1", "ldind.u1", "ldind.i2", "ldind.u2", "ldind.i4", "ldind.u4", "ldind.i8", "ldind.i", "ldind.r4", "ldind.r8", "ldind.ref",
                               "stind.ref", "stind.i1", "stind.i2", "stind.i4", "stind.i8", "stind.r4", "stind.r8",
                               "add", "sub", "mul", "div", "div.un", "rem", "rem.un", "and", "or", "xor", "shl", "shr", "shr.un", "neg", "not",
                               "conv.i1", "conv.i2", "conv.i4", "conv.i8", "conv.r4", "conv.r8", "conv.u4", "conv.u8" };
            for (int i = 0; i < ldind.Length; i++) A(0x46 + i, ldind[i], N);
            A(0x6F, "callvirt", T); A(0x70, "cpobj", T); A(0x71, "ldobj", T); A(0x72, "ldstr", T); A(0x73, "newobj", T);
            A(0x74, "castclass", T); A(0x75, "isinst", T); A(0x76, "conv.r.un", N); A(0x79, "unbox", T); A(0x7A, "throw", N);
            A(0x7B, "ldfld", T); A(0x7C, "ldflda", T); A(0x7D, "stfld", T); A(0x7E, "ldsfld", T); A(0x7F, "ldsflda", T);
            A(0x80, "stsfld", T); A(0x81, "stobj", T);
            string[] ovfun = { "conv.ovf.i1.un", "conv.ovf.i2.un", "conv.ovf.i4.un", "conv.ovf.i8.un", "conv.ovf.u1.un", "conv.ovf.u2.un", "conv.ovf.u4.un", "conv.ovf.u8.un", "conv.ovf.i.un", "conv.ovf.u.un" };
            for (int i = 0; i < ovfun.Length; i++) A(0x82 + i, ovfun[i], N);
            A(0x8C, "box", T); A(0x8D, "newarr", T); A(0x8E, "ldlen", N); A(0x8F, "ldelema", T);
            string[] elem = { "ldelem.i1", "ldelem.u1", "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4", "ldelem.i8", "ldelem.i", "ldelem.r4", "ldelem.r8", "ldelem.ref",
                              "stelem.i", "stelem.i1", "stelem.i2", "stelem.i4", "stelem.i8", "stelem.r4", "stelem.r8", "stelem.ref" };
            for (int i = 0; i < elem.Length; i++) A(0x90 + i, elem[i], N);
            A(0xA3, "ldelem", T); A(0xA4, "stelem", T); A(0xA5, "unbox.any", T);
            string[] ovf = { "conv.ovf.i1", "conv.ovf.u1", "conv.ovf.i2", "conv.ovf.u2", "conv.ovf.i4", "conv.ovf.u4", "conv.ovf.i8", "conv.ovf.u8" };
            for (int i = 0; i < ovf.Length; i++) A(0xB3 + i, ovf[i], N);
            A(0xC2, "refanyval", T); A(0xC3, "ckfinite", N); A(0xC6, "mkrefany", T); A(0xD0, "ldtoken", T);
            A(0xD1, "conv.u2", N); A(0xD2, "conv.u1", N); A(0xD3, "conv.i", N); A(0xD4, "conv.ovf.i", N); A(0xD5, "conv.ovf.u", N);
            A(0xD6, "add.ovf", N); A(0xD7, "add.ovf.un", N); A(0xD8, "mul.ovf", N); A(0xD9, "mul.ovf.un", N); A(0xDA, "sub.ovf", N); A(0xDB, "sub.ovf.un", N);
            A(0xDC, "endfinally", N); A(0xDD, "leave", B); A(0xDE, "leave.s", BS); A(0xDF, "stind.i", N); A(0xE0, "conv.u", N);

            A(0xFE00, "arglist", N); A(0xFE01, "ceq", N); A(0xFE02, "cgt", N); A(0xFE03, "cgt.un", N); A(0xFE04, "clt", N); A(0xFE05, "clt.un", N);
            A(0xFE06, "ldftn", T); A(0xFE07, "ldvirtftn", T);
            A(0xFE09, "ldarg", OperandKind.Var); A(0xFE0A, "ldarga", OperandKind.Var); A(0xFE0B, "starg", OperandKind.Var);
            A(0xFE0C, "ldloc", OperandKind.Var); A(0xFE0D, "ldloca", OperandKind.Var); A(0xFE0E, "stloc", OperandKind.Var);
            A(0xFE0F, "localloc", N); A(0xFE11, "endfilter", N); A(0xFE12, "unaligned.", OperandKind.U8); A(0xFE13, "volatile.", N);
            A(0xFE14, "tail.", N); A(0xFE15, "initobj", T); A(0xFE16, "constrained.", T); A(0xFE17, "cpblk", N); A(0xFE18, "initblk", N);
            A(0xFE19, "no.", OperandKind.U8); A(0xFE1A, "rethrow", N); A(0xFE1C, "sizeof", T); A(0xFE1D, "refanytype", N); A(0xFE1E, "readonly.", N);
        }

        public static List<ILInstruction> Decode(byte[] code)
        {
            var list = new List<ILInstruction>();
            int p = 0;
            while (p < code.Length)
            {
                var ins = new ILInstruction { Offset = p };
                OpCodeInfo op;
                if (code[p] == 0xFE)
                {
                    if (p + 1 >= code.Length) throw new DecompilerException("Truncated two-byte opcode at IL_" + p.ToString("x4"));
                    op = Two[code[p + 1]];
                    if (op == null) throw new DecompilerException("Unknown IL opcode 0xFE" + code[p + 1].ToString("X2") + " at IL_" + p.ToString("x4"));
                    p += 2;
                }
                else
                {
                    op = One[code[p]];
                    if (op == null) throw new DecompilerException("Unknown IL opcode 0x" + code[p].ToString("X2") + " at IL_" + p.ToString("x4"));
                    p += 1;
                }
                ins.Op = op;
                switch (op.Operand)
                {
                    case OperandKind.I1: Need(code, p, 1); ins.Int = (sbyte)code[p]; p += 1; break;
                    case OperandKind.VarS: case OperandKind.U8: Need(code, p, 1); ins.Int = code[p]; p += 1; break;
                    case OperandKind.Var: Need(code, p, 2); ins.Int = BitConverter.ToUInt16(code, p); p += 2; break;
                    case OperandKind.I4: Need(code, p, 4); ins.Int = BitConverter.ToInt32(code, p); p += 4; break;
                    case OperandKind.I8: Need(code, p, 8); ins.Int = BitConverter.ToInt64(code, p); p += 8; break;
                    case OperandKind.R4: Need(code, p, 4); ins.Real = BitConverter.ToSingle(code, p); p += 4; break;
                    case OperandKind.R8: Need(code, p, 8); ins.Real = BitConverter.ToDouble(code, p); p += 8; break;
                    case OperandKind.Token: Need(code, p, 4); ins.Token = BitConverter.ToUInt32(code, p); p += 4; break;
                    case OperandKind.BrS: Need(code, p, 1); { int d = (sbyte)code[p]; p += 1; ins.Targets = new int[] { p + d }; } break;
                    case OperandKind.Br: Need(code, p, 4); { int d = BitConverter.ToInt32(code, p); p += 4; ins.Targets = new int[] { p + d }; } break;
                    case OperandKind.Switch:
                        {
                            Need(code, p, 4);
                            int n = BitConverter.ToInt32(code, p); p += 4;
                            if (n < 0 || n > 100000) throw new DecompilerException("Invalid switch table size at IL_" + ins.Offset.ToString("x4"));
                            Need(code, p, 4 * n);
                            int baseOff = p + 4 * n;
                            ins.Targets = new int[n];
                            for (int i = 0; i < n; i++) ins.Targets[i] = baseOff + BitConverter.ToInt32(code, p + 4 * i);
                            p = baseOff;
                        }
                        break;
                }
                ins.Length = p - ins.Offset;
                list.Add(ins);
            }
            return list;
        }

        static void Need(byte[] code, int p, int n)
        {
            if (p + n > code.Length) throw new DecompilerException("IL operand runs past end of method body at offset " + p);
        }

        public static string Format(ILInstruction i, Model m, GenericContext ctx)
        {
            var sb = new StringBuilder();
            sb.Append("IL_").Append(i.Offset.ToString("x4")).Append(": ").Append(i.Op.Name);
            switch (i.Op.Operand)
            {
                case OperandKind.None: break;
                case OperandKind.R4: case OperandKind.R8: sb.Append(' ').Append(i.Real.ToString("R", CultureInfo.InvariantCulture)); break;
                case OperandKind.BrS: case OperandKind.Br: sb.Append(" IL_").Append(i.Targets[0].ToString("x4")); break;
                case OperandKind.Switch:
                    sb.Append(" (");
                    for (int k = 0; k < i.Targets.Length; k++) { if (k > 0) sb.Append(", "); sb.Append("IL_").Append(i.Targets[k].ToString("x4")); }
                    sb.Append(')');
                    break;
                case OperandKind.Token:
                    sb.Append(' ');
                    try { sb.Append(DescribeToken(i, m, ctx)); }
                    catch { sb.Append("0x").Append(i.Token.ToString("X8")); }
                    break;
                default: sb.Append(' ').Append(i.Int.ToString(CultureInfo.InvariantCulture)); break;
            }
            return sb.ToString();
        }

        static string DescribeToken(ILInstruction i, Model m, GenericContext ctx)
        {
            int table = (int)(i.Token >> 24);
            if (table == 0x70) return Lit.Str(m.MD.GetUserString(i.Token & 0xFFFFFF));
            if (table == TableId.TypeDef || table == TableId.TypeRef || table == TableId.TypeSpec) return m.TypeFromToken(i.Token, ctx);
            if (table == TableId.StandAloneSig) return "sig 0x" + i.Token.ToString("X8");
            var r = m.ResolveMember(i.Token, ctx, null);
            if (r.IsField) return r.FType.Name + " " + r.DeclType + "::" + r.Name;
            var ps = new List<string>();
            foreach (var p in r.MSig.Params) ps.Add(p.Name);
            return r.MSig.Return.Name + " " + r.DeclType + "::" + r.Name + "(" + string.Join(", ", ps.ToArray()) + ")";
        }
    }
}
