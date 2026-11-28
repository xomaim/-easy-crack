// ECMA-335 metadata reader: streams (#~, #Strings, #US, #Blob, #GUID) and all standard tables.
using System;
using System.Collections.Generic;
using System.Text;

namespace NetDecompiler
{
    public static class TableId
    {
        public const int Module = 0, TypeRef = 1, TypeDef = 2, FieldPtr = 3, Field = 4, MethodPtr = 5, MethodDef = 6,
            ParamPtr = 7, Param = 8, InterfaceImpl = 9, MemberRef = 10, Constant = 11, CustomAttribute = 12,
            FieldMarshal = 13, DeclSecurity = 14, ClassLayout = 15, FieldLayout = 16, StandAloneSig = 17,
            EventMap = 18, EventPtr = 19, Event = 20, PropertyMap = 21, PropertyPtr = 22, Property = 23,
            MethodSemantics = 24, MethodImpl = 25, ModuleRef = 26, TypeSpec = 27, ImplMap = 28, FieldRVA = 29,
            EncLog = 30, EncMap = 31, Assembly = 32, AssemblyProcessor = 33, AssemblyOS = 34, AssemblyRef = 35,
            AssemblyRefProcessor = 36, AssemblyRefOS = 37, File = 38, ExportedType = 39, ManifestResource = 40,
            NestedClass = 41, GenericParam = 42, MethodSpec = 43, GenericParamConstraint = 44;
    }

    public static class CodedIndex
    {
        public const int TypeDefOrRef = 0, HasConstant = 1, HasCustomAttribute = 2, HasFieldMarshal = 3,
            HasDeclSecurity = 4, MemberRefParent = 5, HasSemantics = 6, MethodDefOrRef = 7, MemberForwarded = 8,
            Implementation = 9, CustomAttributeType = 10, ResolutionScope = 11, TypeOrMethodDef = 12;
    }

    public sealed class MetadataReader
    {
        public readonly PEFile PE;
        readonly byte[] d;
        public string VersionString = "";
        int stringsOff = -1, stringsSize, usOff = -1, usSize, blobOff = -1, blobSize, tablesOff = -1;
        public bool UncompressedTables;
        public readonly int[] RowCounts = new int[64];
        readonly uint[][][] rows = new uint[64][][];
        int stringIdx = 2, guidIdx = 2, blobIdx = 2;
        readonly Dictionary<uint, string> stringCache = new Dictionary<uint, string>();

        const int C_U16 = -1, C_U32 = -2, C_STR = -3, C_GUID = -4, C_BLOB = -5;
        static int Tb(int t) { return 1000 + t; }
        static int Cd(int k) { return 2000 + k; }

        static readonly int[][] Coded = new int[][]
        {
            new int[] { 2, 1, 27 },
            new int[] { 4, 8, 23 },
            new int[] { 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43 },
            new int[] { 4, 8 },
            new int[] { 2, 6, 32 },
            new int[] { 2, 1, 26, 6, 27 },
            new int[] { 20, 23 },
            new int[] { 6, 10 },
            new int[] { 4, 6 },
            new int[] { 38, 35, 39 },
            new int[] { -1, -1, 6, 10, -1 },
            new int[] { 0, 26, 35, 1 },
            new int[] { 2, 6 },
        };

        static readonly int[][] Schema = new int[45][];

        static MetadataReader()
        {
            Schema[0] = new int[] { C_U16, C_STR, C_GUID, C_GUID, C_GUID };
            Schema[1] = new int[] { Cd(11), C_STR, C_STR };
            Schema[2] = new int[] { C_U32, C_STR, C_STR, Cd(0), Tb(4), Tb(6) };
            Schema[3] = new int[] { Tb(4) };
            Schema[4] = new int[] { C_U16, C_STR, C_BLOB };
            Schema[5] = new int[] { Tb(6) };
            Schema[6] = new int[] { C_U32, C_U16, C_U16, C_STR, C_BLOB, Tb(8) };
            Schema[7] = new int[] { Tb(8) };
            Schema[8] = new int[] { C_U16, C_U16, C_STR };
            Schema[9] = new int[] { Tb(2), Cd(0) };
            Schema[10] = new int[] { Cd(5), C_STR, C_BLOB };
            Schema[11] = new int[] { C_U16, Cd(1), C_BLOB };
            Schema[12] = new int[] { Cd(2), Cd(10), C_BLOB };
            Schema[13] = new int[] { Cd(3), C_BLOB };
            Schema[14] = new int[] { C_U16, Cd(4), C_BLOB };
            Schema[15] = new int[] { C_U16, C_U32, Tb(2) };
            Schema[16] = new int[] { C_U32, Tb(4) };
            Schema[17] = new int[] { C_BLOB };
            Schema[18] = new int[] { Tb(2), Tb(20) };
            Schema[19] = new int[] { Tb(20) };
            Schema[20] = new int[] { C_U16, C_STR, Cd(0) };
            Schema[21] = new int[] { Tb(2), Tb(23) };
            Schema[22] = new int[] { Tb(23) };
            Schema[23] = new int[] { C_U16, C_STR, C_BLOB };
            Schema[24] = new int[] { C_U16, Tb(6), Cd(6) };
            Schema[25] = new int[] { Tb(2), Cd(7), Cd(7) };
            Schema[26] = new int[] { C_STR };
            Schema[27] = new int[] { C_BLOB };
            Schema[28] = new int[] { C_U16, Cd(8), C_STR, Tb(26) };
            Schema[29] = new int[] { C_U32, Tb(4) };
            Schema[30] = new int[] { C_U32, C_U32 };
            Schema[31] = new int[] { C_U32 };
            Schema[32] = new int[] { C_U32, C_U16, C_U16, C_U16, C_U16, C_U32, C_BLOB, C_STR, C_STR };
            Schema[33] = new int[] { C_U32 };
            Schema[34] = new int[] { C_U32, C_U32, C_U32 };
            Schema[35] = new int[] { C_U16, C_U16, C_U16, C_U16, C_U32, C_BLOB, C_STR, C_STR, C_BLOB };
            Schema[36] = new int[] { C_U32, Tb(35) };
            Schema[37] = new int[] { C_U32, C_U32, C_U32, Tb(35) };
            Schema[38] = new int[] { C_U32, C_STR, C_BLOB };
            Schema[39] = new int[] { C_U32, C_U32, C_STR, C_STR, Cd(9) };
            Schema[40] = new int[] { C_U32, C_U32, C_STR, Cd(9) };
            Schema[41] = new int[] { Tb(2), Tb(2) };
            Schema[42] = new int[] { C_U16, C_U16, Cd(12), C_STR };
            Schema[43] = new int[] { Cd(7), C_BLOB };
            Schema[44] = new int[] { Tb(42), Cd(0) };
        }

        public MetadataReader(PEFile pe)
        {
            PE = pe;
            d = pe.Data;
            int root = pe.RvaToOffset(pe.MetadataRva);
            if (pe.U32(root) != 0x424A5342)
                throw new DecompilerException("Metadata root signature 'BSJB' not found - the CLR header points at invalid metadata.");
            int verLen = (int)pe.U32(root + 12);
            pe.Check(root + 16, verLen);
            VersionString = Encoding.ASCII.GetString(d, root + 16, verLen).TrimEnd('\0');
            int p = root + 16 + verLen;
            int streamCount = pe.U16(p + 2);
            p += 4;
            for (int i = 0; i < streamCount; i++)
            {
                int off = (int)pe.U32(p);
                int size = (int)pe.U32(p + 4);
                p += 8;
                int start = p;
                while (p < d.Length && d[p] != 0) p++;
                string name = Encoding.ASCII.GetString(d, start, p - start);
                p++;
                p = root + ((p - root + 3) & ~3);
                int abs = root + off;
                switch (name)
                {
                    case "#~": tablesOff = abs; break;
                    case "#-": tablesOff = abs; UncompressedTables = true; break;
                    case "#Strings": stringsOff = abs; stringsSize = size; break;
                    case "#US": usOff = abs; usSize = size; break;
                    case "#Blob": blobOff = abs; blobSize = size; break;
                }
            }
            if (tablesOff < 0) throw new DecompilerException("Metadata has no #~ table stream.");
            ReadTables();
        }

        static int TagBits(int n) { int b = 0; while ((1 << b) < n) b++; return b; }

        int ColSize(int c)
        {
            if (c == C_U16) return 2;
            if (c == C_U32) return 4;
            if (c == C_STR) return stringIdx;
            if (c == C_GUID) return guidIdx;
            if (c == C_BLOB) return blobIdx;
            if (c >= 2000)
            {
                int[] t = Coded[c - 2000];
                int bits = TagBits(t.Length);
                int max = 0;
                foreach (int tt in t) if (tt >= 0 && RowCounts[tt] > max) max = RowCounts[tt];
                return max < (1 << (16 - bits)) ? 2 : 4;
            }
            return RowCounts[c - 1000] < 65536 ? 2 : 4;
        }

        void ReadTables()
        {
            int t = tablesOff;
            byte heapSizes = d[t + 6];
            if ((heapSizes & 1) != 0) stringIdx = 4;
            if ((heapSizes & 2) != 0) guidIdx = 4;
            if ((heapSizes & 4) != 0) blobIdx = 4;
            ulong valid = PE.U32(t + 8) | ((ulong)PE.U32(t + 12) << 32);
            int p = t + 24;
            for (int i = 0; i < 64; i++)
            {
                if ((valid & (1UL << i)) != 0) { RowCounts[i] = (int)PE.U32(p); p += 4; }
            }
            if ((heapSizes & 0x40) != 0) p += 4;

            for (int i = 0; i < 64; i++)
            {
                if (RowCounts[i] == 0) continue;
                if (i >= Schema.Length || Schema[i] == null)
                    throw new DecompilerException("Unknown metadata table 0x" + i.ToString("X2") + " - the file may be obfuscated or use an unsupported metadata format.");
                int[] sch = Schema[i];
                int[] sizes = new int[sch.Length];
                for (int c = 0; c < sch.Length; c++) sizes[c] = ColSize(sch[c]);
                var tab = new uint[RowCounts[i]][];
                for (int r = 0; r < tab.Length; r++)
                {
                    var row = new uint[sch.Length];
                    for (int c = 0; c < sch.Length; c++)
                    {
                        row[c] = sizes[c] == 2 ? PE.U16(p) : PE.U32(p);
                        p += sizes[c];
                    }
                    tab[r] = row;
                }
                rows[i] = tab;
            }
        }

        public uint Get(int table, int row, int col)
        {
            if (row < 1 || row > RowCounts[table])
                throw new DecompilerException("Metadata row " + row + " out of range for table 0x" + table.ToString("X2"));
            return rows[table][row - 1][col];
        }

        public void DecodeCoded(int kind, uint value, out int table, out int row)
        {
            int[] t = Coded[kind];
            int bits = TagBits(t.Length);
            int tag = (int)(value & ((1u << bits) - 1));
            row = (int)(value >> bits);
            table = tag < t.Length ? t[tag] : -1;
        }

        public string GetString(uint idx)
        {
            if (idx == 0 || stringsOff < 0) return "";
            string s;
            if (stringCache.TryGetValue(idx, out s)) return s;
            if (idx >= stringsSize) throw new DecompilerException("#Strings index out of range: " + idx);
            int start = stringsOff + (int)idx;
            int e = start;
            while (e < d.Length && d[e] != 0) e++;
            s = Encoding.UTF8.GetString(d, start, e - start);
            stringCache[idx] = s;
            return s;
        }

        public byte[] GetBlob(uint idx)
        {
            if (blobOff < 0 || idx >= blobSize) return new byte[0];
            int p = blobOff + (int)idx;
            int len = (int)ReadCompressedUInt(d, ref p);
            PE.Check(p, len);
            var b = new byte[len];
            Buffer.BlockCopy(d, p, b, 0, len);
            return b;
        }

        public string GetUserString(uint idx)
        {
            if (usOff < 0 || idx >= usSize) return "<invalid string token>";
            int p = usOff + (int)idx;
            int len = (int)ReadCompressedUInt(d, ref p);
            if (len <= 1) return "";
            PE.Check(p, len);
            return Encoding.Unicode.GetString(d, p, (len - 1) & ~1);
        }

        public static uint ReadCompressedUInt(byte[] b, ref int p)
        {
            if (p >= b.Length) throw new DecompilerException("Signature ended unexpectedly.");
            byte b0 = b[p];
            if ((b0 & 0x80) == 0) { p += 1; return b0; }
            if ((b0 & 0xC0) == 0x80)
            {
                if (p + 1 >= b.Length) throw new DecompilerException("Signature ended unexpectedly.");
                uint v = (uint)(((b0 & 0x3F) << 8) | b[p + 1]); p += 2; return v;
            }
            if ((b0 & 0xE0) == 0xC0)
            {
                if (p + 3 >= b.Length) throw new DecompilerException("Signature ended unexpectedly.");
                uint v = (uint)(((b0 & 0x1F) << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]); p += 4; return v;
            }
            throw new DecompilerException("Invalid compressed integer in signature.");
        }

        public static int ReadCompressedInt(byte[] b, ref int p)
        {
            int start = p;
            uint u = ReadCompressedUInt(b, ref p);
            int width = p - start;
            bool neg = (u & 1) != 0;
            u >>= 1;
            if (!neg) return (int)u;
            if (width == 1) return (int)(u | 0xFFFFFFC0);
            if (width == 2) return (int)(u | 0xFFFFE000);
            return (int)(u | 0xF0000000);
        }

        // Ptr tables only appear in unoptimized (edit-and-continue) metadata.
        int Indirect(int ptrTable, int i) { return RowCounts[ptrTable] > 0 ? (int)Get(ptrTable, i, 0) : i; }
        public int FieldAt(int i) { return Indirect(TableId.FieldPtr, i); }
        public int MethodAt(int i) { return Indirect(TableId.MethodPtr, i); }
        public int ParamAt(int i) { return Indirect(TableId.ParamPtr, i); }
        public int EventAt(int i) { return Indirect(TableId.EventPtr, i); }
        public int PropertyAt(int i) { return Indirect(TableId.PropertyPtr, i); }

        /// <summary>Exclusive end of a "list" column run (e.g. TypeDef.FieldList).</summary>
        public int ListEnd(int table, int row, int col, int ptrTable, int targetTable)
        {
            if (row < RowCounts[table]) return (int)Get(table, row + 1, col);
            int count = RowCounts[ptrTable] > 0 ? RowCounts[ptrTable] : RowCounts[targetTable];
            return count + 1;
        }
    }
}
