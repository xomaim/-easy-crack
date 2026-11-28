// PE (Portable Executable) parser. Reads the file as raw bytes only - the target is never loaded or executed.
using System;
using System.Collections.Generic;
using System.Text;

namespace NetDecompiler
{
    public class DecompilerException : Exception
    {
        public DecompilerException(string message) : base(message) { }
    }

    public sealed class SectionHeader
    {
        public string Name;
        public uint VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData;
    }

    public sealed class PEFile
    {
        public readonly byte[] Data;
        public bool Is64;
        public ushort Machine;
        public ushort Characteristics;
        public readonly List<SectionHeader> Sections = new List<SectionHeader>();
        public uint CliHeaderRva, CliHeaderSize;
        public ushort RuntimeMajor, RuntimeMinor;
        public uint MetadataRva, MetadataSize;
        public uint CliFlags;
        public uint EntryPointToken;

        public bool IsManaged { get { return CliHeaderRva != 0; } }
        public bool IsILOnly { get { return (CliFlags & 0x1) != 0; } }
        public bool IsDll { get { return (Characteristics & 0x2000) != 0; } }

        public PEFile(byte[] data)
        {
            Data = data;
            Parse();
        }

        public void Check(int offset, int count)
        {
            if (offset < 0 || count < 0 || (long)offset + count > Data.Length)
                throw new DecompilerException("Attempted to read past the end of the file at offset 0x" + offset.ToString("X") + ". The file is truncated or corrupt.");
        }

        public ushort U16(int o) { Check(o, 2); return (ushort)(Data[o] | (Data[o + 1] << 8)); }
        public uint U32(int o) { Check(o, 4); return (uint)(Data[o] | (Data[o + 1] << 8) | (Data[o + 2] << 16) | (Data[o + 3] << 24)); }

        void Parse()
        {
            if (Data.Length < 0x40 || Data[0] != (byte)'M' || Data[1] != (byte)'Z')
                throw new DecompilerException("Not a Windows executable: the 'MZ' DOS signature is missing.");
            int pe = (int)U32(0x3C);
            if (U32(pe) != 0x00004550)
                throw new DecompilerException("Not a PE file: the 'PE\\0\\0' signature is missing.");
            int coff = pe + 4;
            Machine = U16(coff);
            int sectionCount = U16(coff + 2);
            int optSize = U16(coff + 16);
            Characteristics = U16(coff + 18);
            int opt = coff + 20;
            ushort magic = U16(opt);
            if (magic == 0x10B) Is64 = false;
            else if (magic == 0x20B) Is64 = true;
            else throw new DecompilerException("Unknown optional-header magic 0x" + magic.ToString("X"));

            uint dirCount = U32(opt + (Is64 ? 108 : 92));
            int dirs = opt + (Is64 ? 112 : 96);

            int sec = opt + optSize;
            for (int i = 0; i < sectionCount; i++)
            {
                int b = sec + i * 40;
                Check(b, 40);
                var s = new SectionHeader();
                s.Name = Encoding.ASCII.GetString(Data, b, 8).TrimEnd('\0');
                s.VirtualSize = U32(b + 8);
                s.VirtualAddress = U32(b + 12);
                s.SizeOfRawData = U32(b + 16);
                s.PointerToRawData = U32(b + 20);
                Sections.Add(s);
            }

            // Data directory 14 = CLR runtime header (a.k.a. COM descriptor). Present only in .NET assemblies.
            if (dirCount > 14)
            {
                CliHeaderRva = U32(dirs + 14 * 8);
                CliHeaderSize = U32(dirs + 14 * 8 + 4);
            }
            if (!IsManaged) return;

            int cli = RvaToOffset(CliHeaderRva);
            RuntimeMajor = U16(cli + 4);
            RuntimeMinor = U16(cli + 6);
            MetadataRva = U32(cli + 8);
            MetadataSize = U32(cli + 12);
            CliFlags = U32(cli + 16);
            EntryPointToken = U32(cli + 20);
        }

        public int RvaToOffset(uint rva)
        {
            foreach (var s in Sections)
            {
                uint size = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
                    return (int)(rva - s.VirtualAddress + s.PointerToRawData);
            }
            throw new DecompilerException("RVA 0x" + rva.ToString("X") + " does not fall inside any PE section.");
        }

        public string MachineName
        {
            get
            {
                switch (Machine)
                {
                    case 0x14C: return "x86";
                    case 0x8664: return "x64";
                    case 0xAA64: return "ARM64";
                    case 0x1C4: return "ARM";
                    default: return "0x" + Machine.ToString("X4");
                }
            }
        }
    }
}
