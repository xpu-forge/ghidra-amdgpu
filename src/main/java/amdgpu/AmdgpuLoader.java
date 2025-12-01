package amdgpu;

import java.io.IOException;
import java.io.InputStream;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractLibrarySupportLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra Loader for AMD GPU code object ELF files.
 *
 * AMD GPU binaries use ELF format with machine type EM_AMDGPU (224/0xE0).
 * Uses section-based loading to handle code objects where kernel code is in
 * .text sections and kernel metadata is in .note sections.
 */
public class AmdgpuLoader extends AbstractLibrarySupportLoader {

    public static final String LOADER_NAME = "AMD GPU Code Object";
    public static final int EM_AMDGPU = 224;

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public int getTierPriority() {
        return 40; // Higher priority than ElfLoader (50) for AMD GPU files
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        try {
            BinaryReader reader = new BinaryReader(provider, true);
            if (provider.length() < 16) return loadSpecs;

            // Check for ELF with EM_AMDGPU
            byte[] magic = reader.readByteArray(0, 4);
            if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                int machineType = reader.readUnsignedShort(18);
                if (machineType == EM_AMDGPU) {
                    int elfClass = reader.readUnsignedByte(4);
                    int flags = (elfClass == 2) ? reader.readInt(48) : reader.readInt(36);
                    String variant = getGfxVariant(flags);
                    loadSpecs.add(new LoadSpec(this, 0,
                        new LanguageCompilerSpecPair("AMDGPU:LE:64:" + variant, "amdhsa"), true));
                }
            }
        } catch (Exception e) {
            // Not a valid AMD GPU code object
        }
        return loadSpecs;
    }

    @Override
    protected void load(Program program, Loader.ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();
        Memory memory = program.getMemory();
        BinaryReader reader = new BinaryReader(provider, true);

        try {
            int elfClass = reader.readUnsignedByte(4);
            boolean is64 = (elfClass == 2);

            long shoff;
            int shentsize, shnum, shstrndx;
            if (is64) {
                shoff = reader.readLong(40);
                shentsize = reader.readUnsignedShort(58);
                shnum = reader.readUnsignedShort(60);
                shstrndx = reader.readUnsignedShort(62);
            } else {
                shoff = reader.readInt(32) & 0xFFFFFFFFL;
                shentsize = reader.readUnsignedShort(46);
                shnum = reader.readUnsignedShort(48);
                shstrndx = reader.readUnsignedShort(50);
            }

            if (shoff == 0 || shnum == 0) {
                log.appendMsg("No section headers found in code object");
                return;
            }

            // Read section name string table
            long strTabOff, strTabSize;
            if (is64) {
                strTabOff = reader.readLong(shoff + (long) shstrndx * shentsize + 24);
                strTabSize = reader.readLong(shoff + (long) shstrndx * shentsize + 32);
            } else {
                strTabOff = reader.readInt((int)(shoff + shstrndx * shentsize + 16)) & 0xFFFFFFFFL;
                strTabSize = reader.readInt((int)(shoff + shstrndx * shentsize + 20)) & 0xFFFFFFFFL;
            }
            byte[] strTab = reader.readByteArray(strTabOff, (int) strTabSize);

            AddressSpace globalSpace = program.getAddressFactory().getDefaultAddressSpace();
            AddressSpace ldsSpace = program.getAddressFactory().getAddressSpace("lds");
            long textFallbackAddr = 0;

            for (int i = 0; i < shnum; i++) {
                long shEntryOff = shoff + (long) i * shentsize;
                int nameIdx, shType;
                long shFlags, shAddr, shFileOff, shSize;

                if (is64) {
                    nameIdx = reader.readInt(shEntryOff);
                    shType = reader.readInt(shEntryOff + 4);
                    shFlags = reader.readLong(shEntryOff + 8);
                    shAddr = reader.readLong(shEntryOff + 16);
                    shFileOff = reader.readLong(shEntryOff + 24);
                    shSize = reader.readLong(shEntryOff + 32);
                } else {
                    nameIdx = reader.readInt((int) shEntryOff);
                    shType = reader.readInt((int) shEntryOff + 4);
                    shFlags = reader.readInt((int) shEntryOff + 8) & 0xFFFFFFFFL;
                    shAddr = reader.readInt((int) shEntryOff + 12) & 0xFFFFFFFFL;
                    shFileOff = reader.readInt((int) shEntryOff + 16) & 0xFFFFFFFFL;
                    shSize = reader.readInt((int) shEntryOff + 20) & 0xFFFFFFFFL;
                }

                String name = readString(strTab, nameIdx);
                if (shSize == 0 || shType == 0) continue;

                if (name.startsWith(".text")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    // Use the section's actual virtual address from the ELF header
                    // AMD GPU code objects have real VAs (e.g., 0x1A00 for kernels)
                    long loadAddr = (shAddr != 0) ? shAddr : textFallbackAddr;
                    Address addr = globalSpace.getAddress(loadAddr);
                    InputStream is = new java.io.ByteArrayInputStream(data);
                    MemoryBlock block = memory.createInitializedBlock(
                        name, addr, is, data.length, monitor, false);
                    block.setRead(true);
                    block.setWrite(false);
                    block.setExecute(true);

                    // Create entry point at section start for auto-analysis.
                    program.getSymbolTable().addExternalEntryPoint(addr);
                    if (name.length() > 6) {
                        String kernelName = name.substring(6);
                        program.getSymbolTable().createLabel(addr, kernelName, SourceType.IMPORTED);
                    }

                    textFallbackAddr = loadAddr + shSize;
                    textFallbackAddr = (textFallbackAddr + 0xFF) & ~0xFFL;
                    log.appendMsg("Loaded: " + name + " (" + shSize + " bytes) at " + addr);

                } else if (name.equals(".note") || name.startsWith(".note.")) {
                    // Load .note sections for kernel metadata (MessagePack encoded)
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, globalSpace.getAddress(0), is, data.length, monitor, true);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }
                } else if (name.equals(".rodata") || name.startsWith(".rodata.")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        Address addr = globalSpace.getAddress(0x10000000L + textFallbackAddr);
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, addr, is, data.length, monitor, false);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }
                }
            }
            // Parse symbol table to find all kernel entry points.
            // Multi-kernel code objects have STT_FUNC symbols for each kernel.
            for (int i = 0; i < shnum; i++) {
                long shEntryOff = shoff + (long) i * shentsize;
                int shType = is64 ? reader.readInt(shEntryOff + 4) : reader.readInt((int) shEntryOff + 4);

                // SHT_SYMTAB=2, SHT_DYNSYM=11
                if (shType != 2 && shType != 11) continue;

                long symOff, symSize;
                int symEntSize;
                if (is64) {
                    symOff = reader.readLong(shEntryOff + 24);
                    symSize = reader.readLong(shEntryOff + 32);
                    symEntSize = 24; // sizeof(Elf64_Sym)
                } else {
                    symOff = reader.readInt((int) shEntryOff + 16) & 0xFFFFFFFFL;
                    symSize = reader.readInt((int) shEntryOff + 20) & 0xFFFFFFFFL;
                    symEntSize = 16;
                }

                // Get the linked string table
                int symLink = is64 ? reader.readInt(shEntryOff + 40) : reader.readInt((int) shEntryOff + 24);
                long symStrOff = 0, symStrSize = 0;
                if (symLink > 0 && symLink < shnum) {
                    long linkOff = shoff + (long) symLink * shentsize;
                    symStrOff = is64 ? reader.readLong(linkOff + 24) : (reader.readInt((int) linkOff + 16) & 0xFFFFFFFFL);
                    symStrSize = is64 ? reader.readLong(linkOff + 32) : (reader.readInt((int) linkOff + 20) & 0xFFFFFFFFL);
                }
                byte[] symStrTab = (symStrSize > 0) ? reader.readByteArray(symStrOff, (int) symStrSize) : new byte[0];

                int numSyms = (int) (symSize / symEntSize);
                for (int si = 0; si < numSyms; si++) {
                    long soff = symOff + (long) si * symEntSize;
                    int stName;
                    long stValue, stSize;
                    int stInfo;

                    if (is64) {
                        stName = reader.readInt(soff);
                        stInfo = reader.readUnsignedByte(soff + 4);
                        stValue = reader.readLong(soff + 8);
                        stSize = reader.readLong(soff + 16);
                    } else {
                        stName = reader.readInt((int) soff);
                        stValue = reader.readInt((int) soff + 4) & 0xFFFFFFFFL;
                        stSize = reader.readInt((int) soff + 8) & 0xFFFFFFFFL;
                        stInfo = reader.readUnsignedByte((int) soff + 12);
                    }

                    int stType = stInfo & 0xF;
                    if (stType != 2) continue; // STT_FUNC = 2

                    String symName = readString(symStrTab, stName);
                    if (symName.isEmpty() || stValue == 0) continue;

                    Address funcAddr = globalSpace.getAddress(stValue);
                    if (!memory.contains(funcAddr)) continue;

                    try {
                        program.getSymbolTable().createLabel(funcAddr, symName, SourceType.IMPORTED);
                        program.getSymbolTable().addExternalEntryPoint(funcAddr);

                        // Find S_ENDPGM (0xBFB00000) within the function to trim
                        // the function body. Don't include S_CODE_END padding.
                        long codeEnd = stSize;
                        try {
                            int readLen = (int) Math.min(stSize, 4096);
                            byte[] funcBytes = new byte[readLen];
                            memory.getBytes(funcAddr, funcBytes);
                            for (int scan = 0; scan + 3 < funcBytes.length; scan += 4) {
                                int w = (funcBytes[scan] & 0xFF) | ((funcBytes[scan+1] & 0xFF) << 8) |
                                        ((funcBytes[scan+2] & 0xFF) << 16) | ((funcBytes[scan+3] & 0xFF) << 24);
                                if (w == 0xBFB00000) { // S_ENDPGM
                                    codeEnd = scan + 4;
                                    break;
                                }
                            }
                        } catch (Exception ignore) { }

                        program.getFunctionManager().createFunction(
                            symName, funcAddr,
                            new AddressSet(funcAddr, funcAddr.add(codeEnd > 0 ? codeEnd - 1 : 0)),
                            SourceType.IMPORTED);

                        log.appendMsg("Kernel: " + symName + " at " + funcAddr +
                            " (" + codeEnd + "/" + stSize + " bytes)");
                    } catch (Exception e) {
                        // May already exist from .text section handling
                    }
                }
            }
        } catch (Exception e) {
            throw new IOException("Failed to load AMD GPU code object: " + e.getMessage(), e);
        }
    }

    /**
     * Map ELF flags to GPU target variant.
     * The EF_AMDGPU_MACH field in e_flags encodes the GPU architecture.
     */
    static String getGfxVariant(int flags) {
        int mach = flags & 0xFF;

        // --- Specific mach codes that overlap with other ranges ---
        // These must be checked first to avoid misclassification.

        // GFX7 outlier: gfx705=0x3B (overlaps GFX10 range 0x33-0x39)
        if (mach == 0x3B) return "gfx700";
        // GFX8 outlier: gfx805=0x3C (overlaps old GFX9 mapping)
        if (mach == 0x3C) return "gfx803";
        // GFX10 outliers in the GFX11 range:
        //   gfx1013=0x42, gfx1036=0x45
        if (mach == 0x42 || mach == 0x45) return "gfx1030";
        // GFX10 outlier: gfx1034=0x3E, gfx1035=0x3D
        if (mach == 0x3D || mach == 0x3E) return "gfx1030";

        // --- GFX7 (Sea Islands): gfx700-gfx704 = 0x22-0x26 ---
        if (mach >= 0x22 && mach <= 0x26) return "gfx700";

        // --- GFX8 (Polaris/Fiji): gfx801=0x28, gfx802=0x29, gfx803=0x2A, gfx810=0x2B ---
        if (mach >= 0x28 && mach <= 0x2B) return "gfx803";

        // --- GFX9 (Vega/CDNA/CDNA2): gfx900-gfx90c = 0x2C-0x32, gfx90a=0x3F ---
        if (mach >= 0x2C && mach <= 0x32) return "gfx900";
        if (mach == 0x3F) return "gfx900";

        // --- CDNA3: gfx940=0x40, gfx941=0x4B, gfx942=0x4C ---
        if (mach == 0x40 || mach == 0x4B || mach == 0x4C) return "gfx942";

        // --- GFX10 (RDNA 1/2): gfx1010-gfx1012 = 0x33-0x35,
        //     gfx1030-gfx1033 = 0x36-0x39 ---
        if (mach >= 0x33 && mach <= 0x39) return "gfx1030";

        // --- GFX11 (RDNA 3): gfx1100=0x41, gfx1103=0x44, gfx1101=0x46, gfx1102=0x47 ---
        if (mach == 0x41 || mach == 0x44 || mach == 0x46 || mach == 0x47) return "gfx1100";

        // Default to gfx1100
        return "gfx1100";
    }

    private String readString(byte[] data, int offset) {
        if (offset < 0 || offset >= data.length) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < data.length && data[i] != 0; i++) {
            sb.append((char) data[i]);
        }
        return sb.toString();
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
                                          DomainObject domainObject, boolean isLoadIntoProgram,
                                          boolean isAddToProgram) {
        return new ArrayList<>();
    }

    @Override
    public String validateOptions(ByteProvider provider, LoadSpec loadSpec,
                                 List<Option> options, Program program) {
        return null;
    }
}
