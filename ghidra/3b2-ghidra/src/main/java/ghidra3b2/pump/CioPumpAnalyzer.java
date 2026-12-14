/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright 2026 Howard M. Harte
 *
 * Ghidra analyzer for AT&T 3B2 CIO feature-card 80186 pump firmware images
 * imported via CioPumpLoader.
 *
 * Responsibilities:
 *   - Labels CIO bus interface MMIO registers (0xC0080-0xC008F / I/O 0x480-0x48F).
 *   - Labels CM195W NCR 5385E/5386 SCSI controller registers (0xC0001..0xC001F,
 *     odd bytes) and CM195W card tables (0x1E000 device table, 0x1FE00 diag table).
 *   - Labels Intel 80186 Peripheral Control Block (PCB) registers at 0xFF000-0xFF0FF.
 *   - Labels well-known DPDRAM host addresses (0x80000 sysgen pointer, 0x80004 card ID
 *     echo, 0x837EC/0x837F4 firmware express CQE/RQE, 0x8F000 diag result block).
 *   - Labels 80186 IVT CIO interrupt vectors (INT0 type 12, INT1 type 13, timers, DMA)
 *     and seeds functions at the .start FCF entry point and any populated IVT vectors.
 *   - Annotates IN/OUT instructions referencing CIO I/O ports 0x480-0x48F.
 */
package ghidra3b2.pump;

import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class CioPumpAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "AT&T 3B2 CIO Pump Firmware Analyzer";
    private static final String DESCRIPTION =
        "Labels CIO bus interface registers, CM195W NCR 5385/5386 SCSI MMIO, "
            + "80186 PCB registers, DPDRAM host queue/sysgen addresses, and "
            + "seeds entry points for 3B2 CIO 80186 pump firmware.";

    private static final Map<Integer, String> CIO_IO_PORTS = Map.ofEntries(
        Map.entry(0x480, "CIO_ID_VEC (ID/Vector register)"),
        Map.entry(0x481, "CIO_INT_VEC (Interrupt vector byte)"),
        Map.entry(0x482, "CIO_PAGE_REG (7-bit DPDRAM page register A[23:17])"),
        Map.entry(0x484, "CIO_PCSR (Peripheral Control/Status Register)"),
        Map.entry(0x488, "CIO_PCSR_CLR_INT0 (Ack/clear INT0)"),
        Map.entry(0x489, "CIO_PCSR_CLR_INT1 (Ack/clear INT1)"),
        Map.entry(0x48A, "CIO_PCSR_CLR_BIT2"),
        Map.entry(0x48B, "CIO_PCSR_CLR_BIT3"),
        Map.entry(0x48C, "CIO_PCSR_BIT4"),
        Map.entry(0x48D, "CIO_PCSR_BIT5"),
        Map.entry(0x48E, "CIO_PCSR_CLR_BIT6"),
        Map.entry(0x48F, "CIO_PCSR_ASSERT_PINT (Assert host PINT)")
    );

    public CioPumpAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setPriority(AnalysisPriority.BLOCK_ANALYSIS.after());
        setDefaultEnablement(true);
    }

    @Override
    public boolean getDefaultEnablement(Program program) {
        return canAnalyze(program);
    }

    @Override
    public boolean canAnalyze(Program program) {
        if (CioPumpLoader.isPumpProgram(program)) {
            return true;
        }
        Options props = program.getOptions(Program.PROGRAM_INFO);
        return props.getString(CioPumpLoader.PROP_CARD_TYPE, null) != null;
    }

    @Override
    public void registerOptions(Options options, Program program) {
        // No user-configurable options.
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
            MessageLog log) throws CancelledException {
        if (!(program.getAddressFactory().getDefaultAddressSpace()
                instanceof SegmentedAddressSpace)) {
            return false;
        }
        SegmentedAddressSpace space =
            (SegmentedAddressSpace) program.getAddressFactory().getDefaultAddressSpace();
        Options props = program.getOptions(Program.PROGRAM_INFO);
        String cardType = props.getString(CioPumpLoader.PROP_CARD_TYPE, CioPumpLoader.CARD_GENERIC);

        labelCioBusRegisters(program, space);
        if (CioPumpLoader.CARD_SCSI1.equals(cardType)
                || CioPumpLoader.CARD_GENERIC.equals(cardType)) {
            labelNcr5385Registers(program, space);
        }
        if (CioPumpLoader.CARD_SCSI1.equals(cardType)
                || CioPumpLoader.CARD_SCSI2.equals(cardType)) {
            labelScsiCardTables(program, space);
        }
        labelI80186PcbRegisters(program, space);
        labelDpdramLocations(program, space);
        labelAndSeedIvt(program, space, monitor, log);
        seedPumpEntry(program, space, props, monitor, log);
        int annotated = annotateCioIoInstructions(program, monitor);

        log.appendMsg(String.format(
            "3B2 CIO Pump Analyzer: labeled MMIO/PCB/DPDRAM for %s; annotated %d CIO I/O instructions",
            cardType, annotated));
        return true;
    }

    private static void labelCioBusRegisters(Program program, SegmentedAddressSpace space) {
        int seg = CioPumpLoader.MMIO_SEG;
        labelReg(program, space.getAddress(seg, 0x80), "CIO_ID_VEC", ByteDataType.dataType,
            "CIO ID/Vector register (I/O 0x480)");
        labelReg(program, space.getAddress(seg, 0x81), "CIO_INT_VEC", ByteDataType.dataType,
            "CIO Interrupt Vector byte written at sysgen (I/O 0x481)");
        labelReg(program, space.getAddress(seg, 0x82), "CIO_PAGE_REG", ByteDataType.dataType,
            "7-bit DPDRAM page register mapping 0x80000 onto 3B2 bus A[23:17] (I/O 0x482)");
        labelReg(program, space.getAddress(seg, 0x84), "CIO_PCSR", ByteDataType.dataType,
            "CIO Peripheral Control/Status Register bits 7:0 (I/O 0x484)");
        labelReg(program, space.getAddress(seg, 0x88), "CIO_PCSR_CLR_INT0", ByteDataType.dataType,
            "Access clears PCSR bit 0 / acknowledges CIO INT0 (I/O 0x488)");
        labelReg(program, space.getAddress(seg, 0x89), "CIO_PCSR_CLR_INT1", ByteDataType.dataType,
            "Access clears PCSR bit 1 / acknowledges CIO INT1 (I/O 0x489)");
        labelReg(program, space.getAddress(seg, 0x8A), "CIO_PCSR_CLR_BIT2", ByteDataType.dataType,
            "Access clears PCSR bit 2 (I/O 0x48A)");
        labelReg(program, space.getAddress(seg, 0x8B), "CIO_PCSR_CLR_BIT3", ByteDataType.dataType,
            "Access clears PCSR bit 3 (I/O 0x48B)");
        labelReg(program, space.getAddress(seg, 0x8C), "CIO_PCSR_BIT4", ByteDataType.dataType,
            "PCSR bit 4 (I/O 0x48C)");
        labelReg(program, space.getAddress(seg, 0x8D), "CIO_PCSR_BIT5", ByteDataType.dataType,
            "PCSR bit 5 (I/O 0x48D)");
        labelReg(program, space.getAddress(seg, 0x8E), "CIO_PCSR_CLR_BIT6", ByteDataType.dataType,
            "PCSR bit 6 (I/O 0x48E)");
        labelReg(program, space.getAddress(seg, 0x8F), "CIO_PCSR_ASSERT_PINT", ByteDataType.dataType,
            "Write 0xFF when PCSR bit 7 == 1 to assert host PINT (I/O 0x48F)");
    }

    private static void labelNcr5385Registers(Program program, SegmentedAddressSpace space) {
        int seg = CioPumpLoader.MMIO_SEG;
        String[][] regs = {
            { "01", "NCR5385_DATA",         "NCR 5385/5386 reg 0: SCSI Data Register" },
            { "03", "NCR5385_CTRL",         "NCR 5385/5386 reg 1: Control Register" },
            { "05", "NCR5385_CMD",          "NCR 5385/5386 reg 2: Command Register" },
            { "07", "NCR5385_AUX_STATUS",   "NCR 5385/5386 reg 3: Auxiliary Status Register" },
            { "09", "NCR5385_DEST_ID",      "NCR 5385/5386 reg 4: Destination ID Register" },
            { "0B", "NCR5385_OWN_ID",       "NCR 5385/5386 reg 5: Own / Host Adapter SCSI ID" },
            { "0D", "NCR5385_INT_STATUS",   "NCR 5385/5386 reg 6: Interrupt Status Register" },
            { "0F", "NCR5385_SRC_ID",       "NCR 5385/5386 reg 7: Source ID Register" },
            { "11", "NCR5385_DIAG_STATUS",  "NCR 5385/5386 reg 8: Diagnostic Status Register" },
            { "13", "NCR5385_DIAG_CTRL",    "NCR 5385/5386 reg 9: Diagnostic Control Register" },
            { "15", "NCR5385_XFER_CNT_LO",  "NCR 5385/5386 reg 10: Transfer Counter Low" },
            { "17", "NCR5385_XFER_CNT_MID", "NCR 5385/5386 reg 11: Transfer Counter Mid" },
            { "19", "NCR5385_XFER_CNT_HI",  "NCR 5385/5386 reg 12: Transfer Counter High" },
            { "1B", "NCR5385_DMA_CTRL",     "NCR 5385/5386 reg 13: DMA Control / Mode" },
            { "1D", "NCR5385_SYNC_XFER",    "NCR 5385/5386 reg 14: Synchronous Transfer / Test" },
            { "1F", "NCR5385_FIFO_STATUS",  "NCR 5385/5386 reg 15: FIFO / Phase Status" }
        };
        for (String[] r : regs) {
            int off = Integer.parseInt(r[0], 16);
            labelReg(program, space.getAddress(seg, off), r[1], ByteDataType.dataType, r[2]);
        }
    }

    private static void labelScsiCardTables(Program program, SegmentedAddressSpace space) {
        labelOnly(program, space.getAddress(0x1E00, 0x0000), "CM195W_DEV_TABLE",
            "CM195W card device table buffer (0x1E000, express opcodes 0x42/0x43)");
        labelOnly(program, space.getAddress(0x1FE0, 0x0000), "CM195W_DIAG_TABLE",
            "CM195W ROM diagnostic configuration table (0x1FE00, sanity 0x500D500D)");
    }

    private static void labelI80186PcbRegisters(Program program, SegmentedAddressSpace space) {
        int seg = CioPumpLoader.PCB_SEG;
        Object[][] regs = {
            { 0x22, "PCB_EOI",     "80186 End of Interrupt" },
            { 0x24, "PCB_POLL",    "80186 Interrupt Poll" },
            { 0x26, "PCB_POLLSTS", "80186 Interrupt Poll Status" },
            { 0x28, "PCB_IMASK",   "80186 Interrupt Mask" },
            { 0x2A, "PCB_PRIMSK",  "80186 Priority Mask" },
            { 0x2C, "PCB_INSERV",  "80186 In-Service" },
            { 0x2E, "PCB_REQST",   "80186 Interrupt Request" },
            { 0x30, "PCB_INTSTS",  "80186 Interrupt Status" },
            { 0x32, "PCB_TCUCON",  "80186 Timer Control Unit Interrupt Control" },
            { 0x34, "PCB_DMA0CON", "80186 DMA 0 Interrupt Control" },
            { 0x36, "PCB_DMA1CON", "80186 DMA 1 Interrupt Control" },
            { 0x38, "PCB_I0CON",   "80186 INT0 Control (CIO Express / ID read)" },
            { 0x3A, "PCB_I1CON",   "80186 INT1 Control (CIO Attention / Sysgen)" },
            { 0x3C, "PCB_I2CON",   "80186 INT2 Control" },
            { 0x3E, "PCB_I3CON",   "80186 INT3 Control" },
            { 0x50, "PCB_T0CNT",   "80186 Timer 0 Count (CIO PFAIL sanity timer)" },
            { 0x52, "PCB_T0CMPA",  "80186 Timer 0 Maxcount Compare A" },
            { 0x54, "PCB_T0CMPB",  "80186 Timer 0 Maxcount Compare B" },
            { 0x56, "PCB_T0CON",   "80186 Timer 0 Mode/Control" },
            { 0x58, "PCB_T1CNT",   "80186 Timer 1 Count (CIO bus abort timer)" },
            { 0x5A, "PCB_T1CMPA",  "80186 Timer 1 Maxcount Compare A" },
            { 0x5C, "PCB_T1CMPB",  "80186 Timer 1 Maxcount Compare B" },
            { 0x5E, "PCB_T1CON",   "80186 Timer 1 Mode/Control" },
            { 0x60, "PCB_T2CNT",   "80186 Timer 2 Count" },
            { 0x62, "PCB_T2CMPA",  "80186 Timer 2 Maxcount Compare A" },
            { 0x66, "PCB_T2CON",   "80186 Timer 2 Mode/Control" },
            { 0xA0, "PCB_UMCS",    "80186 Upper Memory Chip Select" },
            { 0xA2, "PCB_LMCS",    "80186 Lower Memory Chip Select" },
            { 0xA4, "PCB_PACS",    "80186 Peripheral Chip Select Base" },
            { 0xA6, "PCB_MMCS",    "80186 Mid-Range Memory Chip Select Base" },
            { 0xA8, "PCB_MPCS",    "80186 MMCS and PCS Auxiliary" },
            { 0xC0, "PCB_D0SRCL",  "80186 DMA 0 Source Pointer Low" },
            { 0xC2, "PCB_D0SRCH",  "80186 DMA 0 Source Pointer High" },
            { 0xC4, "PCB_D0DSTL",  "80186 DMA 0 Destination Pointer Low" },
            { 0xC6, "PCB_D0DSTH",  "80186 DMA 0 Destination Pointer High" },
            { 0xC8, "PCB_D0TC",    "80186 DMA 0 Transfer Count" },
            { 0xCA, "PCB_D0CON",   "80186 DMA 0 Control" },
            { 0xD0, "PCB_D1SRCL",  "80186 DMA 1 Source Pointer Low" },
            { 0xD2, "PCB_D1SRCH",  "80186 DMA 1 Source Pointer High" },
            { 0xD4, "PCB_D1DSTL",  "80186 DMA 1 Destination Pointer Low" },
            { 0xD6, "PCB_D1DSTH",  "80186 DMA 1 Destination Pointer High" },
            { 0xD8, "PCB_D1TC",    "80186 DMA 1 Transfer Count" },
            { 0xDA, "PCB_D1CON",   "80186 DMA 1 Control" },
            { 0xFE, "PCB_RELREG",  "80186 PCB Relocation Register" }
        };
        for (Object[] r : regs) {
            int off = (Integer) r[0];
            labelReg(program, space.getAddress(seg, off), (String) r[1],
                WordDataType.dataType, (String) r[2]);
        }
    }

    private static void labelDpdramLocations(Program program, SegmentedAddressSpace space) {
        int seg = CioPumpLoader.DPDRAM_SEG;
        labelReg(program, space.getAddress(seg, 0x0000), "DPDRAM_SYSGEN_PTR",
            DWordDataType.dataType,
            "3B2 physical 0x02000000 (page 0): pointer to CIO sysgen data block");
        labelReg(program, space.getAddress(seg, 0x0004), "DPDRAM_CARD_ID_ECHO",
            DWordDataType.dataType,
            "3B2 physical 0x02000004 (page 0): 4-byte card ID echo written at bring-up");
        labelOnly(program, space.getAddress(seg, 0x37EC), "DPDRAM_FIRM_EXP_CQE",
            "3B2 physical 0x020037EC (page 0): System firmware express completion entry");
        labelOnly(program, space.getAddress(seg, 0x37F4), "DPDRAM_FIRM_EXP_RQE",
            "3B2 physical 0x020037F4 (page 0): System firmware express request entry");
        labelOnly(program, space.getAddress(seg, 0xF000), "DPDRAM_DIAG_RESULT",
            "3B2 physical 0x0200F000 (page 0): /dgn/SCSI diagnostic result block");
    }

    private static void labelAndSeedIvt(Program program, SegmentedAddressSpace space,
            TaskMonitor monitor, MessageLog log) throws CancelledException {
        Object[][] vectors = {
            { 8,  "IVT_TIMER0",   "isr_timer0",   "80186 Timer 0 (CIO PFAIL sanity)" },
            { 10, "IVT_DMA0",     "isr_dma0",     "80186 DMA Channel 0" },
            { 11, "IVT_DMA1",     "isr_dma1",     "80186 DMA Channel 1" },
            { 12, "IVT_CIO_INT0", "isr_cio_int0", "CIO INT0 (Express request / ID read)" },
            { 13, "IVT_CIO_INT1", "isr_cio_int1", "CIO INT1 (Attention / Sysgen)" },
            { 14, "IVT_INT2",     "isr_int2",     "80186 INT2 (Card peripheral)" },
            { 15, "IVT_INT3",     "isr_int3",     "80186 INT3 (Card peripheral)" },
            { 18, "IVT_TIMER1",   "isr_timer1",   "80186 Timer 1 (CIO bus abort)" },
            { 19, "IVT_TIMER2",   "isr_timer2",   "80186 Timer 2" }
        };

        Memory mem = program.getMemory();
        for (Object[] v : vectors) {
            monitor.checkCancelled();
            int type = (Integer) v[0];
            String ivtLabel = (String) v[1];
            String isrName = (String) v[2];
            String desc = (String) v[3];

            Address vecAddr = space.getAddress(0, type * 4);
            labelReg(program, vecAddr, ivtLabel, DWordDataType.dataType, desc);

            // If the IVT slot is initialized with a non-zero far pointer into card RAM, seed ISR.
            if (mem.contains(vecAddr) && mem.getBlock(vecAddr).isInitialized()) {
                try {
                    int ip = mem.getShort(vecAddr) & 0xFFFF;
                    int cs = mem.getShort(vecAddr.add(2)) & 0xFFFF;
                    long linear = ((long) cs << 4) + ip;
                    if (linear > 0 && linear < CioPumpLoader.CARD_RAM_SIZE) {
                        Address target = space.getAddress(cs, ip);
                        if (mem.contains(target) && mem.getBlock(target).isInitialized()) {
                            disassembleAndCreateFunction(program, target, isrName, monitor, log);
                        }
                    }
                }
                catch (Exception ignored) {
                }
            }
        }
    }

    private static void seedPumpEntry(Program program, SegmentedAddressSpace space,
            Options props, TaskMonitor monitor, MessageLog log) {
        long paddr = props.getLong(CioPumpLoader.PROP_ENTRY_PADDR, -1L);
        if (paddr < 0) {
            return;
        }
        Address entry = CioPumpLoader.fcfAddress(space, paddr);
        if (program.getMemory().contains(entry)) {
            disassembleAndCreateFunction(program, entry, "pump_entry", monitor, log);
        }
    }

    private static void disassembleAndCreateFunction(Program program, Address addr, String name,
            TaskMonitor monitor, MessageLog log) {
        try {
            DisassembleCommand dis = new DisassembleCommand(addr, null, true);
            dis.applyTo(program, monitor);
            CreateFunctionCmd fnCmd = new CreateFunctionCmd(name, addr, null, SourceType.ANALYSIS);
            fnCmd.applyTo(program, monitor);
        }
        catch (Exception ex) {
            log.appendMsg("CIO Pump Analyzer: could not seed " + name + " at " + addr + ": "
                + ex.getMessage());
        }
    }

    /**
     * Scans disassembled instructions for immediate DX loads (MOV DX, 0x48x)
     * followed by IN/OUT or direct IN/OUT instructions referencing CIO ports.
     */
    private static int annotateCioIoInstructions(Program program, TaskMonitor monitor)
            throws CancelledException {
        Listing listing = program.getListing();
        InstructionIterator it = listing.getInstructions(true);
        int count = 0;
        int lastDxPort = -1;
        int dxAge = 99;

        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = it.next();
            String mnem = insn.getMnemonicString().toUpperCase();
            dxAge++;

            if ("MOV".equals(mnem) && insn.getNumOperands() == 2) {
                if ("DX".equalsIgnoreCase(insn.getDefaultOperandRepresentation(0))) {
                    Scalar sc = insn.getScalar(1);
                    if (sc != null) {
                        int val = (int) (sc.getUnsignedValue() & 0xFFFFL);
                        if (CIO_IO_PORTS.containsKey(val)) {
                            lastDxPort = val;
                            dxAge = 0;
                        }
                        else {
                            lastDxPort = -1;
                        }
                    }
                }
            }
            else if (("IN".equals(mnem) || "OUT".equals(mnem)) && lastDxPort >= 0 && dxAge <= 4) {
                String desc = CIO_IO_PORTS.get(lastDxPort);
                if (desc != null && insn.getComment(CodeUnit.EOL_COMMENT) == null) {
                    insn.setComment(CodeUnit.EOL_COMMENT,
                        String.format("I/O 0x%03X: %s", lastDxPort, desc));
                    count++;
                }
            }
        }
        return count;
    }

    private static void labelReg(Program program, Address addr, String name,
            DataType dt, String comment) {
        if (!program.getMemory().contains(addr)) {
            return;
        }
        SymbolTable st = program.getSymbolTable();
        try {
            if (st.getPrimarySymbol(addr) == null
                    || st.getPrimarySymbol(addr).getSource() == SourceType.DEFAULT) {
                st.createLabel(addr, name, SourceType.ANALYSIS);
            }
        }
        catch (Exception ignored) {
        }
        Listing listing = program.getListing();
        try {
            if (listing.getDefinedDataAt(addr) == null) {
                listing.createData(addr, dt);
            }
        }
        catch (Exception ignored) {
        }
        if (comment != null && listing.getComment(CodeUnit.EOL_COMMENT, addr) == null) {
            listing.setComment(addr, CodeUnit.EOL_COMMENT, comment);
        }
    }

    private static void labelOnly(Program program, Address addr, String name, String comment) {
        if (!program.getMemory().contains(addr)) {
            return;
        }
        SymbolTable st = program.getSymbolTable();
        try {
            if (st.getPrimarySymbol(addr) == null
                    || st.getPrimarySymbol(addr).getSource() == SourceType.DEFAULT) {
                st.createLabel(addr, name, SourceType.ANALYSIS);
            }
        }
        catch (Exception ignored) {
        }
        Listing listing = program.getListing();
        if (comment != null && listing.getComment(CodeUnit.EOL_COMMENT, addr) == null) {
            listing.setComment(addr, CodeUnit.EOL_COMMENT, comment);
        }
    }
}
