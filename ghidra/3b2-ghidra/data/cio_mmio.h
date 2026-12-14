/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright 2026 Howard M. Harte */
/*
 * AT&T 3B2 Common I/O (CIO) Feature Card MMIO, Queue, and CM195W SCSI
 * Definitions for Ghidra C-Parser / .gdt Data Type Archive Import.
 *
 * Self-contained C99 header (no external #includes) describing:
 *   - 3B2 host-side CIO slot window offsets and card board IDs
 *   - 80186 card-side CIO bus interface registers (I/O 0x480-0x48F / MMIO 0xC0080-0xC008F)
 *   - 80186 Peripheral Control Block (PCB) registers (relocated to 0xFF000-0xFF0FF)
 *   - CIO sysgen blocks, common request/completion queue entries, and queue headers
 *   - CM195W SCSI host adapter mailbox, completion ring, scatter-gather list,
 *     diagnostic tables, and NCR 5385E/5386 SCSI controller registers (0xC0000-0xC001F)
 *   - PORTS/EPORTS options block, NI statistics block, and CTC queue entries
 *
 * Byte-order note:
 *   The 3B2 WE 32100 host is big-endian; CIO feature cards run a little-endian
 *   Intel 80186. Multi-byte fields shared in 3B2 main memory (accessed through
 *   the card's 128 KB DPDRAM window at 0x80000-0x9FFFF) are stored in 3B2
 *   big-endian order and byte-swapped by the card firmware.
 */

#ifndef GHIDRA3B2_CIO_MMIO_H
#define GHIDRA3B2_CIO_MMIO_H

typedef unsigned char      uint8_t;
typedef signed char        int8_t;
typedef unsigned short     uint16_t;
typedef signed short       int16_t;
typedef unsigned int       uint32_t;
typedef signed int         int32_t;

/* =========================================================================
 * 1. CIO Feature Card Board IDs and Host Slot Window
 * ========================================================================= */

#define CIO_SLOT_BASE(slot)   (0x00200000U + (((uint32_t)(slot) - 1U) * 0x00200000U))

/* Host-side slot window register offsets (16-bit cards) */
#define CIO_HOST_REG_ID_HI    0x00U  /* Read: sets PCSR bit 0 (INT0), returns ID byte 0 */
#define CIO_HOST_REG_ID_VEC   0x01U  /* Read: sets PCSR bit 0 (INT0), returns ID byte 1 / vector */
#define CIO_HOST_REG_CTRL     0x03U  /* R/W:  sets PCSR bit 1 (INT1 to card) */
#define CIO_HOST_REG_RESET    0x05U  /* R/W:  resets card and subdevices */

/* Well-known 3B2 physical addresses shared with CIO cards */
#define CIO_HOST_SYSGEN_PTR   0x02000000U  /* 4-byte pointer to sysgen data block */
#define CIO_HOST_CARD_ID_ECHO 0x02000004U  /* 4-byte card ID DMA echo written at bring-up */
#define CIO_HOST_FIRM_EXP_CQE 0x020037ECU  /* System firmware express completion entry */
#define CIO_HOST_FIRM_EXP_RQE 0x020037F4U  /* System firmware express request entry */
#define CIO_HOST_DIAG_RESULT  0x0200F000U  /* /dgn/SCSI diagnostic result block */

/* CIO feature card board IDs */
#define CIO_ID_NI             0x0002U  /* CM195A  10BASE5 Ethernet (80186 + 82586) */
#define CIO_ID_PORTS          0x0003U  /* CM195B  4x RS-232 + Centronics parallel */
#define CIO_ID_CTC            0x0005U  /* CM195H  Cartridge tape controller */
#define CIO_ID_NAU            0x0006U  /* Network access unit (NI-derived) */
#define CIO_ID_SCSI           0x0100U  /* CM195W  SCSI host adapter (NCR 5385/5386) */
#define CIO_ID_EPORTS         0x0102U  /* CM195Y / CM195AY 8x RS-232 (4x Z8530 + 8237) */
#define CIO_ID_MILSTD_PORTS   0x0103U  /* MIL-STD 4-line ports */
#define CIO_ID_VCACHE         0xFE00U  /* CM522A  UBUS cache */

/* =========================================================================
 * 2. CIO Common Opcodes and Status Codes
 * ========================================================================= */

#define CIO_OP_DLM            1U   /* Download memory (host -> card RAM) */
#define CIO_OP_ULM            2U   /* Upload memory (card RAM -> host) */
#define CIO_OP_FCF            3U   /* Force call to function (start pumped firmware) */
#define CIO_OP_DOS            4U   /* Determine operational status */
#define CIO_OP_DSD            5U   /* Determine subdevices */
#define CIO_OP_ZOMB           6U   /* Halt / zombie until reset */
#define CIO_OP_DCONS          7U   /* Determine / select console device */
#define CIO_OP_IOGC           8U   /* I/O getchar */
#define CIO_OP_IOPC           9U   /* I/O putchar */
#define CIO_OP_IOBOOT         10U  /* Open boot device */
#define CIO_OP_IOBLKR         11U  /* Read 512-byte block */
#define CIO_OP_IOBLKW         12U  /* Write 512-byte block */

#define CIO_STAT_NORMAL       0U   /* Normal completion */
#define CIO_STAT_FAULT        1U   /* Hardware / card fault */
#define CIO_STAT_QFAULT       2U   /* Invalid queue entry / unsupported opcode */
#define CIO_STAT_SYSGEN       3U   /* Sysgen completed */

/* Byte +2 bit masks in cio_common_entry (3B2 big-endian bit order) */
#define CIO_FLAGS_CMD_STAT    0x80U  /* Bit 7: 0 = status, 1 = command */
#define CIO_FLAGS_SEQBIT      0x40U  /* Bit 6: express completion toggle bit */
#define CIO_FLAGS_SUBDEV_MASK 0x3FU  /* Bits 5:0: subdevice / queue index */

/* =========================================================================
 * 3. Card-Side 80186 Address Map and CIO Bus Interface Registers
 * ========================================================================= */

#define CIO_CARD_RAM_BASE     0x00000U  /* 128 KB card SRAM (0x00000-0x1FFFF) */
#define CIO_CARD_RAM_SIZE     0x20000U
#define CIO_CARD_DPDRAM_BASE  0x80000U  /* 128 KB DPDRAM window into 3B2 memory */
#define CIO_CARD_DPDRAM_SIZE  0x20000U
#define CIO_CARD_MMIO_BASE    0xC0000U  /* Card peripheral & CIO MMIO window */
#define CIO_CARD_IO_BASE      0x0480U   /* CIO bus interface I/O port base */
#define CIO_CARD_CIO_MMIO     0xC0080U  /* CIO bus interface memory-mapped alias */
#define CIO_CARD_PCB_BASE     0xFF000U  /* Relocated 80186 Peripheral Control Block */

/* PCSR (0x484 / 0xC0084) bit definitions */
#define CIO_PCSR_INT0         0x01U  /* Bit 0: Host read offset 0/1 (INT0, 80186 type 12) */
#define CIO_PCSR_INT1         0x02U  /* Bit 1: Host touched offset 3 (INT1, 80186 type 13) */
#define CIO_PCSR_PINT_IDLE    0x80U  /* Bit 7: 1 = no host interrupt pending */

/* Card-side CIO bus interface registers at 0xC0080-0xC008F (I/O 0x480-0x48F) */
struct cio_card_regs {
    uint8_t  id_hi;          /* +0x00 (0x480 / 0xC0080): ID/Vector register low/high byte */
    uint8_t  int_vec;        /* +0x01 (0x481 / 0xC0081): Interrupt vector byte (sysgen) */
    uint8_t  page_reg;       /* +0x02 (0x482 / 0xC0082): 7-bit DPDRAM page reg A[23:17] */
    uint8_t  reserved_03;    /* +0x03 (0x483 / 0xC0083) */
    uint8_t  pcsr;           /* +0x04 (0x484 / 0xC0084): PCSR bits 7:0 read */
    uint8_t  reserved_05[3]; /* +0x05..+0x07 */
    uint8_t  pcsr_clr_int0;  /* +0x08 (0x488 / 0xC0088): Access clears PCSR bit 0 (INT0) */
    uint8_t  pcsr_clr_int1;  /* +0x09 (0x489 / 0xC0089): Access clears PCSR bit 1 (INT1) */
    uint8_t  pcsr_clr_bit2;  /* +0x0A (0x48A / 0xC008A): Access clears PCSR bit 2 */
    uint8_t  pcsr_clr_bit3;  /* +0x0B (0x48B / 0xC008B): Access clears PCSR bit 3 */
    uint8_t  pcsr_bit4;      /* +0x0C (0x48C / 0xC008C): PCSR bit 4 */
    uint8_t  pcsr_bit5;      /* +0x0D (0x48D / 0xC008D): PCSR bit 5 */
    uint8_t  pcsr_clr_bit6;  /* +0x0E (0x48E / 0xC008E): PCSR bit 6 */
    uint8_t  pcsr_pint;      /* +0x0F (0x48F / 0xC008F): Write 0xFF asserts host PINT */
};

/* =========================================================================
 * 4. Standard CIO Sysgen Block and Request / Completion Queues
 * ========================================================================= */

/* Standard 12-byte CIO sysgen data block (3B2 big-endian words) */
struct cio_sysgen_block {
    uint32_t req_queue_addr;  /* +0x00: 3B2 physical address of request queue area */
    uint32_t comp_queue_addr; /* +0x04: 3B2 physical address of completion queue area */
    uint8_t  req_entries;     /* +0x08: Number of entries per request queue */
    uint8_t  comp_entries;    /* +0x09: Number of entries in completion queue */
    uint8_t  int_vect;        /* +0x0A: Base interrupt vector (upper 4 bits fixed) */
    uint8_t  num_rqueues;     /* +0x0B: Number of request queues (0 = SCSI mailbox mode) */
};

/* Common 8-byte header shared by all CIO queue entries */
struct cio_common_entry {
    uint16_t byte_count;      /* +0x00: Offset of last byte to transfer (len - 1) */
    uint8_t  flags_subdev;    /* +0x02: [7]=cmd_stat, [6]=seqbit, [5:0]=subdevice */
    uint8_t  opcode;          /* +0x03: Command opcode (RQE) or status code (CQE) */
    uint32_t addr;            /* +0x04: Data value or 3B2 physical data address */
};

/* Standard 12-byte CIO Request Queue Entry (PORTS, EPORTS, NI, NAU, firmware) */
struct cio_rqe {
    struct cio_common_entry common; /* +0x00..+0x07 */
    uint8_t  appl[4];               /* +0x08..+0x0B: Card-specific application area */
};

/* Standard 12-byte CIO Completion Queue Entry (PORTS, EPORTS, NI, NAU, firmware) */
struct cio_cqe {
    struct cio_common_entry common; /* +0x00..+0x07 */
    uint8_t  appl[4];               /* +0x08..+0x0B: Card-specific application area */
};

/* 4-byte queue load/unload pointer word (byte offsets from entry[0]) */
struct cio_qptrs {
    uint16_t load;            /* +0x00: Producer byte offset */
    uint16_t unload;          /* +0x02: Consumer byte offset */
};

/* Generic CIO queue layout (express entry followed by ring pointers & entries) */
struct cio_queue {
    struct cio_rqe   express;  /* +0x00: Express entry (serviced on INT0) */
    struct cio_qptrs ptrs;     /* +0x0C: Load / unload byte offsets */
    struct cio_rqe   entry[1]; /* +0x10: Variable-length array of ring entries */
};

/* CTC 20-byte Request Queue Entry */
struct ctc_rqe {
    struct cio_common_entry common; /* +0x00..+0x07 */
    uint32_t block_num;             /* +0x08: 512-byte tape/floppy block number */
    uint32_t job_id;                /* +0x0C: Host job identifier */
    uint32_t start_time;            /* +0x10: Host start timestamp */
};

/* CTC 16-byte Completion Queue Entry */
struct ctc_cqe {
    struct cio_common_entry common; /* +0x00..+0x07 */
    uint32_t start_time;            /* +0x08: Echoed start time (or job_id/addr per op) */
    uint8_t  reserved[3];           /* +0x0C..+0x0E: Stale */
    uint8_t  orig_opcode;           /* +0x0F: Original request opcode */
};

/* =========================================================================
 * 5. CM195W SCSI Host Adapter (scsi1 / NCR 5385E & 5386)
 * ========================================================================= */

/* CM195W SCSI card memory map constants */
#define CM195W_NCR5385_BASE   0xC0000U  /* NCR 5385/5386 regs at 0xC0000 + 2*n + 1 */
#define CM195W_DEV_TABLE_ADDR 0x1E000U  /* Card device table buffer (opcodes 0x42/0x43) */
#define CM195W_DIAG_TAB_ADDR  0x1FE00U  /* ROM diagnostic configuration table */

/* CM195W mailbox opcodes */
#define CM195W_OP_SCSI_JOB    0x20U  /* Standard SCSI CDB job (INT1) */
#define CM195W_OP_ABORT       0x30U  /* Abort target/LUN (scsi1 express) */
#define CM195W_OP_DEV_RESET1  0x35U  /* Device reset (scsi1 express) */
#define CM195W_OP_DEV_RESET2  0x37U  /* Device reset alternate (scsi1 express) */
#define CM195W_OP_HAVERSION   0x40U  /* Query host adapter version (ROM express) */
#define CM195W_OP_READ_BUF    0x42U  /* Read card buffer at 0x1E000 */
#define CM195W_OP_WRITE_BUF   0x43U  /* Write card buffer at 0x1E000 */
#define CM195W_OP_EDSD        0x44U  /* Extended determine subdevices (ROM express) */
#define CM195W_OP_BUS_RESET   0x45U  /* SCSI bus reset (express) */

/* CM195W completion host status codes */
#define CM195W_STAT_GOOD      0x00U  /* Command completed normally */
#define CM195W_STAT_SYSGEN    0x03U  /* Sysgen completed */
#define CM195W_STAT_DISCONN   0x22U  /* Target disconnected */
#define CM195W_STAT_CHECK     0x60U  /* Check SCSI status byte */
#define CM195W_STAT_BUS_RST   0x61U  /* Aborted by SCSI bus reset */
#define CM195W_STAT_ABORTED   0x62U  /* Aborted by host (scsi1) */
#define CM195W_STAT_SEL_TMO   0x65U  /* Selection timeout or LUN busy */
#define CM195W_STAT_MSG       0x70U  /* Message in 128-byte message buffer */
#define CM195W_STAT_ILLEGAL   0x80U  /* Unsupported / illegal express opcode */

/* CM195W 16-byte mailbox sysgen block (num_rqueues == 0) */
struct cm195w_sysgen_block {
    uint32_t mailbox_addr;    /* +0x00: 3B2 physical address of 32-byte request mailbox */
    uint32_t ring_addr;       /* +0x04: 3B2 physical address of 4-byte completion ring */
    uint8_t  reserved_08;     /* +0x08 */
    uint8_t  ring_entries;    /* +0x09: Ring entries / job slots (1..50, SVR3 uses 32) */
    uint8_t  int_vect;        /* +0x0A: Interrupt vector */
    uint8_t  num_rqueues;     /* +0x0B: Must be 0 for mailbox mode */
    uint32_t msg_buf_addr;    /* +0x0C: 3B2 physical address of 128-byte message buffer */
};

/* CM195W 32-byte request mailbox (3B2 big-endian fields) */
struct cm195w_mailbox {
    uint8_t  owner;           /* +0x00: 0xFF = host submits; card writes 0x00 on accept */
    uint8_t  opcode;          /* +0x01: 0x20 = SCSI job, or express opcode */
    uint8_t  tlun;            /* +0x02: (target << 3) | (lun & 7) */
    uint8_t  reserved_03[5];  /* +0x03..+0x07 */
    uint32_t data_addr;       /* +0x08: Contiguous data address or scatter-gather list ptr */
    uint32_t data_len;        /* +0x0C: Transfer byte count */
    uint16_t sg_bytes;        /* +0x10: Scatter list size in bytes (0 = contiguous) */
    uint8_t  cdb_len;         /* +0x12: SCSI CDB length (<= 12) */
    uint8_t  reserved_13;     /* +0x13 */
    uint8_t  cdb[12];         /* +0x14..+0x1F: SCSI Command Descriptor Block */
};

/* CM195W 8-byte scatter-gather descriptor (len == 0 ends; len < 0 links to next list) */
struct cm195w_sg_entry {
    uint32_t addr;            /* +0x00: 3B2 physical buffer or next-list address */
    int32_t  len;             /* +0x04: >0 byte count, 0 terminator, <0 negated next list size */
};

/* CM195W 4-byte completion ring entry */
struct cm195w_cqe {
    uint8_t  host_status;     /* +0x00: CM195W_STAT_* */
    uint8_t  opcode;          /* +0x01: 0x80 | opcode once pumped; bare opcode in ROM */
    uint8_t  tlun;            /* +0x02: (target << 3) | lun */
    uint8_t  scsi_status;     /* +0x03: SCSI target status byte */
};

/* /dgn/SCSI diagnostic result block at host 0x0200F000 (card DPDRAM 0x8F000) */
struct cm195w_diag_result {
    uint16_t status;          /* +0x00: 1 = ATP pass, 2 = no tests, 0 = fail */
    uint16_t test_num;        /* +0x02: Failing test number or count */
    uint16_t detail;          /* +0x04: Failing target ID or detail */
    uint16_t done_flag;       /* +0x06: Preset 0xDEAD; != 0xDEAD marks completion */
    uint8_t  cons_cmd;        /* +0x08: 1 = card putchar, 8 = card getchar request */
    uint8_t  cons_char;       /* +0x09: Console character byte */
};

/* CM195W ROM diagnostic configuration table at card 0x1FE00 */
struct cm195w_diag_devtab {
    uint16_t sanity_hi;       /* +0x00: 0x500D */
    uint16_t sanity_lo;       /* +0x02: 0x500D */
    uint8_t  target_present[8];  /* +0x04..+0x0B: 1 if SCSI target ID answers */
    uint8_t  lun_present[8][8];  /* +0x0C..+0x4B: 1 if target/LUN answers */
    uint8_t  dev_type[8][32];    /* +0x4C..+0x14B: 0 = disk, 1 = tape */
};

/* NCR 5385E / 5386 SCSI controller registers at 0xC0000 + 2*n + 1 */
struct ncr5385_regs {
    uint8_t pad00; uint8_t data;          /* 0xC0001 (reg 0):  SCSI Data */
    uint8_t pad02; uint8_t ctrl;          /* 0xC0003 (reg 1):  Control */
    uint8_t pad04; uint8_t cmd;           /* 0xC0005 (reg 2):  Command */
    uint8_t pad06; uint8_t aux_status;    /* 0xC0007 (reg 3):  Auxiliary Status */
    uint8_t pad08; uint8_t dest_id;       /* 0xC0009 (reg 4):  Destination ID */
    uint8_t pad0a; uint8_t own_id;        /* 0xC000B (reg 5):  Own / Host SCSI ID */
    uint8_t pad0c; uint8_t int_status;    /* 0xC000D (reg 6):  Interrupt Status */
    uint8_t pad0e; uint8_t src_id;        /* 0xC000F (reg 7):  Source ID */
    uint8_t pad10; uint8_t diag_status;   /* 0xC0011 (reg 8):  Diagnostic Status */
    uint8_t pad12; uint8_t diag_ctrl;     /* 0xC0013 (reg 9):  Diagnostic Control */
    uint8_t pad14; uint8_t xfer_cnt_lo;   /* 0xC0015 (reg 10): Transfer Counter Low */
    uint8_t pad16; uint8_t xfer_cnt_mid;  /* 0xC0017 (reg 11): Transfer Counter Mid */
    uint8_t pad18; uint8_t xfer_cnt_hi;   /* 0xC0019 (reg 12): Transfer Counter High */
    uint8_t pad1a; uint8_t dma_ctrl;      /* 0xC001B (reg 13): DMA Control / Mode */
    uint8_t pad1c; uint8_t sync_xfer;     /* 0xC001D (reg 14): Sync Transfer / Test */
    uint8_t pad1e; uint8_t fifo_status;   /* 0xC001F (reg 15): FIFO / Phase Status */
};

/* =========================================================================
 * 6. Intel 80186 Peripheral Control Block (PCB, relocated to 0xFF000)
 * ========================================================================= */

struct i80186_pcb_regs {
    uint8_t  reserved_00[0x22];
    uint16_t eoi;             /* +0x22: End of Interrupt */
    uint16_t poll;            /* +0x24: Interrupt Poll */
    uint16_t pollsts;         /* +0x26: Interrupt Poll Status */
    uint16_t imask;           /* +0x28: Interrupt Mask */
    uint16_t primsk;          /* +0x2A: Priority Mask */
    uint16_t inserv;          /* +0x2C: In-Service */
    uint16_t reqst;           /* +0x2E: Interrupt Request */
    uint16_t intsts;          /* +0x30: Interrupt Status */
    uint16_t tcucon;          /* +0x32: Timer Control Unit Interrupt Control */
    uint16_t dma0con;         /* +0x34: DMA 0 Interrupt Control */
    uint16_t dma1con;         /* +0x36: DMA 1 Interrupt Control */
    uint16_t i0con;           /* +0x38: INT0 Control (CIO Express / ID read) */
    uint16_t i1con;           /* +0x3A: INT1 Control (CIO Attention / Sysgen) */
    uint16_t i2con;           /* +0x3C: INT2 Control */
    uint16_t i3con;           /* +0x3E: INT3 Control */
    uint8_t  reserved_40[0x10];
    uint16_t t0cnt;           /* +0x50: Timer 0 Count (CIO PFAIL sanity timer) */
    uint16_t t0cmpa;          /* +0x52: Timer 0 Maxcount Compare A */
    uint16_t t0cmpb;          /* +0x54: Timer 0 Maxcount Compare B */
    uint16_t t0con;           /* +0x56: Timer 0 Mode/Control */
    uint16_t t1cnt;           /* +0x58: Timer 1 Count (CIO bus abort timer) */
    uint16_t t1cmpa;          /* +0x5A: Timer 1 Maxcount Compare A */
    uint16_t t1cmpb;          /* +0x5C: Timer 1 Maxcount Compare B */
    uint16_t t1con;           /* +0x5E: Timer 1 Mode/Control */
    uint16_t t2cnt;           /* +0x60: Timer 2 Count */
    uint16_t t2cmpa;          /* +0x62: Timer 2 Maxcount Compare A */
    uint16_t reserved_64;     /* +0x64 */
    uint16_t t2con;           /* +0x66: Timer 2 Mode/Control */
    uint8_t  reserved_68[0x38];
    uint16_t umcs;            /* +0xA0: Upper Memory Chip Select */
    uint16_t lmcs;            /* +0xA2: Lower Memory Chip Select */
    uint16_t pacs;            /* +0xA4: Peripheral Chip Select Base */
    uint16_t mmcs;            /* +0xA6: Mid-Range Memory Chip Select Base */
    uint16_t mpcs;            /* +0xA8: MMCS and PCS Auxiliary */
    uint8_t  reserved_aa[0x16];
    uint16_t d0srcl;          /* +0xC0: DMA 0 Source Pointer Low */
    uint16_t d0srch;          /* +0xC2: DMA 0 Source Pointer High */
    uint16_t d0dstl;          /* +0xC4: DMA 0 Destination Pointer Low */
    uint16_t d0dsth;          /* +0xC6: DMA 0 Destination Pointer High */
    uint16_t d0tc;            /* +0xC8: DMA 0 Transfer Count */
    uint16_t d0con;           /* +0xCA: DMA 0 Control */
    uint8_t  reserved_cc[0x04];
    uint16_t d1srcl;          /* +0xD0: DMA 1 Source Pointer Low */
    uint16_t d1srch;          /* +0xD2: DMA 1 Source Pointer High */
    uint16_t d1dstl;          /* +0xD4: DMA 1 Destination Pointer Low */
    uint16_t d1dsth;          /* +0xD6: DMA 1 Destination Pointer High */
    uint16_t d1tc;            /* +0xD8: DMA 1 Transfer Count */
    uint16_t d1con;           /* +0xDA: DMA 1 Control */
    uint8_t  reserved_dc[0x22];
    uint16_t relreg;          /* +0xFE: PCB Relocation Register */
};

/* =========================================================================
 * 7. PORTS / EPORTS and NI Card Auxiliary Parameter Blocks
 * ========================================================================= */

/* PORTS / EPORTS 22-byte OPTIONS block (opcode 32) */
struct ports_options_block {
    uint8_t  line;            /* +0x00: Line discipline */
    uint8_t  pad;             /* +0x01 */
    uint16_t iflag;           /* +0x02: termio c_iflag */
    uint16_t oflag;           /* +0x04: termio c_oflag */
    uint16_t cflag;           /* +0x06: termio c_cflag */
    uint16_t lflag;           /* +0x08: termio c_lflag */
    uint8_t  cc[6];           /* +0x0A..+0x0F: Control characters */
    uint16_t itime;           /* +0x10: Inter-character timer (x 20 ms) */
    uint16_t vtime;           /* +0x12 */
    uint16_t vcount;          /* +0x14 */
};

/* NI (CM195A) 28-byte STATS block (opcode 13) */
struct ni_stats_block {
    uint16_t crc_errs;        /* +0x00 */
    uint16_t align_errs;      /* +0x02 */
    uint16_t resource_errs;   /* +0x04 */
    uint16_t overrun_errs;    /* +0x06 */
    uint32_t dropped_nobuf;   /* +0x08 */
    uint32_t delivered;       /* +0x0C */
    uint32_t bad_frames;      /* +0x10 */
    uint32_t collisions;      /* +0x14 */
    uint32_t transmitted;     /* +0x18 */
};

#endif /* GHIDRA3B2_CIO_MMIO_H */
