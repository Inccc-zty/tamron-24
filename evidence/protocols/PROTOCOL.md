# Sony Lens System Software Updater - reverse engineering notes

Target: Tamron A057 firmware (`FirmwareData_user_AA057SF_LENS_B0100_M0401_VC.dat`),
delivered through Sony's `FirmwareUpdaterEgLens.exe` v2.0.00.10310 (signed by Sony Corporation).
Tamron and several other lens vendors reuse Sony's tool; the protocol below is therefore Sony's
generic E-mount lens updater protocol, not Tamron-specific.

## Topology

```
[PC, Windows tool]  --USB MSC SCSI-->  [Sony camera body]  --E-mount-->  [lens]
```

- The camera body is put into a special "Mass Storage / Firmware Update" USB mode by the user
  (menu → USB Connection → Mass Storage, or a body-specific firmware-update mode that
  enumerates with a dedicated PID).
- It enumerates as a standard USB Bulk-Only Mass Storage device. The tool talks SCSI to it.
- The body relays the payload over the E-mount lens-communication bus to the lens, which
  applies/validates the firmware. The camera body is just a transport bridge.

The 11 PID:VID pairs that the `.dat` file declares as compatible (from the `UDID` chunk) all have
VID `0x054C` (Sony). PIDs `0x0448`, `0x047D`, `0x0573`-`0x057E`, `0x03E2` are the firmware-update
PIDs for the various compatible Sony bodies.

## File format: `\x89UFU\r\n\x1a\n` container

PNG-style framing: 8-byte magic, then a sequence of chunks.

```
+---------+---------+-----------------+
| length  | type    | data (length)   |
| BE u32  | 4 ASCII | bytes           |
+---------+---------+-----------------+
```

Observed chunks, in order, for A057 ver04:

| chunk | length | content                                                           |
|-------|--------|-------------------------------------------------------------------|
| DATV  | 4      | `01 00 00 01` — data version                                      |
| PROV  | 4      | `01 00 00 00` — protocol version                                  |
| UDID  | 92     | compatible-camera list (see below)                                |
| FDAT  | 788480 | encrypted firmware payload streamed verbatim to the device        |
| DEND  | 4      | CRC-32 of all preceding bytes (poly 0xEDB88320), BIG-endian       |

The DEND chunk's "length" field is 4 even though it sits at end-of-file. There is no PNG-style
per-chunk CRC; only the global DEND CRC.

### UDID chunk layout

```
u32 BE   count (11)
repeated count times:
    u16 BE  PID       (e.g. 0x0448)
    u16 BE  VID       (always 0x054C, Sony)
    u32 LE  flag      (1 for most, 2 for ILCE-7M2 = PID 0x03E2)
```

### FDAT chunk

788,480 bytes, divisible by 16. ~24% of 16-byte aligned blocks are duplicates of one or two
ciphertexts — classic ECB-mode block-cipher signature (zero-padded regions encrypt to a single
recurring block). The Windows tool does **not** decrypt: it streams these bytes byte-for-byte to
the device. The lens MCU performs the decryption and verifies internally.

### CRC verification

Standard CRC-32 (poly `0xEDB88320`, init `0xFFFFFFFF`, final XOR `0xFFFFFFFF`, byte-reversed
output → store big-endian). Verified:

```python
zlib.crc32(open(dat,'rb').read()[:-12]) == 0x046A3214   # ✓ matches DEND
```

The CRC covers everything from `\x89UFU` through and including the FDAT chunk's data.

## Wire transport: SCSI over USB BBB

Windows path: `\\.\<DriveLetter>:` → `DeviceIoControl(IOCTL_SCSI_PASS_THROUGH_DIRECT, ...)`.

### CDB

Both the "send command" and "read response" SCSI commands use the **same 12-byte CDB**, with the
only non-zero byte being the opcode:

```
CDB = 7A 00 00 00 00 00 00 00 00 00 00 00
```

Opcode `0x7A` is a Sony vendor-specific opcode. Direction (host→device vs device→host) is
conveyed by the BBB CBW `bmCBWFlags` direction bit, which Windows derives from
`SCSI_PASS_THROUGH_DIRECT.DataIn`. The data-transfer length is from
`SCSI_PASS_THROUGH_DIRECT.DataTransferLength`. The CDB carries no length or address.

In the Linux SG_IO world this is a 12-byte CDB `7A 00 00 00 00 00 00 00 00 00 00 00` with
`dxfer_direction = SG_DXFER_TO_DEV` for sends and `SG_DXFER_FROM_DEV` for receives.

### Vendor sense data

| sense-key | ASC  | ASCQ | meaning (tool's name)              | tool's reaction |
|-----------|------|------|------------------------------------|------------------|
| 9         | 0x81 | 0x81 | device not ready / busy            | sleep+retry      |
| 9         | 0x81 | 0x82 | system error                       | abort            |
| 9         | 0x81 | 0x83 | command aborted by device          | abort            |
| 5         | 0x20 | 0x00 | invalid command (standard)         | abort            |

Sense key 9 is "vendor-specific" in standard SCSI. The 0x81/0x81 "still busy" code drives the
polling loop while the lens flashes.

## Application protocol (inside the data buffer)

Each SCSI write carries: **32-byte command packet header + (optional) payload**.
Each SCSI read receives: **32-byte response packet header + (optional) payload**.

### Command packet header (32 bytes, little-endian throughout)

```
offset  size  field
------  ----  -------------------------------------------------------------------
+0x00   u32   payload_length (in bytes, excluding this 32-byte header)
+0x04   u16   sequence_a       (per-session CONSTANT; observed value 0x0100 throughout
                                a real session — set once at session start, not per-cmd)
+0x06   u16   command_id       (1, 0x10, 0x20, 0x30, 0x40, 0x100, 0x200, ...)
+0x08   u16   reserved (0)
+0x0A   u16   sequence_b       (incremented on every transport call, wraps at 0x10000)
+0x0C   u32×5 reserved (0)
```

### Response packet header (32 bytes)

```
+0x00   u32   payload_length
+0x04   u16   echoed sequence_a
+0x06   u16   echoed command_id     (used to match request/response)
+0x08   u16   status                (1 = success; non-1 → tool treats as protocol error)
+0x0A..+0x1F  command-specific      (see below)
```

The validator at FUN_00406540 checks `response[+8] == 1` and `response[+6] == command_id` before
trusting the rest.

### Commands

| cmd_id  | tool's name        | direction      | request payload         | response payload |
|---------|--------------------|----------------|-------------------------|------------------|
| 0x0001  | Init               | W, then R      | none                    | sizing fields (below) |
| 0x0010  | Check Guard        | W+R, chunked   | chunk hdr + 0..N bytes of FDAT prefix (same envelope as 0x0040) | 12-byte status block |
| 0x0020  | Query Version      | W, then R      | none                    | 8-byte payload: old(u16,u16) new(u16,u16) — BINARY, not ASCII |
| 0x0030  | Switch Mode        | W, then R      | none                    | 12-byte payload: echoed versions + mode code |
| 0x0040  | Write Firm         | W+R per chunk  | chunk header + firmware | per-chunk 12-byte ack |
| 0x0100  | Complete           | W only         | none                    | (no read)        |
| 0x0200  | Get State          | W, then R      | none                    | 2-byte status word |
| 0x0700  | (timeout sentinel) | -              | -                       | -                |

### Init response sizing fields

Offsets are from the start of the 32-byte response packet header (i.e. data-buffer
offsets, *not* relative to a separate payload pointer):

```
resp+0x20  u32  device_max_cmd_pkt_size    → host.m_maxCmdPktSize
resp+0x24  u32  device_max_rsp_pkt_size    → host.m_maxRspPktSize
resp+0x28  u32  total_timeout_ms           → host.timeout_s = / 1000
resp+0x2C  u32  poll_interval_write_ms     → host.t24
resp+0x30  u32  poll_interval_read_ms      → host.t28

windowSize = m_maxCmdPktSize - 0x28
         (= max firmware-bytes per Write-Firm chunk;
            0x28 = 32-byte SCSI cmd hdr + 8-byte chunk hdr)
```

Observed values from camera_only.pcapng (Sony body in firmware-update mode):
```
max_cmd_pkt_size = 0x10000 (65536)         → windowSize = 65496
max_rsp_pkt_size = 0x200   (512)
total_timeout_ms = 10000
poll_W_ms        = 30
poll_R_ms        = 70
```

→ At these settings the 788480-byte FDAT goes out as **14 WriteFirm packets** total:
preamble (chunk#1, 0 data) + 12×65496 + 1×2528 = 788480 bytes. (Don't bake the small
0x200 default windowSize into your replay loop; honor the Init response.)

### Write Firm payload (cmd 0x0040)

Inside the data buffer, after the 32-byte SCSI cmd header:

```
+0x00  u32  chunk_index       (1-based)
+0x04  u32  bytes_remaining   (FDAT bytes still to send AFTER this chunk's data is consumed)
+0x08  ..   0 or up-to-windowSize bytes of FDAT (no transformation)
```

**IMPORTANT — chunk #1 is a preamble**: confirmed against real capture, the host sends
chunk_index=1 with `bytes_remaining = total_FDAT_size` (e.g. 788480) and *zero* firmware
bytes (payload length = 8). Firmware data starts in chunk_index=2.

The loop terminates when `bytes_remaining == 0`; the tool then sends Complete (0x0100).

### Check Guard payload (cmd 0x0010)

Identical envelope to Write Firm. Captured behavior:
- chunk #1: preamble (idx=1, rem=788480, 0 data bytes)
- chunk #2: idx=2, rem≈total-4, payload = first 516 bytes of FDAT (the encrypted firmware
  prefix). The device's CheckGuard #1 response carries `04 02 00 00 ...` where 0x0204=516,
  which appears to be the device telling the host "send me 516 bytes of header to verify".

This means Check Guard is a **pre-flight verification handshake** that streams the FDAT
manifest/header bytes to the lens for compatibility checking before WriteFirm begins.
Skipping it will likely cause the lens to reject WriteFirm.

### Retry/polling pattern

Every SCSI exchange goes through this loop:

```
do {
    Sleep(poll_interval_ms)           # NOTE: sleep precedes the ioctl
    ret = SCSI_PASS_THROUGH(direction, CDB=7A00..00, len)
    on success / fatal error → break
    on sense 9/81/81 (BUSY) → decrement retry counter, retry
    on retries_exhausted → abort
} while (retries > 0)
```

`retry_count = total_timeout_ms / poll_interval_ms`.

## Update flow (UI step ↔ command mapping)

The captured order against a real A057+body (camera_only.pcapng):

```
GetState  (0x0200)   → readiness probe, BEFORE Init
Init      (0x0001)   → negotiate sizing/timing
CheckGuard(0x0010)   → 2-chunk handshake (preamble + 516-byte FDAT prefix), verify
QueryVer  (0x0020)   → returns 8 bytes: old(u16,u16) new(u16,u16) binary
SwitchMode(0x0030)   → device may re-enumerate
WriteFirm (0x0040)   → chunk#1 preamble, then chunks#2..N carry FDAT in windowSize slices
Complete  (0x0100)   → no read; device reboots
```

GUI string mapping:
```
IDS_ITEM_HARD_CONNECT    → open drive, GetState + Init
IDS_ITEM_VERSION_CHK     → Query Version, confirm with user
IDS_ITEM_HARD_RESET      → Switch Mode, device may reboot into a different USB PID
IDS_ITEM_UPDATE_EXEC     → Check Guard ×2, Write Firm ×N (preamble + data chunks), Complete
IDS_ITEM_UPDATE_FINISH   → device reboots into new firmware; tool exits
```

`Get State` (0x0200) is invoked between steps to surface battery/connection errors:
`IDS_ERR_STATUS_LOW_BATT`, `IDS_ERR_STATUS_REMAIN_MS` (memory stick still inserted),
`IDS_ERR_STATUS_INVALID_MODEL`, `IDS_ERR_STATUS_INVALID_VERSION`, etc.

## Linux replay strategy

`a057_replay.py` implements the above protocol using Linux's `SG_IO` ioctl. Run with the lens
mounted on a body that is in mass-storage / firmware-update mode (the body shows up as a
`/dev/sgN` device or `/dev/sdX`).

**Pre-flight checklist** before pushing firmware:
1. Camera body in firmware-update USB mode (consult body's manual).
2. Lens A057 attached.
3. Battery ≥ recommended level, AC adapter if available.
4. No memory card inserted (the tool checks `IDS_ERR_STATUS_REMAIN_MS`).
5. Unmount any auto-mounted FS on the body's drive (`umount /dev/sdX*`).
6. Identify the correct `/dev/sg*` node: `lsscsi -g` and look for the Sony body.

Run:
```
python3 a057_replay.py --dat FirmwareData_user_AA057SF_LENS_B0100_M0401_VC.dat \
                       --device /dev/sgN \
                       --dry-run            # parses + plans, sends nothing
python3 a057_replay.py --dat ... --device /dev/sgN --commit
```

Caveats / unknowns:
- The exact Switch Mode behaviour (whether the body re-enumerates with a different PID after
  cmd 0x30) was not exercised; the script handles either case but you may need to re-target
  `/dev/sg*` mid-run.
- The Init response sizing fields' exact byte offsets were taken from the Windows tool's parser;
  if your body returns shorter headers, padding interpretation may differ. The script logs the
  full response — capture it on a known-working Windows run if anything misbehaves.
- I haven't physically tested. **Bricking a lens is plausible if the protocol drifts**. Treat
  this as an investigation aid, not a production tool — a USB capture of a real Windows run
  against your specific body should be diffed against this script's output before `--commit`.
