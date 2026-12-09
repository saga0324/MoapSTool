# MoapSTool

`MoapSTool` is a command-line utility for Sharp, Fujitsu, and Sony Ericsson **MOAP(Symbian)** feature phones.

## Features

* **Maker Mode & Session Control**: Explicitly enter and exit Sharp, Fujitsu, and Sony Ericsson (`G2`) Maker mode (`maker`, `finish`), plus dedicated Sharp `fjmaker` and `shedl` entry commands.
* **Symbian PDTF Backup, Editing & Restore**: Back up, inspect, unpack, rebuild edited `files/` trees (`build`), prepare restore plans, restore, and reset user data via Symbian `PDTF` (including Sony Ericsson `G2` `F0` PDTF + LZSS archive support, with adding/deleting files in `build`).
* **Offline CP Encoding & Decoding**: Encode or decode local Symbian CP payloads offline (`cpsencode`, `cpsdecode`).
* **Version Queries & Raw Protocol Exchange**: Read Sharp, Fujitsu, and Sony Ericsson (`G2` normal-mode route `0x6F`) version blocks (`version`), and send/capture raw framed HEX bytes (`raw`).
* **Production, Debug & File Manager Settings**: Read or toggle the Sharp production flag (`prdflag`), Sharp G4/Fujitsu NOR debug flag (`dbgflg`), and Sharp File Manager activation key (`filemgrkey`), with automatic NOR settings backup and restore on Fujitsu.
* **Handset File Operations & System Dump**: Manage handset files on Sharp (`ls`, `copy`, `delete`, `tree`), Fujitsu (`listpartition`, `listdir`, `pull`, `push`, `mkdir`, `delete`, `setreadonly`, plus resumable `Z:` `systemdump`), and Sony Ericsson `G2` ADJ mode (`ls`/`listdir`, `pull`, `push`, `mkdir`, `delete`, `errlog`.
* **Low-Level NV & Memory Access**: Read, dump, and write CCPU NV records and memory (`read`, `write`, `dump`, `memread`, `memdump`, and Fujitsu/Sony `memwrite`), including Sony G2 4-Area NV table dumping (`--table-address`), printing offset/HEX/ASCII when `--output` is omitted.

## Requirements

* Python **3.10** or newer
* `pyusb`, `pyserial`, and `tqdm`
* A working `libusb` backend

```bash
python3 -m pip install -r requirements.txt
```

## General

### 1. Viewing Help
```bash
python3 MoapSTool.py --help
python3 MoapSTool.py <vendor> <tool> --help
python3 MoapSTool.py <vendor> <tool> <action> --help
```

### 2. Vendor, Protocol & Device Selection
* **`VENDOR`**: Specify `sharp`, `fujitsu`, or `sony`.
* **Protocol & Logical Port**: Sharp device commands require an explicit `--protocol` (`G1`, `G3`, `G4`, or `G5`); Fujitsu device commands require `--protocol` (`G1`, `G2`, `G3`, `G4`, or `G5`); Sony Ericsson device commands require `--protocol G2`. Commands that accept `--port` default to logical port `0`.
* **Device/Model Selection (Case-Sensitive)**: CP and `pdtf` backup, archive, restore, and reset operations require an explicit, case-sensitive `--device` or `--model` (for example, `SH07F` or `F01E`). Fujitsu `dbgflg` and `systemdump` do not require a model.
* **Explicit Mode Entry**: Maker mode must be entered explicitly via `sharp maker`, `fujitsu maker`, or `sony maker`

### 3. Common Flags & Platform Notes
* `-savelog` / `--savelog`: Save UTF-8 `.log` diagnostic files with `TX->`/`RX->` traffic (accepted anywhere after `MoapSTool.py`).
* `-v` / `--verbose`: Enable verbose output on commands that support it.
* `--serial-port PATH`: Select a Sharp Maker OS serial port with VID/PID matching (for example `/dev/cu.usbmodemXXXX`); specify it when multiple matching ports exist. On macOS, G3/G4 automatically use a matching serial port when present, otherwise they use libusb directly. G5 defaults to the OS serial driver on macOS.

---

## Functions

### 1. Maker Mode Entry & Exit

Maker mode must be entered explicitly and exited via `<vendor> finish` (pass `--test-pid` and `--normal-pid` on Sharp when the Maker PID differs):

```bash
# Sharp
python3 MoapSTool.py sharp maker --protocol G5 --vid VID --pid PID --test-pid TEST_PID
python3 MoapSTool.py sharp maker --protocol G4 --vid VID --pid PID
python3 MoapSTool.py sharp fjmaker --protocol G5 --vid VID --pid PID
python3 MoapSTool.py sharp shedl --vid VID --pid PID
python3 MoapSTool.py sharp finish --protocol G5 --vid VID --pid PID --normal-pid NORMAL_PID

# Fujitsu
python3 MoapSTool.py fujitsu maker --protocol G5 --vid VID --pid PID
python3 MoapSTool.py fujitsu finish --protocol G5 --vid VID --pid PID

# Sony Ericsson
python3 MoapSTool.py sony maker --protocol G2 --vid VID --pid PID
python3 MoapSTool.py sony finish --protocol G2 --vid VID --pid PID
```

---

### 2. Symbian PDTF Backup, Editing, Restore & Reset

The full workflow covers listing models, backing up, inspecting, unpacking, rebuilding edited files (`build`), preparing a restore plan (`prepare-restore`), restoring (`restore`), resetting user data (`reset`), and exiting PDTF (`finish`):

```bash
python3 MoapSTool.py sharp pdtf devices --vid VID --pid PID
python3 MoapSTool.py sharp pdtf backup --protocol G5 --device MODEL --vid VID --pid PID --output backups/phone
python3 MoapSTool.py sharp pdtf inspect backups/phone --device MODEL
python3 MoapSTool.py sharp pdtf unpack backups/phone.capture --device MODEL --output backups/unpacked
python3 MoapSTool.py sharp pdtf build backups/phone --device MODEL --output backups/phone-edited
python3 MoapSTool.py sharp pdtf prepare-restore backups/phone-edited --device MODEL --output plans/phone
python3 MoapSTool.py sharp pdtf restore plans/phone --protocol G5 --device MODEL --vid VID --pid PID --yes --output sessions/restore
python3 MoapSTool.py sharp pdtf reset --protocol G5 --device MODEL --vid VID --pid PID --yes
python3 MoapSTool.py sharp pdtf finish --protocol G5 --vid VID --pid PID --output sessions/pdtf-finish
python3 MoapSTool.py fujitsu pdtf backup --device MODEL --vid VID --pid PID --protocol G5 --output backups/MODEL
python3 MoapSTool.py sony pdtf backup --protocol G2 --device MODEL --vid VID --pid PID --output backups/MODEL
```

Use `--select`, `--select-list`, `--selector-file`, or `--id` on `backup` for selective export like `--select 'D:\WcdmaMp\Java\'`, or `--in-pdtf` when the handset is already in PDTF.

* **Directory Layout & Editing**: Backups export plaintext `files/<drive>/...` alongside native records and a manifest; edit existing files inside `files/` and run `pdtf build` to rebuild a standalone backup before `prepare-restore` (`inspect`, `prepare-restore`, and `restore` enforce strict integrity checks).

---

### 3. Offline CP Encoding & Decoding

```bash
python3 MoapSTool.py VENDOR pdtf cpsencode plain.bin --model MODEL --id KEITAIWORLD --output data.cp
python3 MoapSTool.py VENDOR pdtf cpsdecode data.cp --model MODEL --id KEITAIWORLD --output decoded.bin
```

---

### 4. Version Queries & Raw Protocol Exchange

#### Get Software & Hardware Versions

```bash
python3 MoapSTool.py sharp version --protocol G5 --vid VID --pid PID
python3 MoapSTool.py sharp version --protocol G4 --vid VID --pid PID
python3 MoapSTool.py fujitsu version --protocol G5 --vid VID --pid PID
python3 MoapSTool.py sony version --protocol G2 --vid VID --pid PID
```

#### Send & Capture Raw Wire HEX
Add `--ep-out` and `--ep-in` to select explicit USB endpoints, or `--output DIR` to save binary captures:

```bash
python3 MoapSTool.py sharp raw --vid VID --pid PID --protocol G5 "FC 56 42 00 09 F0 0D 00 05 46 30 30 31 0D"
python3 MoapSTool.py fujitsu raw --vid VID --pid PID --protocol G4 FF5556420003C20100FE
```

---

### 5. Production & Debug Flags

#### Sharp Production Flag (`prdflag`)

```bash
python3 MoapSTool.py sharp prdflag --protocol G5 --vid VID --pid PID read
python3 MoapSTool.py sharp prdflag --protocol G5 --vid VID --pid PID on --yes
python3 MoapSTool.py sharp prdflag --protocol G5 --vid VID --pid PID off --yes
python3 MoapSTool.py sharp prdflag --protocol G4 --vid VID --pid PID on --yes
python3 MoapSTool.py sharp prdflag --protocol G4 --vid VID --pid PID off --yes
```

#### Sharp File Manager Activation Key
`--key` accepts `digit0` or `digit9` on G3; G4/G5 also accept `offhook`, `power`, or `shutter`:

```bash
python3 MoapSTool.py sharp filemgrkey --protocol G4 --vid VID --pid PID read
python3 MoapSTool.py sharp filemgrkey --protocol G4 --vid VID --pid PID on --key KEY --yes
python3 MoapSTool.py sharp filemgrkey --protocol G5 --vid VID --pid PID off --yes
```

#### Sharp Debug Flag
```bash
python3 MoapSTool.py sharp dbgflg --protocol G4 --vid VID --pid PID read
python3 MoapSTool.py sharp dbgflg --protocol G4 --vid VID --pid PID on --yes
python3 MoapSTool.py sharp dbgflg --protocol G4 --vid VID --pid PID off --yes
```

#### Fujitsu Debug Flag (`dbgflg`)

```bash
python3 MoapSTool.py fujitsu dbgflg --vid VID --pid PID --protocol G5 read
python3 MoapSTool.py fujitsu dbgflg --vid VID --pid PID --protocol G5 --output backups/debug-on on --yes
python3 MoapSTool.py fujitsu dbgflg --vid VID --pid PID --protocol G5 off --yes
python3 MoapSTool.py fujitsu dbgflg --vid VID --pid PID --protocol G5 restore --backup backups/debug-on --yes
```

---

### 6. Handset File Operations & System Dump

#### Sharp Handset Files

```bash
python3 MoapSTool.py sharp fs --protocol G5 --vid VID --pid PID ls Z:/resource/versions
python3 MoapSTool.py sharp fs --protocol G5 --vid VID --pid PID copy Z:/resource/one.txt E:/backup --yes
python3 MoapSTool.py sharp fs --protocol G5 --vid VID --pid PID delete D:/temp/one.txt --yes
python3 MoapSTool.py sharp fs --protocol G5 --vid VID --pid PID tree Z:/resource E:/tree.txt --yes
```

#### Fujitsu Handset Files & Resumable `Z:` System Dump

```bash
python3 MoapSTool.py fujitsu fs listpartition --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs checkdavailable --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs listdir D:/ --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs listfile D:/file.bin --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs pull D:/file.bin file.bin --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs push local.bin D:/new.bin --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs mkdir D:/newdir --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs delete D:/new.bin --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs setreadonly D:/file.bin on --vid VID --pid PID --protocol G5
python3 MoapSTool.py fujitsu fs --vid VID --pid PID --protocol G4 systemdump --output dumps/system
python3 MoapSTool.py fujitsu fs --vid VID --pid PID --protocol G4 systemdump --output dumps/system --resume
```

#### Sony Ericsson Handset Files

```bash
python3 MoapSTool.py sony fs ls C: --vid VID --pid PID --protocol G2
python3 MoapSTool.py sony fs pull C:/Data/file.bin file.bin --vid VID --pid PID --protocol G2
python3 MoapSTool.py sony fs push local.bin D:/Test/new.bin --vid VID --pid PID --protocol G2
python3 MoapSTool.py sony fs mkdir D:/Test/Sub --vid VID --pid PID --protocol G2
python3 MoapSTool.py sony fs delete D:/Test/new.bin --yes --vid VID --pid PID --protocol G2
python3 MoapSTool.py sony fs errlog error_logs.txt --vid VID --pid PID --protocol G2
```

---

### 7. Raw NV & Memory Read, Dump & Write

```bash
# Sharp
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID read AREA GROUP ITEM OFFSET LENGTH
python3 MoapSTool.py sharp nv --protocol G4 --vid VID --pid PID read AREA GROUP ITEM OFFSET LENGTH
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID write AREA GROUP ITEM OFFSET HEX_BYTES --yes
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID dump --schema SCHEMA.json --output dumps/nv
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID dump --schema SCHEMA.json --output dumps/nv --resume
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID memread 2 ADDRESS COUNT
python3 MoapSTool.py sharp nv --protocol G5 --vid VID --pid PID memdump ADDRESS LENGTH --output memory.bin

# Fujitsu
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 read AREA GROUP ITEM OFFSET LENGTH
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 write AREA GROUP ITEM OFFSET HEX_BYTES --yes
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 dump --table-address 0x100000 --table-count 100 --output dumps/nv
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 memread 2 0x100000 16
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 memdump 0x100000 4096 --output memory.bin
python3 MoapSTool.py fujitsu nv --vid VID --pid PID --protocol G5 memwrite 2 0x100000 HEX_BYTES --yes

# Sony Ericsson
python3 MoapSTool.py sony nv --vid VID --pid PID --protocol G2 read 1 1 1 0 16
python3 MoapSTool.py sony nv --vid VID --pid PID --protocol G2 dump --table-address 0x64AC8124 --output dumps/so906i_nv
python3 MoapSTool.py sony nv --vid VID --pid PID --protocol G2 memread 2 0x64AC8124 16
```
