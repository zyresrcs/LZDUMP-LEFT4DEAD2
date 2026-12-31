# LZ Dump

**LZ Dump** is a personal software development project created to extract and verify the offsets, signatures, interfaces, netvars, and convars of **Left 4 Dead 2**.

The project focuses on delivering a clean console interface, a guided loader, and a report where every single value is marked as **verified** or not, so you can see at a glance what survived a game update.

---

## Features

Current implemented features include:

* Guided loader with centered interface, selector menu, and progress bar.
* Automatic administrator elevation.
* Build identification (timestamp, size, and SHA1 of every game module).
* Signature generation with relocation-aware masking, checked to be unique.
* Interface scan with instance and vtable addresses for every game module.
* Vtable slot verification using the argument byte count of each slot.
* Full netvar dump (every client class, flattened offsets, class ids).
* Full ConVar and ConCommand dump, plus `kbutton_t` resolution (`in_jump`, `in_attack`, ...).
* Entity list, local player, view matrix, and bone data discovery.
* Class layouts for every client class: `layouts.md` (sorted fields, sizes, gaps) and `structs.hpp` (padded C++ structs).
* Dump comparison: `--diff OLD NEW` lists what was added, removed or changed between two game builds.
* Output as `report.md`, `dump.json`, `offsets.hpp`, and separate JSON files.

---

## Quick Start

Double-click `Run.bat` (or run `python loader.py`). The loader will:

1. Ask for administrator rights, needed to read the game process.
2. Ask where Left 4 Dead 2 is installed (auto-detected when possible).
3. Ask where the results will be saved.
4. Ask for a **Full dump** (game running, inside a map) or **Static only** (game closed).

Command line usage is also available:

```
python lz_dump.py
python lz_dump.py --game "D:\Steam\steamapps\common\Left 4 Dead 2" --out dump
python lz_dump.py --static-only
python lz_dump.py --make-sig client.dll 0x109A70
python lz_dump.py --diff dump_old dump_new
```

Requires Python 3.12+ on Windows. There are no external dependencies, and the tool only reads memory: it never writes to the game and never injects anything.

---

## Output

| File | Content |
|---|---|
| `report.md` | Human readable report with a verification column |
| `dump.json` | Everything in one file |
| `offsets.hpp` | C++ constants (netvars, entity list, view matrix, buttons, signatures) |
| `netvars.json` | Every class and netvar |
| `convars.json` | Every ConVar |
| `interfaces.json` | Every interface with instance and vtable RVA |
| `layouts.md` | Every client class: fields sorted by offset, with type, size and gaps |
| `structs.hpp` | Padded C++ structs per class (overlapping or unknown-size fields are left as comments) |
| `diff.md` | Written by `--diff`: build, netvar, signature, convar and interface changes between two dumps |

---

## Future Roadmap & Enhancements

For upcoming development stages, the following improvements are planned:

* More generated signatures for commonly used functions.
* Bit widths for int netvars, so `structs.hpp` can use exact sizes.
* Diff of the full report (verification column) next to the offsets.
* General code improvements and performance optimizations.

---

## Current Project Status

**LZ Dump** is currently under active development and maintenance.

Offsets are tied to the game build recorded in the report. After a game update, run the dumper again. Not affiliated with Valve, and nothing derived from it should be used on VAC-secured servers.

> Future updates will continue improving accuracy, stability, and overall user experience.

---

## Showcase

![LZ Dump Showcase](showcase.png)

---

## Socials

<div align="center">

  <a href="https://discord.com/invite/cs7Jhuqaxd">
    <img src="ic--baseline-discord.png" width="35" height="35" alt="Discord">
  </a>
  &nbsp;
  <a href="https://github.com/zyresrcs">
    <img src="mdi--github.png" width="35" height="35" alt="GitHub">
  </a>
  &nbsp;
  <a href="https://www.roblox.com/users/10701483053/profile">
    <img src="simple-icons--roblox.png" width="35" height="35" alt="Roblox">
  </a>

</div>

---

<p align="center">
  Thanks for checking out <strong>LZ Dump</strong>.
</p>

<p align="center">
  src by l8z4
</p>
