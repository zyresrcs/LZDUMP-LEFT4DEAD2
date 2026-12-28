import ctypes
import os
import shutil
import sys

REPO_URL = "https://github.com/zyresrcs/LZDUMP-LEFT4DEAD2"

BANNER = [
    r'    dMP     dMMMMMP         dMMMMb  dMP dMP dMMMMMMMMb dMMMMb ',
    r'   dMP       .dMP"         dMP VMP dMP dMP dMP"dMP"dMPdMP.dMP ',
    r'  dMP      .dMP"          dMP dMP dMP dMP dMP dMP dMPdMMMMP"  ',
    r' dMP     .dMP"           dMP.aMP dMP.aMP dMP dMP dMPdMP       ',
    r'dMMMMMP dMMMMMP         dMMMMP"  VMMMP" dMP dMP dMPdMP',
]
SHADES = [255, 252, 249, 246, 243]
BANNER_WIDTH = max(len(line) for line in BANNER)
BAR_WIDTH = 50
WINDOW_COLS = 100
WINDOW_LINES = 34
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_GAMES = [
    r"C:\Program Files (x86)\Steam\steamapps\common\Left 4 Dead 2",
    r"C:\Program Files\Steam\steamapps\common\Left 4 Dead 2",
]


def enable_ansi():
    try:
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)
    except Exception:
        pass


def gray(n, text):
    return f"\x1b[38;5;{n}m{text}\x1b[0m"


def width():
    return shutil.get_terminal_size((100, 30)).columns


def margin():
    return max(0, (width() - BANNER_WIDTH) // 2)


def center(text, visible_len=None):
    n = visible_len if visible_len is not None else len(text)
    return " " * max(0, (width() - n) // 2) + text


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def lock_window():
    ctypes.windll.kernel32.SetConsoleTitleW("LZ Dump")
    os.system("mode con: cols=%d lines=%d" % (WINDOW_COLS, WINDOW_LINES))
    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            u = ctypes.windll.user32
            style = u.GetWindowLongW(hwnd, -16)
            style &= ~0x00040000
            style &= ~0x00010000
            u.SetWindowLongW(hwnd, -16, style)
            u.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x27)
    except Exception:
        pass


def elevate():
    script = os.path.abspath(__file__)
    params = " ".join(f'"{a}"' for a in [script] + sys.argv[1:])
    params = f'"{sys.executable}" {params}'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "conhost.exe", params, HERE, 1)
    if rc <= 32:
        print("Administrator rights are required and were not granted.")
        input("Press Enter to exit...")
    sys.exit(0)


def banner():
    os.system("cls")
    pad = " " * margin()
    print()
    for line, shade in zip(BANNER, SHADES):
        print(pad + gray(shade, line.ljust(BANNER_WIDTH)))
    print()
    sub = "Left 4 Dead 2 offset dumper"
    print(center(gray(246, sub), len(sub)))
    rule = "-" * 44
    print(center(gray(240, rule), len(rule)))
    print()


def footer():
    tag = "src by l8z4"
    print()
    print(center(gray(240, tag), len(tag)))
    print()


def shorten(text, limit):
    if len(text) <= limit:
        return text
    keep = (limit - 3) // 2
    return text[:keep] + "..." + text[len(text) - keep:]


def cprint(shade, text):
    print(center(gray(shade, text), len(text)))


def ask(prompt, default=None):
    cprint(252, prompt)
    if default:
        cprint(244, shorten(default, width() - 8))
        cprint(238, "press Enter to use it")
    pad = " " * max(0, (width() - 46) // 2)
    value = input(pad + gray(255, "> ")).strip().strip('"')
    print()
    return value or default


def say(shade, text):
    cprint(shade, text)


def ask_game():
    default = next((p for p in DEFAULT_GAMES if os.path.isfile(os.path.join(p, "left4dead2.exe"))), None)
    while True:
        path = ask("Left 4 Dead 2 folder (containing left4dead2.exe)", default)
        if path and os.path.isfile(os.path.join(path, "left4dead2.exe")):
            return os.path.normpath(path)
        say(244, "left4dead2.exe was not found in that folder, try again.")
        print()
        default = None


def ask_output():
    default = os.path.join(HERE, "dump")
    while True:
        path = ask("Folder where the offsets will be saved", default)
        try:
            os.makedirs(path, exist_ok=True)
            return os.path.normpath(path)
        except OSError as e:
            say(244, f"Cannot use that folder: {e}")
            print()


def select(title, options):
    import msvcrt
    index = 0
    longest = max(len(o) for o in options) + 2
    cprint(252, title)
    cprint(238, "use the arrow keys and press Enter")
    print()
    first = True
    print("\x1b[?25l", end="")
    while True:
        if not first:
            print(f"\x1b[{len(options)}A", end="")
        first = False
        for i, opt in enumerate(options):
            text = ("> " if i == index else "  ") + opt
            text = text.ljust(longest)
            line = gray(255 if i == index else 242, text)
            print("\x1b[2K" + center(line, longest))
        key = msvcrt.getwch()
        if key in ("\r", "\n"):
            break
        if key in ("\x00", "\xe0"):
            code = msvcrt.getwch()
            if code == "H":
                index = (index - 1) % len(options)
            elif code == "P":
                index = (index + 1) % len(options)
        elif key in ("w", "W"):
            index = (index - 1) % len(options)
        elif key in ("s", "S"):
            index = (index + 1) % len(options)
        elif key == "\x03":
            raise KeyboardInterrupt
    print("\x1b[?25h", end="")
    print()
    return index


def ask_mode():
    choice = select("Select a mode", ["Full dump    (game running, inside a map)", "Static only  (reads game files, game can be closed)"])
    return choice == 1


def bar(done, total, label):
    frac = min(1.0, done / total) if total else 1.0
    filled = int(round(BAR_WIDTH * frac))
    line = gray(255, "\u2588" * filled) + gray(238, "\u2591" * (BAR_WIDTH - filled)) + gray(250, f" {int(frac * 100):3d}%")
    print(center(line, BAR_WIDTH + 5))
    print()
    print(center(gray(246, label), len(label)))


def make_progress(total):
    state = {"n": 0}

    def on_stage(label):
        banner()
        bar(state["n"], total, label + "...")
        state["n"] += 1

    return on_stage


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    enable_ansi()
    if not is_admin():
        elevate()
    lock_window()
    sys.path.insert(0, HERE)
    import lz_dump

    banner()
    game = ask_game()
    out = ask_output()
    static_only = ask_mode()
    if not static_only:
        say(252, "Start the game and load into a map.")
        print()
        ask("Press Enter when you are in the map")
    total = lz_dump.STAGES_STATIC if static_only else lz_dump.STAGES_FULL
    lz_dump.VERBOSE = False
    lz_dump.STAGE_CB = make_progress(total)
    print("\x1b[?25l", end="")
    result = None
    error = None
    try:
        result = lz_dump.run(game, out, static_only)
    except Exception as e:
        error = e
    print("\x1b[?25h", end="")

    banner()
    bar(total, total, "Done")
    print()
    if error is not None:
        print(center(gray(244, f"Error: {error}"), len(f"Error: {error}")))
    else:
        ok, bad, fails = result
        for text, shade in ((f"{ok} verified, {bad} failed", 250), (f"Saved to: {out}", 250)):
            print(center(gray(shade, text), len(text)))
        if fails:
            print()
            for section, name, value in fails[:6]:
                text = f"- {section}: {name}"
                text = text if len(text) < width() - 4 else text[: width() - 7] + "..."
                print(center(gray(244, text), len(text)))
    print()
    for text, shade in (("If this tool helped you, please give the repository a star:", 255), (REPO_URL, 250)):
        print(center(gray(shade, text), len(text)))
    footer()
    input(" " * margin() + gray(244, "Press Enter to exit..."))


if __name__ == "__main__":
    main()

# src by l8z4
