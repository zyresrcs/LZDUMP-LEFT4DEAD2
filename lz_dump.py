import argparse, ctypes, ctypes.wintypes as wt, datetime, hashlib, json, os, re, struct, sys, time
DEFAULT_GAMES = ['C:\\Program Files (x86)\\Steam\\steamapps\\common\\Left 4 Dead 2', 'C:\\Program Files\\Steam\\steamapps\\common\\Left 4 Dead 2']
MODULES = {'client.dll': ('left4dead2', 'bin'), 'server.dll': ('left4dead2', 'bin'), 'engine.dll': ('bin',), 'materialsystem.dll': ('bin',), 'vstdlib.dll': ('bin',), 'vguimatsurface.dll': ('bin',), 'inputsystem.dll': ('bin',), 'studiorender.dll': ('bin',), 'launcher.dll': ('bin',), 'datacache.dll': ('bin',), 'vgui2.dll': ('bin',), 'shaderapidx9.dll': ('bin',), 'gameui.dll': ('bin',)}

VERBOSE = True
STAGE_CB = None
STAGES_STATIC = 4
STAGES_FULL = 12
AUTHOR_TAG = 'src by l8z4'


def say(*a):
    if VERBOSE:
        print(*a)


def stage(label):
    if STAGE_CB:
        STAGE_CB(label)


class PE:

    def __init__(self, path):
        self.path = path
        raw = open(path, 'rb').read()
        self.sha1 = hashlib.sha1(raw).hexdigest()
        e = struct.unpack_from('<I', raw, 60)[0]
        assert raw[e:e + 4] == b'PE\x00\x00', 'not a PE'
        nsec, = struct.unpack_from('<H', raw, e + 6)
        self.timestamp, = struct.unpack_from('<I', raw, e + 8)
        optsz, = struct.unpack_from('<H', raw, e + 20)
        opt = e + 24
        assert struct.unpack_from('<H', raw, opt)[0] == 267, 'x86 (PE32) only'
        self.base, = struct.unpack_from('<I', raw, opt + 28)
        self.size, = struct.unpack_from('<I', raw, opt + 56)
        self.img = bytearray(self.size)
        hdr, = struct.unpack_from('<I', raw, opt + 60)
        self.img[:hdr] = raw[:hdr]
        self.sections = []
        sec = opt + optsz
        for _ in range(nsec):
            name = raw[sec:sec + 8].rstrip(b'\x00').decode('latin1')
            vs, va, rs, ro = struct.unpack_from('<IIII', raw, sec + 8)
            ch, = struct.unpack_from('<I', raw, sec + 36)
            n = min(vs or rs, rs)
            self.img[va:va + n] = raw[ro:ro + n]
            self.sections.append((name, va, vs or rs, ch))
            sec += 40
        self.relocs = set()
        rrva, rsz = struct.unpack_from('<II', raw, opt + 96 + 8 * 5)
        p = rrva
        while rrva and p < rrva + rsz:
            page, blk = struct.unpack_from('<II', self.img, p)
            if blk < 8:
                break
            for i in range((blk - 8) // 2):
                w, = struct.unpack_from('<H', self.img, p + 8 + i * 2)
                if w >> 12 == 3:
                    self.relocs.add(page + (w & 4095))
            p += blk
        self.exports = {}
        erva, esz = struct.unpack_from('<II', raw, opt + 96)
        if erva:
            try:
                nn, = struct.unpack_from('<I', self.img, erva + 24)
                fn, no = struct.unpack_from('<II', self.img, erva + 28)
                an, = struct.unpack_from('<I', self.img, erva + 32)
                for i in range(nn):
                    nrva, = struct.unpack_from('<I', self.img, fn + i * 4)
                    ordi, = struct.unpack_from('<H', self.img, no + i * 2)
                    frva, = struct.unpack_from('<I', self.img, an + ordi * 4)
                    self.exports[self.cstr(nrva)] = frva
            except struct.error:
                pass

    def cstr(self, rva, n=256):
        e = self.img.find(b'\x00', rva, rva + n)
        return bytes(self.img[rva:e]).decode('latin1')

    def u32(self, rva):
        return struct.unpack_from('<I', self.img, rva)[0]

    def is_code(self, rva):
        for _, va, sz, ch in self.sections:
            if va <= rva < va + sz:
                return bool(ch & 536870912)
        return False

def mask_bytes(pe, rva, length):
    b = bytes(pe.img[rva:rva + length])
    mask = [True] * len(b)
    for i in range(len(b) - 3):
        if rva + i in pe.relocs:
            for k in range(4):
                mask[i + k] = False
    i = 0
    while i < len(b) - 4:
        if b[i] in (232, 233) and all(mask[i + 1:i + 5]):
            for k in range(1, 5):
                mask[i + k] = False
            i += 5
            continue
        if b[i] == 15 and 128 <= b[i + 1] <= 143 and (i + 6 <= len(b)):
            for k in range(2, 6):
                mask[i + k] = False
            i += 6
            continue
        i += 1
    return (b, mask)

def pat_to_regex(pat):
    return re.compile(b''.join((b'.' if t == '??' else re.escape(bytes([int(t, 16)])) for t in pat.split())), re.S)

def find_all(img, pat):
    return [m.start() for m in pat_to_regex(pat).finditer(bytes(img))] if isinstance(pat, str) else []

def make_signature(pe, rva, min_len=16, max_len=96):
    img = bytes(pe.img)
    for length in range(min_len, max_len + 1, 4):
        b, mask = mask_bytes(pe, rva, length)
        pat = ' '.join(('%02X' % x if m else '??' for x, m in zip(b, mask)))
        if sum(mask) < 10:
            continue
        hits = [m.start() for m in pat_to_regex(pat).finditer(img)]
        if len(hits) == 1 and hits[0] == rva:
            return pat
    return None
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

class _ME32(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('th32ModuleID', wt.DWORD), ('th32ProcessID', wt.DWORD), ('GlblcntUsage', wt.DWORD), ('ProccntUsage', wt.DWORD), ('modBaseAddr', ctypes.c_void_p), ('modBaseSize', wt.DWORD), ('hModule', wt.HMODULE), ('szModule', ctypes.c_char * 256), ('szExePath', ctypes.c_char * 260)]

class _PE32(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD), ('th32DefaultHeapID', ctypes.c_void_p), ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD), ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD), ('szExeFile', ctypes.c_char * 260)]

class Proc:

    def __init__(self, exe=b'left4dead2.exe'):
        snap = k32.CreateToolhelp32Snapshot(2, 0)
        e = _PE32()
        e.dwSize = ctypes.sizeof(e)
        self.pid = None
        ok = k32.Process32First(snap, ctypes.byref(e))
        while ok:
            if e.szExeFile.lower() == exe:
                self.pid = e.th32ProcessID
                break
            ok = k32.Process32Next(snap, ctypes.byref(e))
        k32.CloseHandle(snap)
        if not self.pid:
            raise RuntimeError('left4dead2.exe is not running')
        self.h = k32.OpenProcess(1040, False, self.pid)
        if not self.h:
            raise RuntimeError('OpenProcess failed (run as administrator)')

    def modules(self):
        snap = k32.CreateToolhelp32Snapshot(8 | 16, self.pid)
        e = _ME32()
        e.dwSize = ctypes.sizeof(e)
        out = {}
        ok = k32.Module32First(snap, ctypes.byref(e))
        while ok:
            out[e.szModule.decode().lower()] = (e.modBaseAddr, e.modBaseSize)
            ok = k32.Module32Next(snap, ctypes.byref(e))
        k32.CloseHandle(snap)
        return out

    def read(self, addr, n):
        buf = (ctypes.c_char * n)()
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value != n:
            return None
        return buf.raw

    def u32(self, a):
        b = self.read(a, 4)
        return None if b is None else struct.unpack('<I', b)[0]

    def cstr(self, a, maxlen=160):
        if not a:
            return None
        b = self.read(a, maxlen)
        if b is None:
            b = b''
            for i in range(maxlen):
                c = self.read(a + i, 1)
                if c is None:
                    break
                b += c
        e = b.find(b'\x00')
        if e < 1:
            return None
        try:
            t = b[:e].decode('ascii')
        except UnicodeDecodeError:
            return None
        return t if t.isprintable() else None

class Report:

    def __init__(self):
        self.items = []
        self.data = {}

    def add(self, section, name, value, verified, how=''):
        self.items.append((section, name, value, verified, how))
        mark = 'OK ' if verified is True else '-- ' if verified is None else 'FAIL'
        say(f'  [{mark}] {section}: {name} = {value}   {how}')

    def md(self, build):
        L = ['# LZ Dump report', '', f'Generated: {datetime.datetime.now():%Y-%m-%d %H:%M}', '', '## Build', '']
        for k, v in build.items():
            L.append(f'- **{k}**: `{v}`')
        sec = None
        for s, n, v, ok, how in self.items:
            if s != sec:
                sec = s
                L += ['', f'## {s}', '', '| item | value | verified | how |', '|---|---|---|---|']
            L.append(f'| {n} | `{v}` | {('YES' if ok is True else 'n/a' if ok is None else 'NO')} | {how} |')
        L += ['', AUTHOR_TAG]
        return '\n'.join(L) + '\n'

THUNK = re.compile(b'\\x8B\\x0D.{4}\\x8B\\x01\\x8B[\\x50\\x90].{1,4}?\\xFF\\xE2', re.S)


def ret_imm(code):
    if THUNK.match(code[:16]):
        return 0
    end = code.find(b'\xcc\xcc\xcc\xcc')
    if end > 0:
        code = code[:end]
    rets = [m.group(1)[0] for m in re.finditer(b'\\xC2([\\x00-\\xFF])\\x00', code)]
    if rets:
        return max(set(rets), key=rets.count)
    return 0 if b'\xc3' in code else None
KNOWN_SIGS = {'client.dll': {'CGlowProperty::SetGlowType (this=entity+glow, int type; registers the object in CGlowManager)': '55 8B EC 53 8B 5D 08 56 57 8B F9 39 5F 04 8D 77 04 74 0D 8B 46 FC 8B 10 8D 4E FC 56 FF D2 89 1E 8B 36 85 F6 74 1A 4E 83 FE 02 77 25 57 E8', 'CGlowProperty::CopyFrom (src, dst)': '55 8B EC 8B 45 08 53 8B 5D 0C 56 57 8B 78 04 39 7B 04 8D 73 04 74 0D 8B 56 FC 8B 02 8D 4E FC 56 FF D0 89 3E 8B 36 85 F6 74 18 4E 83 FE 02 77 23 53 E8'}}

def rtti_vtable(pe, class_name):
    td = pe.img.find(b'.?AV' + class_name.encode() + b'@@\x00')
    if td < 0:
        return None
    td_va = pe.base + td - 8
    for m in re.finditer(re.escape(struct.pack('<III', 0, 0, 0) + struct.pack('<I', td_va)), bytes(pe.img)):
        col = m.start()
        if struct.unpack_from('<I', pe.img, col + 4)[0] != 0:
            continue
        col_va = pe.base + col
        for v in re.finditer(re.escape(struct.pack('<I', col_va)), bytes(pe.img)):
            return v.start() + 4
    return None

def static_phase(rep, files, build):
    say('\n== STATIC ==')
    stage('Reading game files')
    pes = {}
    for name, path in files.items():
        if not os.path.isfile(path):
            continue
        try:
            pe = PE(path)
        except Exception as e:
            say('  skip', name, e)
            continue
        pes[name] = pe
        build[name] = f'ts={datetime.datetime.fromtimestamp(pe.timestamp, datetime.timezone.utc):%Y-%m-%d %H:%M} size=0x{pe.size:X} sha1={pe.sha1[:16]}'
    stage('Verifying signatures')
    for mod, sigs in KNOWN_SIGS.items():
        pe = pes.get(mod)
        if not pe:
            continue
        for name, pat in sigs.items():
            hits = find_all(pe.img, pat)
            rva = hits[0] if len(hits) == 1 else None
            rep.add('Signatures (' + mod + ')', name, f'rva 0x{rva:X}' if rva is not None else f'{len(hits)} matches', len(hits) == 1, 'unique match in the on-disk image')
            rep.data.setdefault('signatures', {})[name] = {'module': mod, 'pattern': pat, 'rva': rva, 'unique': len(hits) == 1}
    stage('Verifying vtables')
    pe = pes.get('materialsystem.dll')
    if pe:
        vt = rtti_vtable(pe, 'CMaterial')
        if vt is not None:
            exp = {27: ('AlphaModulate', 4), 28: ('ColorModulate', 12), 29: ('SetMaterialVarFlag', 8)}
            for i, (nm, r) in exp.items():
                fn = pe.u32(vt + i * 4) - pe.base
                got = ret_imm(bytes(pe.img[fn:fn + 1024]))
                rep.add('Vtables (static, RTTI)', f'IMaterial[{i}] {nm}', f'rva 0x{fn:X} ret {got}', got == r, f'CMaterial vtable 0x{vt:X}, expect ret {r}')
                rep.data.setdefault('vtables', {})[f'IMaterial[{i}]'] = {'name': nm, 'rva': fn}
        else:
            rep.add('Vtables (static, RTTI)', 'CMaterial vtable', 'not found', False, 'RTTI lookup')
    pe = pes.get('engine.dll')
    if pe:
        vt = rtti_vtable(pe, 'CModelRender')
        if vt is not None:
            exp = {0: ('DrawModel', 48), 1: ('ForcedMaterialOverride', 8), 18: ('DrawModelSetup', 12), 19: ('DrawModelExecute', 12)}
            for i, (nm, r) in exp.items():
                fn = pe.u32(vt + i * 4) - pe.base
                got = ret_imm(bytes(pe.img[fn:fn + 6144]))
                rep.add('Vtables (static, RTTI)', f'IVModelRender[{i}] {nm}', f'rva 0x{fn:X} ret {got}', got == r, f'CModelRender vtable 0x{vt:X}, expect ret {r}')
                rep.data.setdefault('vtables', {})[f'IVModelRender[{i}]'] = {'name': nm, 'rva': fn}
    return pes
IFACE_RE = re.compile(b'(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{2,45}\\d{3})\\0')
RECV_TYPES = {0: 'int', 1: 'float', 2: 'vector', 3: 'vectorxy', 4: 'string', 5: 'array', 6: 'datatable', 7: 'int64'}

def scan_interfaces(proc, mods, rep):
    out = {}
    for mname, (base, size) in mods.items():
        if mname not in MODULES:
            continue
        mem = proc.read(base, size)
        if mem is None:
            mem = b''.join((proc.read(base + o, min(65536, size - o)) or b'\x00' * min(65536, size - o) for o in range(0, size, 65536)))
        for m in IFACE_RE.finditer(mem):
            nm = m.group(1).decode()
            if nm.startswith('Steam'):
                continue
            pat = struct.pack('<I', base + m.start(1))
            j = mem.find(pat)
            while j >= 0:
                if j % 4 == 0 and j >= 4:
                    fn = struct.unpack_from('<I', mem, j - 4)[0]
                    code = proc.read(fn, 6) if base <= fn < base + size else None
                    if code and code[0] == 184 and (code[5] == 195):
                        inst = struct.unpack_from('<I', code, 1)[0]
                        vt = proc.u32(inst) if inst else None
                        out.setdefault(mname, {})[nm] = {'instance': inst, 'vtable': vt, 'reg_rva': j - 4}
                        break
                j = mem.find(pat, j + 1)
    total = sum((len(v) for v in out.values()))
    rep.add('Interfaces', 'interfaces with createFn `mov eax, imm; ret`', total, total > 0, 'InterfaceReg scan in every game module')
    return out

def method_table(proc, vt, base, size, n=48):
    res = []
    for i in range(n):
        fn = proc.u32(vt + i * 4)
        if fn is None or not base <= fn < base + size:
            break
        code = proc.read(fn, 6144) or proc.read(fn, 768) or b''
        res.append({'index': i, 'rva': fn - base, 'ret': ret_imm(code)})
    return res

def check_vtables(proc, mods, ifaces, rep):

    def vt_of(mod, name):
        d = ifaces.get(mod, {}).get(name)
        return (d['vtable'], mods[mod]) if d and d['vtable'] else (None, (0, 0))
    checks = [('engine.dll', 'VEngineModel016', 'IVModelRender', {0: ('DrawModel', 48), 1: ('ForcedMaterialOverride', 8), 19: ('DrawModelExecute', 12)}), ('materialsystem.dll', 'VMaterialSystem080', 'IMaterialSystem', {71: ('FindMaterial', 16)}), ('engine.dll', 'VEngineRenderView013', 'IVRenderView', {9: ('SceneEnd (no args)', 0)})]
    tables = {}
    for mod, iname, label, exp in checks:
        vt, (base, size) = vt_of(mod, iname)
        if not vt:
            rep.add('Vtables (live)', f'{label} ({iname})', 'interface missing', False, mod)
            continue
        tab = method_table(proc, vt, base, size, 100)
        tables[label] = tab
        for i, (nm, r) in exp.items():
            e = tab[i] if i < len(tab) else None
            got = e['ret'] if e else None
            rep.add('Vtables (live)', f'{label}[{i}] {nm}', f'rva 0x{e['rva']:X} ret {got}' if e else 'n/a', bool(e) and got == r, f'expect ret {r} ({iname} @ {mod})')
    return tables

def scan_client_classes(proc, base, size):
    mem = proc.read(base, size)
    if mem is None:
        mem = b''.join((proc.read(base + o, min(65536, size - o)) or b'\x00' * min(65536, size - o) for o in range(0, size, 65536)))
    n = len(mem) // 4
    words = struct.unpack('<%dI' % n, mem[:n * 4])
    inmod = lambda v: base <= v < base + size
    classes = {}
    for i in range(n - 6):
        nm, tb, nx, cid = (words[i + 2], words[i + 3], words[i + 4], words[i + 5])
        if not (inmod(nm) and tb and (cid < 4096) and (nx == 0 or inmod(nx)) and inmod(words[i]) and (words[i + 1] == 0 or inmod(words[i + 1]))):
            continue
        s = proc.cstr(nm)
        if not s or not re.fullmatch('[A-Za-z_][A-Za-z0-9_]{2,60}', s):
            continue
        tn = proc.cstr(proc.u32(tb + 12) or 0)
        if tn and tn.startswith('DT_'):
            classes[base + i * 4] = (s, cid, tb)
    return classes

def dump_netvars(proc, classes):
    tcache = {}

    def stride_of(props, cnt):
        for st in (60, 56, 64, 52, 68):
            if all((proc.cstr(proc.u32(props + j * st) or 0) for j in range(min(cnt, 6)))):
                return st
        return 60

    def table(tb):
        if tb in tcache:
            return tcache[tb]
        props, cnt = (proc.u32(tb), proc.u32(tb + 4))
        info = {'name': proc.cstr(proc.u32(tb + 12) or 0) or '?', 'props': []}
        tcache[tb] = info
        if not props or cnt is None or cnt > 4000:
            return info
        st = stride_of(props, cnt) if cnt else 60
        for j in range(cnt):
            raw = proc.read(props + j * st, st)
            if raw is None:
                break
            nm, typ = struct.unpack_from('<Ii', raw, 0)
            dt, off = struct.unpack_from('<II', raw, 40)
            info['props'].append((proc.cstr(nm) or '?', typ, dt, off))
        return info

    def flat(tb, base_off=0, depth=0):
        out = []
        if depth > 12:
            return out
        for pname, typ, dt, off in table(tb)['props']:
            if pname == 'baseclass' and dt:
                out += flat(dt, base_off, depth + 1)
            elif typ == 6 and dt:
                if not (pname.isdigit() or pname == 'lastcmd'):
                    out += flat(dt, base_off + off, depth + 1)
            elif typ == 5 or pname.isdigit():
                continue
            else:
                out.append((pname, base_off + off, RECV_TYPES.get(typ, str(typ))))
        return out
    result = {}
    for addr, (cname, cid, tb) in sorted(classes.items(), key=lambda kv: kv[1][1]):
        d = {}
        for pname, off, typ in flat(tb):
            d.setdefault(pname, {'offset': off, 'type': typ})
        result[cname] = {'table': table(tb)['name'], 'class_id': cid, 'client_class_rva': None, 'props': d}
    return result

def walk_concommands(proc, mods, rep):
    cb, cs = mods['client.dll']
    mem = proc.read(cb, cs)
    inmods = lambda v: any((b <= v < b + s for b, s in mods.values()))
    seed = None
    for name in (b'cl_mouseenable', b'sv_cheats', b'cl_showfps'):
        for m in re.finditer(re.escape(name) + b'\x00', mem):
            pat = struct.pack('<I', cb + m.start())
            for mm in re.finditer(re.escape(pat), mem):
                if mm.start() >= 12 and mm.start() % 4 == 0:
                    o = cb + mm.start() - 12
                    if (proc.u32(o + 8) or 0) & 255 == 1 and inmods(proc.u32(o) or 0):
                        seed = o
                        break
            if seed:
                break
        if seed:
            break
    if not seed:
        rep.add('ConVars / commands', 'ConCommandBase list', 'no seed found', False, '')
        return ({}, {})
    objs = {}

    def walk(o):
        n = 0
        while o and n < 20000 and (o not in objs):
            nm = proc.cstr(proc.u32(o + 12) or 0)
            if not nm:
                break
            iscvar = proc.u32(o + 28) == o
            objs[o] = {'name': nm, 'kind': 'convar' if iscvar else 'command', 'flags': proc.u32(o + 20)}
            o = proc.u32(o + 4)
            n += 1
    walk(seed)
    ccount = len(objs)
    for name in (b'+jump', b'+attack', b'cl_glow_force', b'sv_glowenable', b'mat_wireframe', b'net_graph'):
        for mod in ('client.dll', 'engine.dll'):
            b, s = mods[mod]
            mm = proc.read(b, s) if mod != 'client.dll' else mem
            if mm is None:
                continue
            for m in re.finditer(re.escape(name) + b'\x00', mm):
                pat = struct.pack('<I', b + m.start())
                for r in re.finditer(re.escape(pat), mm):
                    if r.start() >= 12 and r.start() % 4 == 0:
                        o = b + r.start() - 12
                        if (proc.u32(o + 8) or 0) & 255 == 1 and inmods(proc.u32(o) or 0):
                            walk(o)
    convars, commands = ({}, {})
    for o, d in objs.items():
        mod = next((mn for mn, (b, s) in mods.items() if b <= o < b + s), None)
        base = mods[mod][0] if mod else 0
        if d['kind'] == 'convar':
            dflt = proc.cstr(proc.u32(o + 32) or 0)
            convars[d['name']] = {'module': mod, 'rva': o - base if mod else None, 'flags': d['flags'], 'default': dflt, 'int': proc.u32(o + 48)}
        else:
            commands[d['name']] = {'module': mod, 'rva': o - base if mod else None, 'flags': d['flags'], 'callback': proc.u32(o + 24), 'obj': o}
    rep.add('ConVars / commands', 'ConVars found', len(convars), len(convars) > 100, 'ConCommandBase m_pNext walk (vtable @+0x18 / parent==self)')
    rep.add('ConVars / commands', 'ConCommands found', len(commands), len(commands) > 50, '')
    return (convars, commands)

def dump_kbuttons(proc, mods, commands, rep):
    cb, cs = mods['client.dll']
    out = {}
    for name, c in sorted(commands.items()):
        if not name.startswith('+') or c['module'] != 'client.dll':
            continue
        code = proc.read(c['callback'], 64) if c['callback'] else None
        if not code:
            continue
        for i in range(58):
            if code[i] == 104:
                imm = struct.unpack_from('<I', code, i + 1)[0]
                if cb <= imm < cb + cs:
                    st = proc.u32(imm + 8)
                    ok = st is not None and st < 16 and ((proc.u32(imm) or 0) < 4096)
                    out[name[1:]] = {'rva': imm - cb, 'state_rva': imm - cb + 8, 'verified': ok}
                    break
    good = sum((1 for v in out.values() if v['verified']))
    rep.add('Input (kbutton_t)', '+commands resolved to kbutton_t', f'{len(out)} ({good} verified)', good > 5, 'push offset kbutton in the +command callback; state at +8')
    for nm in ('jump', 'attack', 'attack2', 'forward', 'moveleft', 'duck', 'use', 'reload'):
        if nm in out:
            rep.add('Input (kbutton_t)', f'in_{nm}', f'client+0x{out[nm]['rva']:X} (state +8)', out[nm]['verified'], 'write 5=+down 4=release')
    return out

def find_view_matrix(proc, mods, eye, aspect):
    eb, es = mods['engine.dll']
    import array
    best = None
    mem = proc.read(eb, es)
    if mem is None:
        return None
    n = len(mem) // 4
    f = array.array('f')
    f.frombytes(mem[:n * 4])
    ex, ey, ez = eye
    for i in range(0, n - 16):
        for T in (False, True):
            a, b, c, w = (f[i + 12], f[i + 13], f[i + 14], f[i + 15]) if not T else (f[i + 3], f[i + 7], f[i + 11], f[i + 15])
            nn = a * a + b * b + c * c
            if not 0.7 < nn < 1.3 or abs(a * ex + b * ey + c * ez + w) > 4.0:
                continue
            m = [f[i + k] for k in range(16)] if not T else [f[i + k % 4 * 4 + k // 4] for k in range(16)]
            n0 = (m[0] ** 2 + m[1] ** 2 + m[2] ** 2) ** 0.5
            n1 = (m[4] ** 2 + m[5] ** 2 + m[6] ** 2) ** 0.5
            n3 = (m[12] ** 2 + m[13] ** 2 + m[14] ** 2) ** 0.5
            if n0 < 0.2 or n1 < 0.2 or n3 < 0.85 or (n3 > 1.15):
                continue
            dot = lambda u, v: sum((x * y for x, y in zip(u, v)))
            if abs(dot(m[0:3], m[12:15])) / (n0 * n3) > 0.05 or abs(dot(m[4:7], m[12:15])) / (n1 * n3) > 0.05 or abs(dot(m[0:3], m[4:7])) / (n0 * n1) > 0.05:
                continue
            if abs(n1 / n0 - aspect) > aspect * 0.04:
                continue
            err = abs(a * ex + b * ey + c * ez + w)
            if best is None or err < best[0]:
                best = (err, i * 4, T)
    return best

def live_phase(rep, proc, mods, build):
    say('\n== LIVE ==')
    for m in ('client.dll', 'engine.dll', 'materialsystem.dll'):
        if m not in mods:
            rep.add('Process', m, 'not loaded', False, '')
            return {}
    out = {'pid': proc.pid, 'modules': {k: {'base': v[0], 'size': v[1]} for k, v in mods.items() if k in MODULES}}
    cb, cs = mods['client.dll']
    eb, es = mods['engine.dll']
    rep.add('Process', 'left4dead2.exe', f'pid {proc.pid}, client 0x{cb:X}, engine 0x{eb:X}', True, '')
    stage('Scanning interfaces')
    ifaces = scan_interfaces(proc, mods, rep)
    out['interfaces'] = {m: {n: {'instance_rva': d['instance'] - mods[m][0] if mods[m][0] <= d['instance'] < mods[m][0] + mods[m][1] else None, 'vtable_rva': d['vtable'] - mods[m][0] if d['vtable'] and mods[m][0] <= d['vtable'] < mods[m][0] + mods[m][1] else None} for n, d in v.items()} for m, v in ifaces.items()}
    stage('Checking vtables')
    tables = check_vtables(proc, mods, ifaces, rep)
    out['vtable_tables'] = tables
    stage('Dumping netvars')
    classes = scan_client_classes(proc, cb, cs)
    rep.add('Netvars', 'ClientClass structures', len(classes), len(classes) > 150, 'client.dll image scan: createFn/name/RecvTable*/next/classID')
    nv = dump_netvars(proc, classes)
    for addr, (cn, cid, tb) in classes.items():
        nv[cn]['client_class_rva'] = addr - cb
    out['netvars'] = nv
    tp = nv.get('CTerrorPlayer', {}).get('props', {})
    for k in ('m_iHealth', 'm_fFlags', 'm_iTeamNum', 'm_vecOrigin', 'm_lifeState', 'm_nTickBase', 'm_iGlowType', 'm_glowColorOverride', 'm_hActiveWeapon', 'm_survivorCharacter', 'm_zombieClass'):
        rep.add('Netvars', f'CTerrorPlayer::{k}', f'0x{tp[k]['offset']:X}' if k in tp else 'missing', k in tp, 'RecvTable walk')
    stage('Walking convars and commands')
    convars, commands = walk_concommands(proc, mods, rep)
    out['convars'] = convars
    out['commands'] = {k: {kk: vv for kk, vv in v.items() if kk != 'obj'} for k, v in commands.items()}
    stage('Resolving input buttons')
    out['kbuttons'] = dump_kbuttons(proc, mods, commands, rep)
    stage('Locating entities')
    ci = ifaces.get('client.dll', {}).get('VClientEntityList003')
    ent_array = local = None
    if ci:
        inst = ci['instance']
        vt = ci['vtable']
        fn = proc.u32(vt)
        code = proc.read(fn, 48) or b''
        i = code.find(b'\x8bD\xc1')
        disp = code[i + 3] if i >= 0 else None
        if disp:
            ent_array = inst + disp
            n = sum((1 for k in range(1, 64) if (proc.u32(ent_array + k * 8) or 0) > 65536))
            rep.add('Entity system', 'CClientEntityList array offset', f'inst + 0x{disp:X}, stride 8 (IClientNetworkable*, serial)', n > 0, f'parsed from GetClientNetworkable code (mov eax,[ecx+eax*8+disp]); {n} entries in first 64')
            out['entity_list'] = {'instance_rva': inst - cb, 'array_disp': disp, 'stride': 8, 'networkable_offset': 8, 'renderable_offset': 4}
    classname = {}
    if ent_array:
        votes = {}
        ents = []
        for i in range(1, 2048):
            nptr = proc.u32(ent_array + i * 8)
            if nptr and nptr > 65544:
                ents.append((i, nptr - 8))
        for i, e in ents[:200]:
            vt = proc.u32(e + 8)
            for idx in range(0, 10):
                fn = proc.u32(vt + idx * 4) if vt else None
                code = proc.read(fn, 6) if fn else None
                if code and code[0] == 184 and (code[5] == 195) and (struct.unpack_from('<I', code, 1)[0] in classes):
                    votes[idx] = votes.get(idx, 0) + 1
        gi = max(votes, key=votes.get) if votes else None
        rep.add('Entity system', 'IClientNetworkable::GetClientClass index', gi, gi is not None, f'votes {votes}')
        out.setdefault('entity_list', {})['get_client_class_index'] = gi
        tickoff = tp.get('m_nTickBase', {}).get('offset')
        for i, e in ents[:64]:
            if tickoff and proc.u32(e + tickoff):
                local = (i, e)
                break
        if local:
            vt = proc.u32(local[1] + 8)
            cc = struct.unpack_from('<I', proc.read(proc.u32(vt + gi * 4), 6), 1)[0] if gi is not None else None
            cname = classes.get(cc, ('?',))[0]
            hp = proc.u32(local[1] + tp['m_iHealth']['offset']) if 'm_iHealth' in tp else None
            rep.add('Entity system', 'local player', f'index {local[0]} ({cname}), health {hp}', cname in ('CTerrorPlayer',) and hp is not None and (0 < hp <= 1000), 'the only player entity with non-zero m_nTickBase (LocalPlayerExclusive data)')
            rvt = proc.u32(local[1] + 4)
            fn = proc.u32(rvt + 9 * 4)
            code = proc.read(fn, 1536) or b''
            r = ret_imm(code)
            rep.add('Entity system', 'IClientRenderable::DrawModel slot', f'index 9 -> rva 0x{fn - cb:X} ret {r}', r == 8, 'DrawModel(int flags, const RenderableInstance_t&) = 2 args')
            out['entity_list']['renderable_drawmodel_index'] = 9
            raw = proc.read(local[1], 768)
            ox, oy, oz = struct.unpack_from('<3f', raw, tp['m_vecOrigin']['offset'])
            vz = struct.unpack('<f', proc.read(local[1] + nv['CTerrorPlayer']['props'].get('m_vecViewOffset[2]', {'offset': 252})['offset'], 4))[0]
            hw = ctypes.windll.user32.FindWindowW('Valve001', None)
            rc = wt.RECT()
            ctypes.windll.user32.GetClientRect(hw, ctypes.byref(rc))
            aspect = rc.right / max(1, rc.bottom)
            stage('Finding view matrix')
            res = find_view_matrix(proc, mods, (ox, oy, oz + vz), aspect)
            if res:
                err, off, T = res
                rep.add('View matrix', 'world-to-screen matrix', f'engine+0x{off:X}, transposed={T}', True, f'w-row unit, orthogonal rows, row1/row0 == aspect {aspect:.3f}, |w.eye|={err:.2f}')
                out['view_matrix'] = {'module': 'engine.dll', 'rva': off, 'transposed': T, 'layout': 'row-major 4x4 float; x=(m0..m3), y=(m4..m7), w=(m12..m15)'}
            else:
                rep.add('View matrix', 'world-to-screen matrix', 'not found', False, 'stand in a map, alive')
        stage('Detecting bones')
        out['bones'] = detect_bones(proc, ents, classes, gi, tp, rep)
    return out

def detect_bones(proc, ents, classes, gi, tp, rep):
    votes = {}
    tested = 0
    ofs = tp.get('m_vecOrigin', {}).get('offset', 292)
    for i, e in ents:
        vt = proc.u32(e + 8)
        fn = proc.u32(vt + gi * 4) if vt and gi is not None else None
        code = proc.read(fn, 6) if fn else None
        if not (code and code[0] == 184):
            continue
        cn = classes.get(struct.unpack_from('<I', code, 1)[0], ('',))[0]
        if cn not in ('CTerrorPlayer', 'SurvivorBot', 'Infected', 'Hunter', 'Smoker', 'Boomer', 'Tank', 'Witch', 'Jockey', 'Charger', 'Spitter'):
            continue
        blk = proc.read(e, 13312)
        if not blk:
            continue
        org = struct.unpack_from('<3f', blk, ofs)
        tested += 1
        for k in range(512, 13312 - 16, 4):
            ptr, alloc, _, size = struct.unpack_from('<IIII', blk, k)
            if ptr < 65536 or ptr & 3 or (not 8 <= size <= 300) or (not size <= alloc < 4096):
                continue
            mats = proc.read(ptr, 48 * 8)
            if not mats:
                continue
            ok = 0
            for q in range(8):
                m = struct.unpack_from('<12f', mats, q * 48)
                if any((x != x or abs(x) > 100000.0 for x in m)):
                    ok = -99
                    break
                if all((0.9 < m[a] ** 2 + m[a + 1] ** 2 + m[a + 2] ** 2 < 1.1 for a in (0, 4, 8))) and abs(m[3] - org[0]) < 130 and (abs(m[7] - org[1]) < 130) and (-30 < m[11] - org[2] < 140):
                    ok += 1
            if ok >= 6:
                votes[k] = votes.get(k, 0) + 1
        if tested >= 10:
            break
    if not votes:
        rep.add('Bones', 'CUtlVector<matrix3x4_t> offset', 'not found', False, 'needs survivors/infected on screen')
        return {}
    k = max(votes, key=votes.get)
    rep.add('Bones', 'm_CachedBoneData (CUtlVector<matrix3x4_t>) in C_BaseAnimating', f'entity+0x{k:X}', votes[k] >= 3, f'ptr,alloc,grow,size layout; {votes[k]}/{tested} entities matched orthonormal matrices near origin')
    return {'cached_bone_data_offset': k, 'layout': 'ptr @+0, alloc @+4, grow @+8, size @+12; matrix3x4 (48 bytes); translation at floats [3],[7],[11]'}
HPP_HEAD = '#pragma once\n#include <cstddef>\n\nnamespace l4d2 {\n'

def write_outputs(outdir, rep, build, static_data, live):
    os.makedirs(outdir, exist_ok=True)
    data = {'build': build, 'static': rep.data, 'live': live, 'src': 'by l8z4'}
    json.dump(data, open(os.path.join(outdir, 'dump.json'), 'w'), indent=1, default=str)
    open(os.path.join(outdir, 'report.md'), 'w', encoding='utf-8').write(rep.md(build))
    if live.get('netvars'):
        json.dump({**live['netvars'], '_src': 'by l8z4'}, open(os.path.join(outdir, 'netvars.json'), 'w'), indent=1)
        json.dump({**live.get('convars', {}), '_src': 'by l8z4'}, open(os.path.join(outdir, 'convars.json'), 'w'), indent=1)
        json.dump({**live.get('interfaces', {}), '_src': 'by l8z4'}, open(os.path.join(outdir, 'interfaces.json'), 'w'), indent=1)
        try:
            import lz_extras
            lz_extras.write_layouts(outdir, live['netvars'])
        except Exception as e:
            say('layouts skipped:', e)
    L = [HPP_HEAD]
    nv = live.get('netvars', {})
    L.append('namespace netvars {')
    for cname in ('CTerrorPlayer', 'CBaseAnimating', 'CBaseEntity', 'CBaseCombatWeapon', 'CWeaponSpawn'):
        c = nv.get(cname)
        if not c:
            continue
        L.append(f'  namespace {cname} {{')
        for k, v in sorted(c['props'].items(), key=lambda kv: kv[1]['offset']):
            if re.fullmatch('[A-Za-z_]\\w*', k):
                L.append(f'    constexpr std::ptrdiff_t {k} = 0x{v['offset']:X};')
        L.append('  }')
    L.append('}\n')
    el = live.get('entity_list', {})
    if el:
        L.append('namespace entity_list {')
        for k in ('instance_rva', 'array_disp', 'stride', 'networkable_offset', 'renderable_offset', 'get_client_class_index', 'renderable_drawmodel_index'):
            if k in el and el[k] is not None:
                L.append(f'  constexpr std::ptrdiff_t {k} = 0x{el[k]:X};')
        L.append('}\n')
    vm = live.get('view_matrix')
    if vm:
        L.append(f'namespace view_matrix {{ constexpr std::ptrdiff_t engine_rva = 0x{vm['rva']:X}; constexpr bool transposed = {str(vm['transposed']).lower()}; }}\n')
    if live.get('kbuttons'):
        L.append('namespace kbuttons {')
        for k, v in sorted(live['kbuttons'].items()):
            L.append(f'  constexpr std::ptrdiff_t in_{k} = 0x{v['rva']:X};')
        L.append('}\n')
    sig = rep.data.get('signatures', {})
    if sig:
        L.append('namespace signatures {')
        for k, v in sig.items():
            ident = re.sub('\\W+', '_', k.split(' (')[0]).strip('_')
            L.append(f'  constexpr const char* {ident} = "{v['pattern']}";')
        L.append('}\n')
    L.append('}\n')
    L.append('// ' + AUTHOR_TAG + '\n')
    open(os.path.join(outdir, 'offsets.hpp'), 'w', encoding='utf-8').write('\n'.join(L))

def find_game(arg):
    for p in ([arg] if arg else []) + DEFAULT_GAMES:
        if p and os.path.isfile(os.path.join(p, 'left4dead2.exe')):
            return p
    sys.exit('Game folder not found. Pass --game "...\\Left 4 Dead 2"')

def run(game, out, static_only=False):
    files = {m: os.path.join(game, *parts, m) for m, parts in MODULES.items()}
    rep = Report()
    build = {'game': game}
    static_phase(rep, files, build)
    live = {}
    if not static_only:
        try:
            proc = Proc()
            mods = proc.modules()
            live = live_phase(rep, proc, mods, build)
        except RuntimeError as e:
            say('\nLIVE phase skipped:', e)
    stage('Writing files')
    write_outputs(out, rep, build, rep.data, live)
    ok = sum((1 for i in rep.items if i[3] is True))
    bad = sum((1 for i in rep.items if i[3] is False))
    say(f'\nDone: {ok} verified, {bad} failed, {len(rep.items) - ok - bad} informational. Output: {os.path.abspath(out)}')
    fails = [(i[0], i[1], i[2]) for i in rep.items if i[3] is False]
    return (ok, bad, fails)

def main():
    ap = argparse.ArgumentParser(description='LZ Dump: Left 4 Dead 2 offset, signature, interface, netvar and convar dumper')
    ap.add_argument('--game')
    ap.add_argument('--out', default='dump')
    ap.add_argument('--static-only', action='store_true')
    ap.add_argument('--make-sig', nargs=2, metavar=('MODULE', 'RVA'))
    ap.add_argument('--diff', nargs=2, metavar=('OLD_DIR', 'NEW_DIR'), help='compare two dump folders and write diff.md in the new one')
    a = ap.parse_args()
    if a.diff:
        import lz_extras
        lz_extras.run_diff(a.diff[0], a.diff[1])
        return
    game = find_game(a.game)
    if a.make_sig:
        files = {m: os.path.join(game, *parts, m) for m, parts in MODULES.items()}
        pe = PE(files[a.make_sig[0]])
        sig = make_signature(pe, int(a.make_sig[1], 0))
        print(sig or 'could not build a unique signature')
        return
    run(game, a.out, a.static_only)
if __name__ == '__main__':
    main()

# src by l8z4
