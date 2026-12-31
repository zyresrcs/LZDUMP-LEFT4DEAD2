"""Extra outputs for LZ Dump: dump comparison and class layouts.

Pure Python, no dependencies. Works on the files lz_dump.py already writes
(dump.json, netvars.json, convars.json, interfaces.json); it never reads the game.
"""
import json
import os
import re

TYPE_SIZE = {'int': 4, 'float': 4, 'vector': 12, 'vectorxy': 8, 'int64': 8}
TYPE_CPP = {'int': 'int32_t', 'float': 'float', 'vector': 'float', 'vectorxy': 'float', 'int64': 'int64_t'}
TYPE_ARRAY = {'vector': 3, 'vectorxy': 2}


def _load(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def _read_dump(folder):
    """Return the pieces of one dump folder (missing files give empty dicts)."""
    out = {}
    for name in ('dump', 'netvars', 'convars', 'interfaces'):
        p = os.path.join(folder, name + '.json')
        out[name] = _load(p) if os.path.isfile(p) else {}
    return out


def _clean(d):
    return {k: v for k, v in d.items() if not k.startswith('_')}


# ----------------------------------------------------------------------------
# Layouts
# ----------------------------------------------------------------------------

def class_layout(cls):
    """Sorted fields of one class: list of dict(name, offset, type, size, overlap)."""
    fields = []
    for name, p in cls.get('props', {}).items():
        t = p.get('type', '?')
        fields.append({'name': name, 'offset': p['offset'], 'type': t, 'size': TYPE_SIZE.get(t)})
    fields.sort(key=lambda f: (f['offset'], f['name']))
    end = 0
    for f in fields:
        f['overlap'] = f['offset'] < end
        if f['size']:
            end = max(end, f['offset'] + f['size'])
    return fields


def layouts_markdown(netvars):
    nv = _clean(netvars)
    L = ['# Class layouts', '',
         'Every client class with its flattened netvars, sorted by offset. `gap` is the number of bytes',
         'between the end of the previous known field and this one (unknown size fields do not advance the end).',
         '', f'{len(nv)} classes.', '']
    for cname in sorted(nv):
        c = nv[cname]
        fields = class_layout(c)
        if not fields:
            continue
        last = max(f['offset'] + (f['size'] or 0) for f in fields)
        L += [f'## {cname}', '',
              f'table `{c.get("table", "?")}`, class id {c.get("class_id", "?")}, {len(fields)} fields, known size >= 0x{last:X}', '',
              '| offset | field | type | size | gap |', '|---|---|---|---|---|']
        end = 0
        for f in fields:
            gap = f['offset'] - end if f['offset'] > end else 0
            size = f'0x{f["size"]:X}' if f['size'] else '?'
            L.append(f'| 0x{f["offset"]:X} | {f["name"]} | {f["type"]} | {size} | {("0x%X" % gap) if gap else ""} |')
            if f['size']:
                end = max(end, f['offset'] + f['size'])
        L.append('')
    return '\n'.join(L) + '\n'


def _ident(name):
    s = re.sub(r'\W', '_', name)
    if not s or s[0].isdigit():
        s = '_' + s
    return s


def structs_hpp(netvars):
    """Padded C++ structs. Fields that overlap an earlier field or have an unknown size are only listed in comments."""
    nv = _clean(netvars)
    L = ['#pragma once', '#include <cstddef>', '#include <cstdint>', '',
         '// Generated from the netvar dump. Layouts only cover networked fields; the gaps are padding.',
         '// Sizes of int fields are assumed to be 4 bytes; check bit widths before writing to them.', '',
         'namespace l4d2 { namespace layouts {', '']
    for cname in sorted(nv):
        if not re.fullmatch(r'[A-Za-z_]\w*', cname):
            continue
        fields = class_layout(nv[cname])
        if not fields:
            continue
        L.append(f'struct {cname} {{')
        pos = 0
        pad = 0
        skipped = []
        for f in fields:
            ident = _ident(f['name'])
            if f['overlap'] or not f['size'] or f['offset'] < pos:
                skipped.append(f)
                continue
            if f['offset'] > pos:
                L.append(f'  char _pad{pad}[0x{f["offset"] - pos:X}];  // 0x{pos:X}')
                pad += 1
            arr = TYPE_ARRAY.get(f['type'])
            decl = f'{TYPE_CPP[f["type"]]} {ident}' + (f'[{arr}]' if arr else '')
            L.append(f'  {decl};  // 0x{f["offset"]:X}')
            pos = f['offset'] + f['size']
        for f in skipped:
            why = 'overlaps' if f['overlap'] else 'size unknown'
            L.append(f'  // 0x{f["offset"]:X} {f["name"]} ({f["type"]}, {why})')
        L.append('};')
        L.append('')
    L.append('} }')
    return '\n'.join(L) + '\n'


def write_layouts(outdir, netvars):
    with open(os.path.join(outdir, 'layouts.md'), 'w', encoding='utf-8') as f:
        f.write(layouts_markdown(netvars))
    with open(os.path.join(outdir, 'structs.hpp'), 'w', encoding='utf-8') as f:
        f.write(structs_hpp(netvars))


# ----------------------------------------------------------------------------
# Diff
# ----------------------------------------------------------------------------

def _diff_maps(old, new):
    """Return (added, removed, changed) for two dicts."""
    added = sorted(k for k in new if k not in old)
    removed = sorted(k for k in old if k not in new)
    changed = sorted(k for k in new if k in old and old[k] != new[k])
    return added, removed, changed


def _flat_netvars(netvars):
    flat = {}
    for cname, c in _clean(netvars).items():
        for p, v in c.get('props', {}).items():
            flat[f'{cname}::{p}'] = v.get('offset')
    return flat


def _flat_convars(convars):
    out = {}
    for k, v in _clean(convars).items():
        out[k] = json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v
    return out


def _flat_interfaces(ifaces):
    out = {}
    for k, v in _clean(ifaces).items():
        out[k] = json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v
    return out


def _sigs(dump):
    s = (dump.get('static') or {}).get('signatures', {})
    return {k: v.get('pattern') if isinstance(v, dict) else v for k, v in s.items()}


def _builds(dump):
    return dump.get('build', {}) if isinstance(dump, dict) else {}


def compare_dumps(old_dir, new_dir):
    """Compare two dump folders. Returns (markdown text, summary dict)."""
    a, b = _read_dump(old_dir), _read_dump(new_dir)
    L = ['# LZ Dump diff', '', f'- old: `{old_dir}`', f'- new: `{new_dir}`', '']
    summary = {}

    ba, bb = _builds(a['dump']), _builds(b['dump'])
    keys = sorted(set(ba) | set(bb))
    rows = [(k, ba.get(k), bb.get(k)) for k in keys if ba.get(k) != bb.get(k) and k != 'game']
    L += ['## Build', '']
    if rows:
        L += ['| field | old | new |', '|---|---|---|'] + [f'| {k} | `{x}` | `{y}` |' for k, x, y in rows]
    else:
        L.append('No build field changed.')
    L.append('')

    sections = [
        ('Netvar offsets', _flat_netvars(a['netvars']), _flat_netvars(b['netvars']), lambda v: f'0x{v:X}' if isinstance(v, int) else str(v)),
        ('Signatures', _sigs(a['dump']), _sigs(b['dump']), str),
        ('Console variables and commands', _flat_convars(a['convars']), _flat_convars(b['convars']), str),
        ('Interfaces', _flat_interfaces(a['interfaces']), _flat_interfaces(b['interfaces']), str),
    ]
    for title, old, new, fmt in sections:
        add, rem, chg = _diff_maps(old, new)
        summary[title] = {'added': len(add), 'removed': len(rem), 'changed': len(chg)}
        L += [f'## {title}', '', f'{len(old)} old, {len(new)} new: **{len(add)} added**, **{len(rem)} removed**, **{len(chg)} changed**.', '']
        if chg:
            L += ['| item | old | new |', '|---|---|---|']
            L += [f'| {k} | `{fmt(old[k])}` | `{fmt(new[k])}` |' for k in chg[:500]]
            if len(chg) > 500:
                L.append(f'| ... | {len(chg) - 500} more | |')
            L.append('')
        if rem:
            L += ['Removed:', ''] + [f'- {k}' for k in rem[:300]]
            if len(rem) > 300:
                L.append(f'- ... {len(rem) - 300} more')
            L.append('')
        if add:
            L += ['Added:', ''] + [f'- {k}' for k in add[:300]]
            if len(add) > 300:
                L.append(f'- ... {len(add) - 300} more')
            L.append('')
    return '\n'.join(L) + '\n', summary


def run_diff(old_dir, new_dir, out_path=None):
    for d in (old_dir, new_dir):
        if not os.path.isdir(d):
            raise SystemExit(f'Not a folder: {d}')
    text, summary = compare_dumps(old_dir, new_dir)
    out_path = out_path or os.path.join(new_dir, 'diff.md')
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(text)
    for k, v in summary.items():
        print(f'  {k}: +{v["added"]} -{v["removed"]} ~{v["changed"]}')
    print('Diff written to', os.path.abspath(out_path))
    return summary
