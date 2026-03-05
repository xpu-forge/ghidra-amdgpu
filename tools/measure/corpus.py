#!/usr/bin/env python3
"""Corpus enumeration: file -> (gfx target, SLEIGH variant, content key)."""
import hashlib, os, re

ROOT = os.environ.get('AMDREV_WORK', os.path.join(os.getcwd(), '.measure'))
REPO = os.environ.get('AMDGPU_REPO', os.getcwd())

# Which SLEIGH variant amdgpu.ldefs intends for each hardware target.
VARIANT = [
    (r'gfx70[0-5]$',                 'gfx700'),
    (r'gfx(801|802|803|805|810)$',   'gfx803'),
    (r'gfx(900|902|904|906|908|909|90c)$', 'gfx900'),
    (r'gfx90a$',                     'gfx90a'),
    (r'gfx(940|941|942)$',           'gfx942'),
    (r'gfx10(1[0-3]|3[0-6])$',       'gfx1030'),
    (r'gfx110[0-3]$',                'gfx1100'),
]

def variant_for(gfx):
    for pat, v in VARIANT:
        if re.match(pat, gfx):
            return v
    return None

def key(path):
    h = hashlib.md5(open(path, 'rb').read()).hexdigest()[:10]
    return os.path.basename(path) + '.' + h

def load():
    """Yield one entry per DISTINCT file content (basenames collide across dirs)."""
    seen, out = {}, []
    for ln in open(os.path.join(ROOT, 'arch.txt')):
        parts = ln.split()
        if len(parts) != 2:
            continue
        rel, mach = parts
        if not mach.startswith('EF_AMDGPU_MACH_AMDGCN_'):
            continue
        gfx = mach.replace('EF_AMDGPU_MACH_AMDGCN_', '').lower()
        var = variant_for(gfx)
        if var is None:
            continue
        path = os.path.join(REPO, rel)
        if not os.path.isfile(path):
            continue
        k = key(path)
        if k in seen:
            continue
        seen[k] = path
        out.append(dict(path=path, rel=rel, gfx=gfx, variant=var, key=k))
    return out

if __name__ == '__main__':
    import collections
    e = load()
    print(f'{len(e)} distinct code objects')
    for v, n in sorted(collections.Counter(x['variant'] for x in e).items()):
        print(f'  {v:<8} {n}')
    with open(os.path.join(ROOT, 'work.tsv'), 'w') as fh:
        for x in e:
            fh.write(f"{x['key']}\t{x['variant']}\t{x['gfx']}\t{x['path']}\n")
