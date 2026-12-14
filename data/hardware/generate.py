#!/usr/bin/python3 -I
"""Makes the tables of this directory from lists that Debian and Ubuntu offer.

usage: generate.py DIRECTORY
The directory holds, all from the archives of the distributions:
  debian-main.gz       dists/trixie/main/Contents-all.gz
  debian-firmware.gz   dists/trixie/non-free-firmware/Contents-all.gz
  debian-dep11.gz      dists/trixie/non-free-firmware/dep11/Components-amd64.yml.gz
  ubuntu.gz            dists/resolute/Contents-amd64.gz
  nvidia/              usr/share/nvidia of the package nvidia-detect of trixie
"""
import fnmatch, gzip, os, re, sys

SRC, OUT = sys.argv[1], os.path.dirname(os.path.abspath(__file__))


def files(names, fits):
    """Maps names of firmware files to the package that has them."""
    out = {}
    for name in names:
        with gzip.open(f'{SRC}/{name}', 'rt', errors='replace') as f:
            for line in f:
                if 'lib/firmware/' not in line:
                    continue
                p, _, packages = line.strip().rpartition(' ')
                p = re.sub(r'^usr/', '', p.strip())
                if not p.startswith('lib/firmware/'):
                    continue
                p = re.sub(r'\.(zst|xz)$', '', p[len('lib/firmware/'):])
                fit = [n for n in (x.split('/')[-1] for x in packages.split(',')) if fits(n)]
                if fit:
                    out.setdefault(p, fit[0])
    return out


def beginnings(owner):
    """Shortens the names to what still belongs to one package alone."""
    out = []

    def go(names):
        if len({owner[n] for n in names}) == 1:
            start = os.path.commonprefix(names)
            if len(names) == 1 or len(start) >= 3:
                out.append((start, owner[names[0]]))
                return
        at = len(os.path.commonprefix(names))
        groups = {}
        for n in names:
            groups.setdefault(n[at:at + 1], []).append(n)
        for g in groups.values():
            go(g)

    go(sorted(owner))
    return out


def write(name, head, rows):
    by = {}
    for what, package in rows:
        by.setdefault(package, set()).add(what)
    with open(f'{OUT}/{name}', 'w') as f:
        f.write(head)
        for p in sorted(by):
            f.write(f'= {p}\n' + ''.join(w + '\n' for w in sorted(by[p])))
    print(name, sum(map(len, by.values())), 'lines')


def devices():
    with gzip.open(f'{SRC}/debian-dep11.gz', 'rt') as f:
        parts = f.read().split('\n---\n')
    for d in parts:
        package = re.search(r'^Package: (\S+)', d, re.M)
        if not package:
            continue
        found = set(re.findall(r'^  - ((?:pci|usb|sdio):\S+)$', d, re.M))
        wide = [a for a in found if 'd*' in a]
        yield from ((a, package[1]) for a in found
                    if not any(w != a and fnmatch.fnmatchcase(a, w) for w in wide))


def nvidia():
    def ids(n):
        with open(f'{SRC}/nvidia/{n}') as f:
            return {x.strip().lower() for x in f if re.fullmatch('[0-9A-Fa-f]{8}', x.strip())}
    new, tesla = ids('nvidia.ids'), ids('nvidia-tesla-535.ids')
    every = set().union(*(ids(n) for n in os.listdir(f'{SRC}/nvidia') if n.endswith('.ids')))
    yield from ((i, 'nvidia-driver') for i in new)
    yield from ((i, 'nvidia-tesla-535-driver') for i in tesla - new)
    yield from ((i, 'old') for i in every - new - tesla)


debian = files(['debian-main.gz', 'debian-firmware.gz'],
               lambda n: n.startswith(('firmware-', 'atmel-firmware', 'bluez-firmware', 'midisport-firmware', 'wireless-regdb'))
               and n not in ('firmware-linux', 'firmware-linux-nonfree', 'firmware-qcom-media', 'firmware-tomu'))
write('debian-files.txt', '# Beginnings of firmware file names and the Debian 13 package that has them.\n'
      '# Made by generate.py from Contents-all of main and non-free-firmware.\n', beginnings(debian))
ubuntu = files(['ubuntu.gz'], lambda n: n.startswith('linux-firmware-') and 'xilinx' not in n or n in ('firmware-sof-signed', 'wireless-regdb'))
write('ubuntu-files.txt', '# Beginnings of firmware file names and the Ubuntu 26.04 package that has them.\n'
      '# Made by generate.py from Contents-amd64.\n', beginnings(ubuntu))
write('debian-devices.txt', '# Devices and the Debian 13 package with their firmware, made by generate.py\n'
      '# from the lists that Debian signs and offers as DEP-11.\n', devices())
write('debian-nvidia.txt', '# NVIDIA cards and the Debian 13 package that supports them, made by generate.py\n'
      '# from the package nvidia-detect. "old" are cards that no driver in Debian 13\n'
      '# supports any more; the free driver nouveau does.\n', nvidia())
