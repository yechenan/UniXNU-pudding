#!/usr/bin/env python3
"""Build a packed iOS 27 APFS Data seed (DBRDISK1) from a decrypted IPSW OS DMG on macOS.

Creates an APFS container at its final --gib size directly (proven hosted-runner path, avoiding
seed-data-grow resize failures), copies /private/var (excluding staged_system_apps), creates
required empty runtime directories with 01777 permissions on tmp and mobile/tmp, optionally seeds
skip-setup preferences and Simplified Chinese (zh-Hans-CN) default locale, packs to DBRDISK1,
and pins the APFS volume superblock (APSB) UUID.
"""
import argparse
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
from pathlib import Path

DEFAULT_UUID = '2A5E9027-D9E1-40F9-983C-41BD3F1994F5'
EMPTY_DIRS = (
    'keybags',
    'mobile/tmp',
    'tmp',
    'run',
    'containers/Bundle',
    'containers/Data/System',
    'containers/Shared/SystemGroup',
    'containers/Temp',
)


def log(message):
    print(f'pudding-data-seed: {message}', flush=True)


def seed_target(device, requested=None):
    """Read the selected donor from the device tree, never from an old CI default."""
    board = tomllib.loads((device / 'board.toml').read_text(encoding='utf-8'))
    profile = board['board']['os_profile']
    if board['board']['name'] != 'pudding' or profile != 'ios-27.3-24C69':
        raise ValueError('expected the pudding ios-27.3-24C69 board')
    selected = tomllib.loads((device / 'profiles/os' / profile / 'profile.toml').read_text(encoding='utf-8'))
    donor = selected['ipsw']
    if selected['os']['name'] != profile or (donor['product'], donor['version'], donor['build'], donor['device_class']) != (
            'iPhone18,3', '27.3', '24C69', 'v57ap'):
        raise ValueError('inconsistent 24C69 IPSW profile')
    if requested is not None and requested != donor['build']:
        raise ValueError(f'--build {requested} differs from profile {donor["build"]}')
    return donor['version'], donor['build']


def check_os_volume(mount, expected):
    """Verify the release before creating any Data container. Not a raw image digest check."""
    base = mount.resolve(strict=True)
    for rel in ('sbin/launchd', 'private/var', 'System/Library/CoreServices/SystemVersion.plist'):
        p = base / rel
        if not p.resolve().is_relative_to(base) or not (p.is_dir() if rel == 'private/var' else p.is_file()):
            raise ValueError(f'missing or external OS input: {rel}')
    info = plistlib.loads((base / 'System/Library/CoreServices/SystemVersion.plist').read_bytes())
    actual = info.get('ProductVersion'), info.get('ProductBuildVersion')
    if actual != expected or info.get('ProductName') != 'iPhone OS':
        raise ValueError(f'wrong OS volume: expected {expected}, got {actual}')
    return actual[1]


def merge_plist(mount, home, name, values):
    """Merge dictionary values into a binary plist under <home>/Library/Preferences/<name>.plist."""
    path = mount / home / 'Library/Preferences' / f'{name}.plist'
    path.parent.mkdir(parents=True, exist_ok=True)
    content = plistlib.loads(path.read_bytes()) if path.is_file() else {}
    content.update(values)
    path.write_bytes(plistlib.dumps(content, fmt=plistlib.FMT_BINARY))
    path.chmod(0o644)


def copy_var(source, target):
    """Copy initial /private/var tree (excluding staged_system_apps), keeping modes and symlinks."""
    copied = 0
    for current, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = [name for name in dirs if name != 'staged_system_apps']
        destination = target / Path(current).relative_to(source)
        destination.mkdir(exist_ok=True)
        destination.chmod(stat.S_IMODE(Path(current).stat().st_mode))
        for name in list(dirs) + files:
            src = Path(current) / name
            dst = destination / name
            if src.is_symlink():
                dst.symlink_to(os.readlink(src))
                if name in dirs:
                    dirs.remove(name)
            elif src.is_file():
                shutil.copy2(src, dst)
                copied += 1
    return copied


def fletcher64(data):
    """Compute APFS obj_phys fletcher64 checksum over bytes 8..block_size."""
    lo = hi = 0
    for (word,) in struct.iter_unpack('<I', data):
        lo = (lo + word) % 0xFFFFFFFF
        hi = (hi + lo) % 0xFFFFFFFF
    c0 = 0xFFFFFFFF - ((lo + hi) % 0xFFFFFFFF)
    c1 = 0xFFFFFFFF - ((lo + c0) % 0xFFFFFFFF)
    return struct.pack('<II', c0, c1)


def pin_packed_volume_uuid(path, tree, new_uuid):
    """Rewrite all checksummed APSB superblock UUIDs in-place inside a DBRDISK1 packed seed."""
    sys.path.insert(0, str(tree / 'drivers/DarwinBoot/Test'))
    import packed_ramdisk

    data = bytearray(path.read_bytes())
    _, extents = packed_ramdisk.regions(bytes(data))
    block_size = 4096
    cursor = 32 + 16 * len(extents)
    for _, view in extents:
        base = cursor
        cursor += len(view)
        for at in range(0, len(view), 4096):
            start = base + at
            block = data[start:start + 4096]
            if bytes(block[32:36]) == b'NXSB':
                candidate = struct.unpack_from('<I', block, 36)[0]
                if 64 <= candidate <= 4096:
                    block_size = candidate
                    break
        else:
            continue
        break

    found = set()
    patched = 0
    cursor = 32 + 16 * len(extents)
    for _, view in extents:
        base = cursor
        cursor += len(view)
        for at in range(0, len(view), block_size):
            start = base + at
            block = data[start:start + block_size]
            if bytes(block[32:36]) != b'APSB':
                continue
            if fletcher64(bytes(block[8:block_size])) != bytes(block[0:8]):
                continue
            found.add(bytes(block[240:256]))
            if bytes(block[240:256]) != new_uuid.bytes:
                data[start + 240:start + 256] = new_uuid.bytes
                data[start:start + 8] = fletcher64(bytes(data[start + 8:start + block_size]))
                patched += 1
    if len(found) != 1:
        raise SystemExit(f'{path}: expected 1 seed volume UUID, found {len(found)}')
    path.write_bytes(data)
    log(f'pinned volume UUID to {new_uuid} ({patched} APSB superblock copies updated)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--os-dmg', type=Path, required=True, help='Decrypted IPSW OS disk image (.dmg)')
    parser.add_argument('--tree', type=Path, required=True, help='UniXNU checkout (with drivers/DarwinBoot)')
    parser.add_argument('--out', type=Path, required=True, help='Output packed data-seed.dbr path')
    parser.add_argument('--gib', type=int, default=8, help='APFS Data container size in GiB (3..1024)')
    parser.add_argument('--build', help='Optional build assertion; defaults to the selected device profile')
    parser.add_argument('--skip-setup', action='store_true', help='Write purplebuddy/springboard skip-setup plists')
    parser.add_argument('--zh-hans', action='store_true', help='Set Simplified Chinese (zh-Hans-CN / zh_CN) locale')
    parser.add_argument('--uuid', default=DEFAULT_UUID, help='Target APFS volume UUID')
    args = parser.parse_args()

    expected = seed_target(Path(__file__).resolve().parent.parent, args.build)
    if sys.platform != 'darwin':
        raise SystemExit('make-pudding-data-seed.py requires macOS (hdiutil)')
    if not 3 <= args.gib <= 1024:
        parser.error('--gib must be in 3..1024')
    if not args.os_dmg.is_file():
        parser.error(f'OS image not found: {args.os_dmg}')
    if not (args.tree / 'drivers/DarwinBoot/Test/packed_ramdisk.py').is_file():
        parser.error(f'packed_ramdisk.py not found under {args.tree}')

    target_uuid = uuid.UUID(args.uuid)
    with tempfile.TemporaryDirectory(prefix='pudding-seed-') as td:
        work = Path(td)
        os_mount = work / 'os'
        os_mount.mkdir()
        attached_os = plistlib.loads(subprocess.check_output(
            ['hdiutil', 'attach', '-readonly', '-nobrowse', '-noverify', '-mountpoint', str(os_mount),
             '-plist', str(args.os_dmg)]
        ))
        os_dev = attached_os['system-entities'][0]['dev-entry']
        try:
            args.build = check_os_volume(os_mount, expected)
            log(f'confirmed mounted iPhone OS {expected[0]} ({args.build})')
            raw = work / 'seed.cdr'
            subprocess.run(
                ['hdiutil', 'create', '-size', f'{args.gib}g', '-layout', 'NONE', '-fs', 'APFS',
                 '-volname', 'Data', '-type', 'UDTO', str(raw)],
                check=True,
            )
            vol = work / 'mount'
            vol.mkdir()
            attached_vol = plistlib.loads(subprocess.check_output(
                ['hdiutil', 'attach', '-nobrowse', '-owners', 'off', '-mountpoint', str(vol), '-plist', str(raw)]
            ))
            vol_dev = attached_vol['system-entities'][0]['dev-entry']
            try:
                log(f'copying /private/var into {args.gib} GiB APFS Data container')
                copied = copy_var(os_mount / 'private/var', vol)
                for rel in EMPTY_DIRS:
                    (vol / rel).mkdir(parents=True, exist_ok=True)
                (vol / 'tmp').chmod(0o1777)
                (vol / 'mobile/tmp').chmod(0o1777)
                log(f'copied {copied} files')

                if args.skip_setup:
                    merge_plist(vol, 'mobile', 'com.apple.purplebuddy', dict(
                        SetupDone=True, SetupFinishedAllSteps=True, SetupVersion=11, daemonizeNeedsToRun=False,
                    ))
                    merge_plist(vol, 'mobile', 'com.apple.purplebuddy.notbackedup', {
                        key: False for key in (
                            'ShouldRunDiagnosticsMiniBuddy',
                            'ShouldRunHSA2MiniBuddy',
                            'ShouldRunKeychainSyncMiniBuddy',
                            'ShouldRunMesaMiniBuddy',
                            'ShouldRunPaymentMiniBuddy',
                            'ShouldRunStandardMiniBuddy',
                            'SilentICDPUpgrade',
                        )
                    })
                    merge_plist(vol, 'mobile', 'com.apple.managedconfiguration.notbackedup', dict(
                        LockdownActivationIndicatesCloudConfigurationAvailable=False,
                    ))
                    merge_plist(vol, 'mobile', 'com.apple.springboard', dict(
                        BKNoWatchdogs=True,
                        FBLaunchWatchdogExceptions={'com.apple.purplebuddy': 100.0},
                        MCForceShowCloudConfigurationUI=False,
                    ))
                    merge_plist(vol, 'mobile', 'com.apple.migration', dict(
                        LastSystemVersion=args.build,
                        DMUserDataDisposition=dict(SyntheticDidUpgrade=False, buildVersion=args.build),
                    ))

                for home in ('root', 'mobile'):
                    for pref in ('backboardd', '.GlobalPreferences'):
                        merge_plist(vol, home, pref, dict(
                            CAEnableDeepFramebuffer=False,
                            CAEnableFramebufferCompression=False,
                            CAEnableIOSurfaceCompression=False,
                        ))
                    if args.zh_hans:
                        merge_plist(vol, home, '.GlobalPreferences', dict(
                            AppleLanguages=['zh-Hans-CN'],
                            AppleLocale='zh_CN',
                        ))
            finally:
                subprocess.run(['hdiutil', 'detach', vol_dev], check=True)
        finally:
            subprocess.run(['hdiutil', 'detach', os_dev], check=False)

        header = raw.open('rb').read(4096)
        if header[32:36] != b'NXSB':
            raise SystemExit('seed image does not start with an APFS NXSB superblock')

        seed = work / 'data.dbr'
        sys.path.insert(0, str(args.tree / 'drivers/DarwinBoot/Test'))
        import packed_ramdisk
        packed_ramdisk.pack(raw, seed)
        pin_packed_volume_uuid(seed, args.tree, target_uuid)
        meta, _ = packed_ramdisk.inspect(seed)

        args.out.parent.mkdir(parents=True, exist_ok=True)
        tmp_out = args.out.with_suffix(args.out.suffix + '.partial')
        shutil.copyfile(seed, tmp_out)
        tmp_out.replace(args.out)
        log(f'wrote {args.out}: logical {meta["bytes"] >> 20} MiB, encoded {meta["encoded_bytes"]} bytes, sha256 {meta["sha256"][:16]}...')


if __name__ == '__main__':
    main()
