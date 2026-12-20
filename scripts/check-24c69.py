"""Validate resolved inputs, not bootability. Run from the UniXNU root."""
import hashlib
import json
import struct
import sys
from pathlib import Path

PINS = {
    'kernelcache.decompressed': '0ffe82c125aca932857f50692b69af118d1c13ce511f4c0ab93a24a52582436f',
    'DeviceTree.v57ap.im4p': '9a6e1999b5a9735b07ab892033902b4e0e3ac53dd7b9741be79672cfabb932a3',
    '141-80967-101.dmg.aea.trustcache': '3e61c99a201583c141b38f25b909285bd0fb1f0ab0034e9735f448c67919ceb3',
    '141-82051-108.dmg.aea.trustcache': 'd0b885ca8e953c256ee8406e513cf6210f3b69d85527bec7a9c61acc50a5eef1',
    '141-82350-110.dmg.trustcache': '620492afd621e54d8365ad4580ba1e8af75c6493effcd96b80df06a21aed850c',
}

def require(ok, label):
    if not ok:
        raise ValueError(label)

def verify(s, cache):
    b = s['board']
    require(s['configured'] and s['name']=='pudding' and s['configuration']=='pudding_ios27_defconfig', 'device')
    require(b['os']['name']==b['board']['os_profile']=='ios-27.3-24C69' and b['arch']['name']=='arm64e', 'profile')
    require(tuple(b['ipsw'][k] for k in ('product','version','build','device_class','chip_id','board_id')) ==
            ('iPhone18,3','27.3','24C69','v57ap',0x8150,8), 'donor')
    require(b['adt']['root']['string']['target-sub-type']=='V57AP' and b['payload']['adt']['chip_id']=='0x8150', 'ADT')
    require(b['payload']['adt']['root_match_volume_uuid']==b['root']['os_volume_uuid']=='398D7FA0-640A-4DA1-A43E-C4528D74FDAF'
            and b['root']['systemos_volume_uuid']=='F56C9CD7-6374-474F-BF10-FA0DDCF30D80', 'volume UUID')
    require(tuple(b['userdata'][k] for k in ('first_lba','last_lba','lba_bytes'))==(3535360,128627706,4096), 'userdata')
    pl=b['kernel']['prelink']
    require(pl['kernelcache_sha256']==PINS['kernelcache.decompressed'] and 'early_security_init' not in pl
            and pl['extra_args']==['--fileset-reference','build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf'], 'prelink inputs')
    require(len(set(pl['roots']))==len(pl['roots'])==30 and not any(k.startswith('!') for k in pl['roots']), 'roots')
    require(len(s['patch_order'])==89 and all(Path(p).is_file() for p in s['patch_order']), 'patch inputs')
    sys.path[:0]=[str(Path('scripts').resolve()),str(Path('kits/XnuPrelink').resolve())]
    from unixnu.ipsw import im4p_payload
    from kc_image import Image
    from fileset_emit import dependency_closure
    counts={}
    for name, pin in PINS.items():
        data=(cache/name).read_bytes()
        require(hashlib.sha256(data).hexdigest()==pin, name)
        if name.endswith('.trustcache'):
            raw=im4p_payload(data)
            version, _, count=struct.unpack_from('<I16sI',raw)
            require(version==2 and len(raw)==24+24*count and count>0, 'trustcache layout')
            counts[name]=count
        if name=='kernelcache.decompressed':
            kc=Image(data)
            require(len(kc.entries)==302 and set(pl['roots'])<=kc.entries.keys(), 'fileset')
            closure=dependency_closure(kc,pl['roots'])
            require(len(closure)==38 and len(closure-kc.entries.keys())==7, 'dependency closure')
    return dict(verified_files=PINS,trustcache_entries=counts,closure=sorted(closure),qualification='input-only')

if __name__=='__main__':
    print(json.dumps(verify(json.loads(Path(sys.argv[1]).read_text()),Path('out/ipsw/24C69')),indent=2))
