"""Summarize only fixed fields of local CI data, never execute artifact files."""
import json
import os
import sys
from pathlib import Path

BUILD='7b1237932be1c66c85b39ddb702e1473deb1cc3b'
FIRST='57d25161e03bf4c22065a5759a804732cf2e8579'
DONOR='0ffe82c125aca932857f50692b69af118d1c13ce511f4c0ab93a24a52582436f'

def summary(base,expected):
    reports=base/'reports'
    if not (reports/'inputs.json').is_file():
        return 'Input verification did not finish; mapping unknown.'
    if (reports/'device.txt').read_text().strip()!=expected or (reports/'builder.txt').read_text().strip()!=BUILD:
        raise ValueError('source revision mismatch')
    inputs=json.loads((reports/'inputs.json').read_bytes())
    if inputs['verified_files']['kernelcache.decompressed']!=DONOR:
        raise ValueError('wrong donor')
    folder=base/'UniXNU/out/pudding/ios-27.3-24C69/pudding_ios27'
    records=[folder/'kernel'/name for name in ('kernel.failed.json','kernel.json') if (folder/'kernel'/name).is_file()]
    if not records:
        markers=[]
        for path in (reports/'kernel-build.log',folder/'logs/kernel.log',folder/'logs/prelink.log'):
            if not path.is_file(): continue
            text=path.read_text(errors='replace').lower()
            for term in ('kernel: prelink','undefined symbols','fatal error:','incomplete pairing','traceback','timed out','no space left'):
                if term in text and term not in markers: markers.append(term)
        return 'No mapping report; counts unknown. Log markers: '+(', '.join(markers) or 'none')
    if len(records)!=1: raise ValueError('conflicting reports')
    r=json.loads(records[0].read_bytes())
    if r['inputs']['kernelcache_sha256']!=DONOR or r['format']!='MH_FILESET' or sorted(r['closure'])!=sorted(inputs['closure']):
        raise ValueError('mismatched prelink metadata')
    parts=[records[0].name]
    for key in ('missing','stubbed'):
        groups=r[key]
        counts=[v for row in groups.values() for v in row.values()]
        if not all(type(n) is int and n>0 for n in counts): raise ValueError('invalid count')
        parts.append(f'{key}: {sum(counts)} references, {len(counts)} targets, {len(groups)} owners')
    parts.append('candidate written: '+str(r.get('candidate_written') is True))
    return '; '.join(parts)

if __name__=='__main__':
    mode=sys.argv[2]
    if mode not in ('previous','current'): raise SystemExit('invalid mode')
    text=summary(Path(sys.argv[1]),FIRST if mode=='previous' else os.environ['GITHUB_SHA'])
    line=f'24C69 {mode}: {text} No runtime qualification.'
    print('::notice::'+line)
    if 'GITHUB_STEP_SUMMARY' in os.environ:
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf8') as out:
            print(line,file=out)
