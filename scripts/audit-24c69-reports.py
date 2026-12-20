"""Inspect two completed failed jobs as data only. No donor bytes or addresses in output."""
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import sys

FIRST='57d25161e03bf4c22065a5759a804732cf2e8579'
SECOND='7fe9b7fb89c9d7cae230d88f985f10b90db81907'
BUILDER='7b1237932be1c66c85b39ddb702e1473deb1cc3b'
DONOR='0ffe82c125aca932857f50692b69af118d1c13ce511f4c0ab93a24a52582436f'
KERNEL='UniXNU/out/pudding/ios-27.3-24C69/pudding_ios27/kernel'

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def read(base, name):
    path=base/name
    check(path.resolve().is_relative_to(base.resolve()) and path.is_file() and path.stat().st_size<=32*1024*1024,'unexpected report file')
    return path.read_bytes()

def audit(base,revision):
    check(read(base,'reports/device.txt').decode().strip()==revision,'unexpected device rev')
    check(read(base,'reports/builder.txt').decode().strip()==BUILDER,'unexpected builder rev')
    inputs=json.loads(read(base,'reports/inputs.json'))
    r=json.loads(read(base,KERNEL+'/kernel.failed.json'))
    check(r['format']=='MH_FILESET' and r['inputs']['entry']=='com.apple.kernel','not a kernel fileset')
    check(r['inputs']['kernelcache_sha256']==inputs['verified_files']['kernelcache.decompressed']==DONOR,'donor mismatch')
    check(r['candidate_written'] is False and r['mapping_complete'] is False and r['stubbed']=={},'not the strict failure')
    check(sorted(r['closure'])==sorted(inputs['closure']) and len(set(r['closure']))==38,'closure mismatch')
    check(r['missing_address_space']=='output collection','unexpected address convention')
    slide=int(r['collection_slide'],16)
    pairs=Counter()
    for owner,group in r['missing'].items():
        check(owner in r['closure'] and re.fullmatch(r'com\.apple\.[A-Za-z0-9_.-]{1,90}',owner),'unknown owner')
        for address,count in group.items():
            check(re.fullmatch(r'0x[0-9a-f]{1,16}',address) and type(count) is int and count>0,'invalid count or address')
            pairs[(owner,(int(address,16)-slide)%(1<<64))]+=count
    check(pairs,'no missing references in failure')
    metrics={}
    full_stats={}
    if (base/KERNEL/'kernel.map.json').is_file():
        mapping=json.loads(read(base,KERNEL+'/kernel.map.json'))
        for key in ('inputs','matcher_signature','matcher_version','reference_sha256'):
            check(mapping.get(key)==r.get(key),'mapping provenance mismatch')
        stats=mapping['stats']
        for k in ('functions_original','functions_matched','data_matched','kext_targets','kext_targets_named'):
            if k in stats: metrics[k]=stats[k]
        metrics['reviewed_functions']=stats['functions_by_method'].get('reviewed',0)
        metrics['reviewed_data']=stats['data_by_method'].get('reviewed',0)
        metrics['double_bind']=stats['conflicts'].get('double-bind',0)
        check(all(type(n) is int and n>=0 for n in metrics.values()),'non-numeric statistic')
        full_stats=stats
    return pairs,metrics,r,full_stats

def compare(a,b):
    before,old_stats,old,old_methods=a
    after,stats,new,methods=b
    targets=Counter();owners=Counter()
    for (owner,target),n in after.items():
        targets[target]+=n
        owners[owner]+=n
    overview=[f'refs={sum(after.values())} owner-target-pairs={len(after)} distinct-targets={len(targets)} owners={len(owners)}',
              f'normalized-delta added={sum((after-before).values())} removed={sum((before-after).values())}',
              f'native-identical={old["inputs"]["native_sha256"]==new["inputs"]["native_sha256"]} matcher-identical={old["matcher_signature"]==new["matcher_signature"]} reference-identical={old.get("reference_sha256")==new.get("reference_sha256")}']
    mapping=['map-metrics '+(json.dumps(stats,sort_keys=True) if stats else 'unavailable')+f' same-metrics={old_stats==stats}',
             'map-methods '+json.dumps(methods,sort_keys=True), 'methods-identical='+str(old_methods==methods)]
    ranked=[f'{owner}={count}' for owner,count in sorted(owners.items(),key=lambda x:(-x[1],x[0]))]
    by_target=defaultdict(list)
    for (owner,target),n in sorted(after.items()):
        by_target[target].append((owner,n))
    detail=[f'{target:#x}[{sum(n for _,n in entries)}]('+','.join(f'{owner}:{n}' for owner,n in entries)+')'
            for target,entries in sorted(by_target.items())]
    # GitHub keeps only a bounded number of annotations per check run and
    # truncates a single annotation at 4096 characters. Pack complete entries
    # into a few bounded notices rather than losing the tail.
    chunks=[]; current=[]; size=0
    for item in detail:
        if current and size+len(item)+4>3800:
            chunks.append(' || '.join(current)); current=[]; size=0
        current.append(item); size+=len(item)+4
    if current: chunks.append(' || '.join(current))
    groups=[' | '.join(overview), ' | '.join(mapping),
            'failed-statistics '+json.dumps(new.get('statistics',{}),sort_keys=True),
            'owners '+' || '.join(ranked)]
    groups.extend(f'missing-detail {index}/{len(chunks)} {chunk}' for index,chunk in enumerate(chunks,1))
    return groups

def pack(items,limit=3800):
    """Join diagnostic items into notices that GitHub will not truncate."""
    chunks=[]; current=[]; size=0
    for item in items:
        if current and size+len(item)+4>limit:
            chunks.append(' || '.join(current)); current=[]; size=0
        current.append(item); size+=len(item)+4
    if current: chunks.append(' || '.join(current))
    return chunks

def deep(base,revision):
    pairs,metrics,r,stats=audit(base,revision)
    mapping=json.loads(read(base,KERNEL+'/kernel.map.json'))
    missing={target for _,target in pairs}
    functions=mapping['functions']
    reverse={v['native']:o for o,v in functions.items()}
    conflicts=mapping.get('conflicts',[])
    by_via=Counter(c['via'] for c in conflicts)
    overlap=[c for c in conflicts if int(c['orig'],16) in missing]
    lines=[f'deep-conflicts recorded={len(conflicts)} missing-overlap={len(overlap)} by-via='+
           json.dumps(dict(sorted(by_via.items()))),
           f'deep-map-functions={len(functions)} deep-missing-targets={len(missing)}']
    for c in overlap:
        orig=c['orig']; native=c['native']; holder=reverse.get(native)
        held=functions.get(holder,{}) if holder else {}
        lines.append(f'deep-conflict orig={orig} candidate={native} via={c["via"]} holder={holder} '+
                     f'name={held.get("name")} native-addend={held.get("addend")}')
    files=[]
    for path in sorted(base.rglob('*')):
        if path.is_file():
            files.append(f'{path.relative_to(base).as_posix()}={path.stat().st_size}')
    lines.append('deep-files '+' || '.join(files))
    log=base/'reports/kernel-build.log'
    if log.is_file():
        keys=('functions:','data:','reviewed anchors','reference symbol anchors','reference order anchors',
              'string anchors','PAC checked shape anchors','kext-facing targets named','pure leaves',
              'conflicts:','Incomplete pairing','unresolved closure references','wrote ')
        markers=[]
        for text in log.read_text(errors='replace').splitlines():
            if any(k in text for k in keys) and text.strip() not in markers:
                markers.append(text.strip())
        lines.append('deep-build-log '+' || '.join(markers))
    flat=[]
    for line in lines:
        flat.extend(line.split(' || '))
    return pack(flat,3800)

if __name__=='__main__':
    if '--deep' in sys.argv[3:]:
        for line in deep(Path(sys.argv[2]),SECOND):
            print('::notice::24C69 '+line)
        raise SystemExit(0)
    lines=compare(audit(Path(sys.argv[1]),FIRST),audit(Path(sys.argv[2]),SECOND))
    for line in lines: print('::notice::24C69 '+line)
    if 'GITHUB_STEP_SUMMARY' in os.environ:
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf8') as output:
            print('## Existing 24C69 prelink failures (no build)\n\n'+'\n\n'.join(lines),file=output)
