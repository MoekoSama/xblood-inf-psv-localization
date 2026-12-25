from collections import Counter, defaultdict
from pathlib import Path
import hashlib, json, re, struct, sys, csv
D = Path(__file__).resolve().parent
ROOT = D.parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from xblood_core import *
def load(path):
    return path.read_text(encoding='utf-8')
def save(name,obj):
    (D/name).write_text(json.dumps(obj,ensure_ascii=False,indent=2),encoding='utf-8')
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

from tempfile import TemporaryDirectory
import contextlib,io
import verify_all_pipelines as checks
from exg_codec import parse_exg_frames,replace_exg_frames,decode_exg_frame
stats=Counter()
with PsarcArchive() as a:
    for i,e in enumerate(a.entries):
        st=e['block_index']
        cnt=(e['size']+65535)//65536
        stored=sum(t or 65536 for t in a.blocks[st:st+cnt])
        if i:
            stats['named_raw']+=int(stored==e['size'])
        else:
            stats['manifest_stored']=stored
            stats['manifest_size']=e['size']
        if i+1==len(a.entries):continue
        ne=a.entries[i+1]
        gap=ne['offset']-e['offset']-stored
        if gap:
            stats['gaps']+=1
            stats['gap_to_8192']+=int(ne['offset']%8192==0)
            stats['listed_in_block_table']+=int(gap==a.blocks[st+cnt])
    hn='graphic_itemiconpack_itemicon.hed'
    h=a.read(hn)
    d=a.read(hn[:-4]+'.dat')
    _,_,l=parse_ypac(h,d)
    n,_,b=l[0]
    im=decode_exg_frame(*parse_exg_frames(b)[0])
    r=replace_exg_frames(b,{0:im})
    nh,nd=rebuild_ypac(h,d,{n:r})
    stats['itemicon_aligned_before']=sum(len(q)%2048==0 for _,_,q in l)
    stats['first_original_len']=len(b)
    stats['first_new_len']=len(r)
    stats['following_offsets_misaligned']=sum(o%2048!=0 for _,o in struct.iter_unpack('<64xII',nh[0x410:]))
    assert len(l)==len(parse_ypac(nh,nd)[2])
r=json.loads(load(ROOT/'outputs/text_json/all_text_zh_jp.json'))['entries']
stats['at_risk_controls_unique_records']=sum(bool(re.search(r'@y|@n|@r[0-9]?|%\dr|@%dr',x['jp'])) for x in r)
save('layout.json',stats)
print(stats)
with TemporaryDirectory(dir=D) as tmp:
    checks.SCRATCH_DIR=Path(tmp)
    checks.ANALYSIS_DIR=D
    with contextlib.redirect_stdout(io.StringIO()):checks.main()
    print({k:x['status'] for k,x in json.loads(load(D/'roundtrip_verification.json')).items()})

