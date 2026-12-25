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

from PIL import Image
import numpy as np
from exg_codec import parse_exg_frames,decode_exg_frame,replace_exg_frames
images=json.loads(load(ROOT/'analysis/image_manifest.json'))['images']
byname={Path(x['entry']).name.lower():x for x in images if x['source_kind']=='loose_exg' and x['frame_count']==1}
match=[]
blank=[]
groups=defaultdict(list)
stats=Counter()
for x in images:
    with Image.open(x['output_path']) as im:
        im=im.convert('RGBA')
        if not im.getchannel('A').getbbox():
            blank.append(x['output_path'])
        key=(im.size,hashlib.sha256(im.tobytes()).hexdigest())
        groups[key].append(str(Path(x['output_path']).relative_to(ROOT/'outputs/images')))
        if x['source_kind']!='ypac_exg' or x['fmt']!=0:continue
        y=byname.get(x['entry'].replace('\\','_').lower())
        if not y or y['fmt']!=7:continue
        stats['equal_canvas']+=int((x['w'],x['h'])==(y['w'],y['h']))
        with Image.open(y['output_path']) as ori:
            a=np.asarray(ori.convert('RGBA'),dtype=np.int16)
        pad=np.zeros((max(x['h'],y['h']),max(x['w'],y['w']),4),dtype=np.int16)
        pad[:y['h'],:y['w']]=a
        a=pad
        b=np.zeros_like(a)
        i,j=x['cy'],x['cx']
        b[i:i+im.height,j:j+im.width]=np.asarray(im)
        d=np.abs(a-b)
        mask=(a[:,:,3]>0)&(b[:,:,3]>0)
        union=(a[:,:,3]>0)|(b[:,:,3]>0)
        stats['silhouette_iou_gt_90']+=int(mask.sum()>0.9*union.sum())
        matched=int(np.all(a==b))
        metrics=[x['container'],x['entry'],y['entry'],round(float(mask.sum()/max(1,union.sum())),5),matched,int(d[:,:,3].max()),round(float(d[mask,:3].mean()),4) if mask.any() else 0,round(float(np.abs(a[mask,:3]-b[mask,2::-1]).mean()),4) if mask.any() else 0]
        match.append(metrics)
        stats['exact_including_hidden']+=matched
        stats['exact_visible']+=int(np.all(d[union]==0))
        stats['alpha_exact']+=int(not d[:,:,3].any())
        stats['rgb_better_than_swap']+=int(metrics[-2]<metrics[-1])
        stats['rgb_worse_than_swap']+=int(metrics[-2]>metrics[-1])
stats['pairs']=len(match)
stats['unique_loose']=len({x[2] for x in match})
stats['unique_rgba_all']=len(groups)
stats['duplicate_groups']=sum(len(v)>1 for v in groups.values())
with (D/'cross_format.csv').open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.writer(f)
    w.writerow('pack packed_entry loose_entry alpha_iou exact alpha_max rgb_mae swapped_rb_mae'.split())
    w.writerows(match)
save('cross_format.json',dict(summary=stats,transparent=blank))
save('duplicates.json',[g for g in groups.values() if len(g)>1])
print(stats,match[:3])

