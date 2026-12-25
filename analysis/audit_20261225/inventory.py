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

from exg_codec import parse_exg_frames,decode_exg_frame,replace_exg_frames
import numpy as np
from PIL import Image
stats=Counter()
exts=Counter()
inner=Counter()
anomalies=[]
samples={}
pictures=[]
packs=[]
def scan(n,b):
    for sig in [b'EXGr',b'\x89PNG\r\n\x1a\n',b'GXT\0',b'DDS ',b'GIM.',b'MIG.',b'\xff\xd8\xff\xe0\0\x10JFIF',b'GIF89a']:
        pos=b.find(sig)
        if pos>=0:
            anomalies.append((n,sig.hex(),pos,b.count(sig)))
    if b.startswith(b'BM') and len(b)>=54 and struct.unpack_from('<I',b,14)[0] in (12,40,108,124):
        anomalies.append((n,'BMP',0))
def inspect(n,b):
    if not n.lower().endswith('.exg'):
        scan(n,b)
        return
    stats['exg']+=1
    fs=parse_exg_frames(b)
    stats['multi_exg']+=int(len(fs)>1)
    assert b.startswith(b'EXGr')
    if b.count(b'EXGr')!=1:anomalies.append((n,'nested EXGr'))
    total=8+sum(32+m.dsz for m,p in fs)
    if total!=len(b):
        stats['padded_containers']+=1
        stats['noop_rebuild_drops_container_padding']+=int(replace_exg_frames(b,{})!=b)
        samples.setdefault('padded',[n,len(b),total])
    for m,p in fs:
        if m.fmt==0:
            changed=replace_exg_frames(b,{m.index:decode_exg_frame(m,p)})
            stats['bgra_reencode']+=1
            if changed!=b:
                stats['bgra_container_changed']+=1
                new,p2=parse_exg_frames(changed)[m.index]
                if (new.w,new.h)!=(m.w,m.h):
                    stats['bgra_canvas_changed']+=1
                    samples.setdefault('changed_canvas',[n,m.index,[m.w,m.h],[new.w,new.h]])
                if p2!=p:
                    stats['bgra_payload_changed']+=1
                    samples.setdefault('changed_payload',[n,m.index,len(p),len(p2)])
            if len(p)>m.ch*m.pitch:
                stats['tail_'+('packed' if '/' in n else 'loose')]+=1
                if any(p[m.ch*m.pitch:]):stats['nonzero_tail_'+('packed' if '/' in n else 'loose')]+=1
        else:
            assert p[:2]==b'BM'
            assert struct.unpack_from('<I',p,10)[0]==1078
            au=p[57:1078:4]
            stats['f2_'+str(m.f2)+'_pal_alpha_'+('all_zero' if not any(au) else 'full' if min(au)==255 else 'mixed')]+=1
            if not m.f2 and 'opaque_test' not in samples:
                im=decode_exg_frame(m,p)
                im.putpixel((0,0),(*im.getpixel((0,0))[:3],0))
                rb=replace_exg_frames(b,{m.index:im})
                samples['opaque_test']=[n,m.index,0,decode_exg_frame(*parse_exg_frames(rb)[m.index]).getpixel((0,0))[3]]
        pictures.append([n,m.index,m.fmt,m.f2,m.w,m.h,m.cx,m.cy,m.cw,m.ch,m.dsz,m.dsz-m.ch*m.pitch if m.fmt==0 else 0,len(b)-total])
with PsarcArchive() as a:
    stats['psarc_entries']=len(a.names)
    stats['digest_errors']=a.verify_digests()
    stats['duplicate_names_casefold']=len(a.names)-len(set(n.casefold() for n in a.names))
    stats['manifest_final_lf']=a.read_by_index(0).endswith(b'\n')
    for n in a.names:
        exts[Path(n).suffix.lower()]+=1
        if n.endswith('.dat') and n[:-4]+'.hed' in a.names:continue
        b=a.read(n)
        if n.endswith('.hed'):
            dn=n[:-4]+'.dat'
            raw=a.read(dn)
            v,h,l=parse_ypac(b,raw)
            pos=len(h)
            spans=sorted((off,off+sz) for sz,off in struct.iter_unpack('<64xII',b[pos:]))
            gaps=sum(end!=start for (_,end),(start,_) in zip(spans,spans[1:]))
            assert not gaps and spans[0][0]==0 and spans[-1][1]==len(raw)
            stats['ypac_v'+str(v)]+=1
            packs.append([n,v,len(l),len(raw),gaps])
            for nm,_,d in l:
                inner[Path(nm).suffix.lower()]+=1
                inspect(dn+'/'+nm,d)
                if n=='map_mapdatpack.hed':
                    dec=decode_token(d)
                    stats['maps_decoded']+=1
                    scan(dn+'/'+nm+' decoded',dec)
                    for enc in ('cp932','utf8'):
                        for match in re.finditer('[ぁ-ヿ一-鿿]{4,}',dec.decode(enc,'replace')):
                            if re.search('[ぁ-ヿ]',match[0]): anomalies.append((nm,enc,match[0][:50]))
            del l,raw
        else:inspect(n,b)
    for f in [EBOOT_DECRYPTED_PATH,*EBOOT_DECRYPTED_PATH.parent.rglob('*.suprx'),*PCSG_DIR.glob('*.bnk'),*PCSG_DIR.glob('*.fpo'),*PCSG_DIR.glob('*.vpo')]:
        scan(str(f.relative_to(GAME_ROOT)),f.read_bytes())
    for f in PCSG_DIR.glob('*.mp4'):
        raw=f.read_bytes()
        samples[f.name]=[raw[m.end()+8:m.end()+12].decode('ascii','replace') for m in re.finditer(b'hdlr',raw)]
    b=a.read('graphic_title_title.exg')
    im=decode_exg_frame(*parse_exg_frames(b)[2])
    from PIL import ImageDraw
    ImageDraw.Draw(im).rectangle([20,20,120,60],fill=(220,40,40,200))
    rb=replace_exg_frames(b,{2:im})
    diff=np.abs(np.asarray(im,dtype=np.int16)-np.asarray(decode_exg_frame(*parse_exg_frames(rb)[2]),dtype=np.int16))
    samples['title_edit']={'mean':float(diff.mean()),'max':int(diff.max())}
    diff[20:61,20:121]=0
    samples['title_edit'].update(outside_changed=int(np.any(diff,axis=2).sum()),outside_alpha_changed=int((diff[:,:,3]!=0).sum()),outside_max=int(diff.max()))
with (D/'frames.csv').open('w',newline='',encoding='utf-8-sig') as f:
    w=csv.writer(f)
    w.writerow('source frame fmt f2 width height cx cy cw ch payload_bytes bgra_extra_bytes exg_padding_bytes'.split())
    w.writerows(pictures)
report=dict(stats=stats,extensions=exts,inner=inner,samples=samples,signature_hits_to_review=anomalies,ypac=packs,sha256={str(p):digest(p) for p in [PAC_PATH,EBOOT_DECRYPTED_PATH,TROPHY_TRP_PATH,PARAM_SFO_PATH]})
save('inventory.json',report)
print(stats,inner,samples,len(anomalies),anomalies[:6])

