import sys, struct, json, hashlib, io, traceback
from pathlib import Path
from collections import Counter, defaultdict
import numpy as np
from PIL import Image
ROOT=Path(r'E:\Gemini\pcsg00398-xblood-inf')
HERE=ROOT/'analysis'/'audit_20261225'
sys.path.insert(0,str(ROOT/'scripts'))
from xblood_core import PsarcArchive, parse_ypac, PCSG_DIR, PAC_PATH, TROPHY_TRP_PATH
OUT=ROOT/'outputs'/'images'
manifest=json.loads((ROOT/'analysis'/'image_manifest.json').read_text(encoding='utf-8'))
rows=manifest['images']
by=defaultdict(list)
for r in rows:
    by[(r['source_kind'],r['container'],r['entry'],r['frame'])].append(r)
counts=Counter()
samples=defaultdict(list)
errors=[]
seen=set()
paths=Counter()
def note(k, value):
    if len(samples[k])<5: samples[k].append(value)
def err(kind, key, detail):
    errors.append({'kind':kind,'source':str(key),'detail':str(detail)})
def target(kind,container,entry,frame,dst,meta):
    key=(kind,container,entry,frame)
    seen.add(key)
    paths[str(dst).lower()]+=1
    rr=by.get(key,[])
    if len(rr)!=1:
        err('manifest_count',key,len(rr))
    else:
        r=rr[0]
        if Path(r['output_path'])!=dst: err('manifest_path',key,r['output_path'])
        for field,val in meta.items():
            if r.get(field)!=val: err('manifest_field',key,(field,r.get(field),val))
    return key
def compare(key,dst,rgba):
    if not dst.is_file():
        err('missing_png',key,str(dst)); return
    try:
        with Image.open(dst) as im:
            if im.format!='PNG': err('format',key,im.format)
            if im.size!=(rgba.shape[1],rgba.shape[0]):
                err('dimensions',key,(im.size,rgba.shape)); return
            got=np.asarray(im.convert('RGBA'))
            if not np.array_equal(got,rgba):
                mask=np.any(got!=rgba,axis=2)
                err('rgba',key,{'pixels':int(mask.sum()),'transparent_rgb':int((np.any(got[:,:,:3]!=rgba[:,:,:3],axis=2)&(rgba[:,:,3]==0)).sum())})
            counts['rgba_compared']+=1
    except Exception as e: err('png_read',key,e)
def exg(data,kind,container,entry,base):
    counts[kind+'_files']+=1
    try:
        if data[:4]!=b'EXGr': raise ValueError('magic')
        n=struct.unpack_from('<I',data,4)[0]
        p=8
        for i in range(n):
            d,pitch,w,h,cx,cy,cw,ch,fmt,f1,f2,unk=struct.unpack_from('<IIHHHHHHHHII',data,p)
            p+=32
            payload=memoryview(data)[p:p+d]; p+=d
            if len(payload)!=d: raise ValueError('short payload')
            dst=base.with_name(base.stem+f'_f{i:02d}.png') if n>1 else base.with_suffix('.png')
            meta=dict(frame_count=n,fmt=fmt,f1=f1,f2=f2,w=w,h=h,cx=cx,cy=cy,cw=cw,ch=ch,has_alpha=bool(f2) if fmt==7 else True)
            key=target(kind,container,entry,i,dst,meta)
            counts['exg_frames']+=1
            counts[f'fmt_{fmt}_f2_{f2}']+=1
            if cx or cy:
                counts['nonzero_crop_offset']+=1
                note('crop',{'path':str(dst),'canvas':[w,h],'rect':[cx,cy,cw,ch]})
            if cx+cw>w or cy+ch>h: counts['header_crop_outside_canvas']+=1; note('header_crop_outside',str(dst))
            if fmt==0:
                need=ch*pitch
                if pitch%4 or pitch<cw*4 or len(payload)<need: raise ValueError('invalid BGRA pitch')
                raw=np.frombuffer(payload,dtype=np.uint8,count=need).reshape(ch,pitch)
                rgba=raw[:,:cw*4].reshape(ch,cw,4)[:,:,[2,1,0,3]]
                counts['bgra_row_padding']+=int(pitch!=cw*4)
                tail=bytes(payload[need:])
                if tail:
                    counts['bgra_tail_frames']+=1
                    counts[f'bgra_tail_bytes_{len(tail)}']+=1
                    if any(tail): counts['bgra_nonzero_tail']+=1
                    note('bgra_tail',{'path':str(dst),'bytes':len(tail),'hex':tail[:16].hex()})
            elif fmt==7:
                if payload[:2]!=b'BM': raise ValueError('BMP magic')
                off=struct.unpack_from('<I',payload,10)[0]
                dib,bw,bh,planes,bpp,comp=struct.unpack_from('<IiiHHI',payload,14)
                if bpp!=8 or comp or bw<=0 or bh==0 or bw<w: raise ValueError(f'BMP geometry {bw} {bh} w={w}')
                stride=(bw+3)&~3
                pal=np.frombuffer(payload,dtype=np.uint8,count=((off-14-dib)//4)*4,offset=14+dib).reshape(-1,4)
                colors=pal[:,[2,1,0,3]].copy()
                if not f2: colors[:,3]=255
                idx=np.frombuffer(payload,dtype=np.uint8,count=stride*abs(bh),offset=off).reshape(abs(bh),stride)[:,:bw]
                if bh>0: idx=idx[::-1]
                rgba=colors[idx[:,:w]]
                counts['bmp_top_down' if bh<0 else 'bmp_bottom_up']+=1
                counts['bmp_width_padded']+=int(bw!=w)
                counts['bmp_row_padding']+=int(stride!=bw)
                if bw!=w: note('bmp_width',{'path':str(dst),'bmp_width':bw,'logical_width':w,'pitch':pitch})
                if abs(bh)!=ch: counts['bmp_height_diff_ch']+=1
                if cx+min(w,bw)>w or cy+abs(bh)>h:
                    counts['effective_crop_outside_canvas']+=1
                    note('effective_crop_outside',str(dst))
                tail=len(payload)-off-stride*abs(bh)
                if tail: counts['bmp_tail_frames']+=1; note('bmp_tail',{'path':str(dst),'bytes':tail})
            else: raise ValueError(f'fmt {fmt}')
            if rgba.shape[:2]!=(meta['ch'],meta['cw']) and fmt==0: err('decoded_shape',key,rgba.shape)
            if fmt==0 and (cx+cw>w or cy+ch>h): counts['effective_crop_outside_canvas']+=1
            rr=by.get(key,[])
            if rr and (rr[0].get('png_w'),rr[0].get('png_h'))!=(rgba.shape[1],rgba.shape[0]): err('manifest_png_dimensions',key,rgba.shape)
            if (rgba.shape[1],rgba.shape[0])!=(cw,ch):
                counts['decoded_vs_crop_size']+=1
                note('decoded_vs_crop_size',{'path':str(dst),'actual':[rgba.shape[1],rgba.shape[0]],'crop':[cw,ch]})
            if not np.any(rgba[:,:,3]):
                counts['fully_transparent_frames']+=1
                note('transparent',str(dst))
            if n>1: note('multi',str(dst))
            compare(key,dst,rgba)
        tail=data[p:]
        if tail:
            counts['exg_container_tail']+=1
            if any(b not in (0,205) for b in tail): err('container_tail',(kind,container,entry),tail[:16].hex())
            note('container_tail',{'entry':entry,'container':container,'bytes':len(tail),'values':sorted(set(tail))})
    except Exception as e: err('exg_decode',(kind,container,entry),repr(e))
def native(raw,kind,container,entry,dst):
    key=target(kind,container,entry,0,dst,dict(frame_count=1,fmt='png',has_alpha=True))
    counts[kind]+=1
    if not dst.is_file(): err('missing_png',key,str(dst)); return
    if dst.read_bytes()!=raw: err('native_bytes',key,str(dst))
    else: counts['native_byte_equal']+=1
    try:
        with Image.open(io.BytesIO(raw)) as im:
            r=by.get(key,[])
            if r and (r[0]['png_w'],r[0]['png_h'])!=im.size: err('native_manifest_dimensions',key,im.size)
            im.verify()
    except Exception as e: err('native_invalid',key,e)
with PsarcArchive(PAC_PATH) as arc:
    for name in arc.names:
        if name.lower().endswith('.exg'):
            exg(arc.read(name),'loose_exg','image.pac',name,OUT/'loose_exg'/name)
    for hn in arc.names:
        if not hn.lower().endswith('.hed'): continue
        dn=hn[:-4]+'.dat'
        _,_,entries=parse_ypac(arc.read(hn),arc.read(dn))
        for name,_,raw in entries:
            if name.lower().endswith('.exg'):
                exg(raw,'ypac_exg',dn,name,OUT/'ypac_exg'/Path(hn).stem/Path(*name.replace('\\','/').split('/')))
for src in sorted(PCSG_DIR.rglob('*.png')):
    rel=src.relative_to(PCSG_DIR)
    native(src.read_bytes(),'sce_sys_png','PCSG00398',str(rel).replace('\\','/'),OUT/'sce_sys'/rel)
trp=TROPHY_TRP_PATH.read_bytes()
_,_,_,n,esz,_=struct.unpack_from('>IIQIII',trp)
for i in range(n):
    p=0x40+i*esz
    name=trp[p:p+32].split(b'\0',1)[0].decode('ascii')
    off,size=struct.unpack_from('>QQ',trp,p+32)
    if name.upper().endswith('.PNG'):
        native(trp[off:off+size],'trophy_png','TROPHY.TRP',name,OUT/'trophy'/name)
for key,rr in by.items():
    if key not in seen: err('orphan_manifest',key,len(rr))
for path,num in paths.items():
    if num!=1: err('duplicate_output',path,num)
actual={str(p).lower() for p in OUT.rglob('*.png')}
for p in sorted(actual-set(paths)): err('extra_png',p,'not expected')
for p in sorted(set(paths)-actual): err('missing_output_path',p,'absent')
report={'counts':dict(counts),'manifest_rows':len(rows),'expected_outputs':len(paths),'actual_pngs':len(actual),'errors':errors,'samples':dict(samples),'scope':'Independent struct/numpy pixel reconstruction; PNG RGBA includes transparent RGB; no runtime rendering check.'}
(HERE/'pixels.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
(HERE/'pixels.log').write_text(json.dumps({k:v for k,v in report.items() if k not in ('samples','errors')},ensure_ascii=False,indent=2)+'\nerror_count='+str(len(errors))+'\n',encoding='utf-8')
print('frames',counts['exg_frames'],'outputs',len(actual),'errors',len(errors))

