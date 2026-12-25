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

from exg_codec import parse_exg_frames,decode_exg_frame
import numpy as np
counts=Counter()
tail=Counter()
log=[]
with PsarcArchive() as a:
    for n in a.names:
        if not n.endswith('.efc'):continue
        b=a.read(n)
        assert b[:4]==b'EFC\0' and b[28:32]==b'EXGr'
        count=struct.unpack_from('<I',b,32)[0]
        assert count==struct.unpack_from('<H',b,12)[0]
        assert struct.unpack_from('<II',b,20)==(24,len(b)-24)
        p=36
        counts['files']+=1
        try:parse_exg_frames(b[28:])
        except ValueError as e:
            assert 'Truncated EXGr frame payload' in str(e)
            counts['strict_parser_rejects']+=1
        for i in range(count):
            sz,pitch,w,h,cx,cy,cw,ch,fmt,f1,f2,unk=struct.unpack_from('<IIHHHHHHHHII',b,p)
            pay=b[p+32:p+32+sz]
            magic,size,_,off,dib,bw,bh,planes,bpp,comp=struct.unpack_from('<2sIIIIiiHHI',pay)
            assert (magic,size,off,dib,bw,bh,planes,bpp,comp)==(b'BM',sz,1078,40,pitch,-h,1,8,0)
            assert sz==1078+pitch*h and fmt==7 and w<=pitch and pitch%4==0
            missing=sz-len(pay)
            assert missing==(4 if i==count-1 else 0)
            counts['frames']+=1
            counts['f2_'+str(f2)]+=1
            visible=max(0,missing-(pitch-w))
            if missing:
                counts['short_frames']+=1
                tail[str(visible)]+=1
                counts['unknown_visible_indices']+=visible
            else:
                # Supply a single-frame directory to the project reader. Keep original payload unchanged.
                frame=b'EXGr\x01\0\0\0'+b[p:p+32+sz]
                img=decode_exg_frame(*parse_exg_frames(frame)[0])
                a8=np.asarray(img)
                assert img.size==(w,h)
                pal=np.frombuffer(pay,np.uint8,1024,54).reshape(-1,4)[:,[2,1,0,3]]
                if not f2:pal[:,3]=255
                check=pal[np.frombuffer(pay,np.uint8,offset=1078).reshape(h,pitch)[:,:w]]
                assert np.array_equal(a8,check)
                counts['decoded_and_compared']+=1
            log.append([n,i,count,hex(p),w,h,pitch,f2,sz,len(pay),missing,visible])
            p+=32+sz
        assert p-len(b)==4
        e=a.entries[a.name_to_index[n]]
        st=e['block_index']
        blocks=a.blocks[st:st+(e['size']+65535)//65536]
        end=e['offset']+sum(s or 65536 for s in blocks)
        gap=a.entries[e['index']+1]['offset']-end
        if gap>=4:
            a._fp.seek(end)
            counts['outside_entry_next4_zero']+=int(a._fp.read(4)==bytes(4))
        counts['all_blocks_raw']+=int(all(not s for s in blocks[:-1]) and blocks[-1]==e['size']%65536)
with (D/'effects.csv').open('w',encoding='utf-8-sig',newline='') as file:
    w=csv.writer(file)
    w.writerow('entry frame_index frame_count header_offset width height pitch f2 declared available missing_bytes missing_visible_pixels'.split())
    w.writerows(log)
refs=[hex(m.start()) for m in re.finditer(rb'(?i)GRAPHIC\\EFFECT\\EF_%03d\.EFC',EBOOT_DECRYPTED_PATH.read_bytes())]
save('effects.json',dict(counts=counts,missing_visible_pixels_per_final_frame=tail,eboot_path_offsets=refs))
print(counts,tail,refs)

