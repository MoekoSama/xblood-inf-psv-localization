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

E=EBOOT_DECRYPTED_PATH.read_bytes()
original=json.loads(load(ROOT/'outputs/text_json/by_source/eboot_ui.json'))
indexed={int(x['meta']['file_offset'],16):x for x in original}
# Use the ELF payload within SELF. Only aligned literal values, not a full relocation or control-flow analysis.
elf=struct.unpack_from('<Q',E,16)[0]
assert E[elf:elf+4]==b'\x7fELF'
ph=struct.unpack_from('<Q',E,72)[0]
kind,off,va=struct.unpack_from('<III',E,ph)
assert kind==1
base=va-elf-off
refs=defaultdict(list)
for i,(v,) in enumerate(struct.iter_unpack('<I',E)):
    if 0<=v-base<len(E):refs[v-base].append(i*4)
def hx(i):return f'0x{i:06x}'
def pointers(i):return [hx(k) for k in refs.get(i,())]
risk=[]
for i,x in indexed.items():
    length=len(x['jp'].encode())
    assert E[i:i+length+1]==x['jp'].encode()+b'\0'
    for j in range(i+1,i+x['max_bytes']+1):
        if j in refs:
            risk.append(dict(id=x['id'],original_bytes=length,advertised=x['max_bytes'],possible_target=hx(j),delta=j-i,values_at=pointers(j)))
rx=re.compile(rb'(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})+')
pool=[]
all_kanas=[]
for m in rx.finditer(E):
    i=m.start()
    if i in indexed:continue
    try:s=m[0].decode('utf8')
    except UnicodeDecodeError:continue
    if re.search('[ぁ-ヿ一-鿿]{2,}',s):
        all_kanas.append((hx(i),s[:90]))
    if i%4 or not 0x1a8e00<=i<0x1c03b8 or E[m.end()]!=0:continue
    if re.search('[ぁ-ヿ一-鿿]',s):reason='Japanese suffix'
    elif re.search('[Ａ-Ｚａ-ｚ０-９]',s):reason='Fullwidth alphanumeric'
    elif not s.isascii():reason='Symbol or non-ASCII'
    elif re.fullmatch(r'(?:Male|Female|Good|CodeBreak|Fear|Jamming|Crazy|Sleep|Poison|Paralyze|KnockOut|Melancholy|Dying|Crash|Lost|FIRE|WATER|WIND|EARTH|DARK|LIGHT|DRUG|VIRUS|ENERGY|BIO|NANO|WizCode|HealCode|PsiCode|TranceCode|OFF|ON|EXIT|[0-9]{1,5})',s):reason='Selected ASCII candidate'
    else:continue
    pool.append([hx(i),reason,s,len(m[0]),len(pointers(i))])
with (D/'eboot_candidates.csv').open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.writer(f,quoting=csv.QUOTE_ALL)
    w.writerow(['offset','classification','text_for_review','original_bytes','aligned_value_hits'])
    for i,reason,s,n,c in pool:
        w.writerow([i,reason,"'"+s if s.startswith(('=','+','-','@','\t','\r','\n')) else s,n,c])
# Heuristic searches intentionally retain the distinction between character tables and strings.
wide={}
for enc in ('utf-16le','utf-16be'):
    for j in (0,1):
        text=E[j:].decode(enc,'surrogatepass') if len(E[j:])%2==0 else E[j:-1].decode(enc,'surrogatepass')
        wide[enc+'+'+str(j)]=[(hx(len(text[:m.start()].encode(enc,'surrogatepass'))+j),m[0][:30]) for m in re.finditer('[ぁ-ヿ一-鿿。、！？ー]{5,}',text) if len(re.findall('[ぁ-ヿ]',m[0]))>=3]
sjis=[(hx(m.start()),m[0].decode('cp932','replace')[:60]) for m in re.finditer(rb'(?:\x82[\x9f-\xf1]|\x83[\x40-\x7e\x80-\x96]){3,}',E)]
quiz=[x['id'] for i,x in indexed.items() if 0x1b2100<=i<0x1b2b00 and '/' in x['jp']]
out=dict(path=str(EBOOT_DECRYPTED_PATH),sha256=digest(EBOOT_DECRYPTED_PATH),base=hex(base),indexed=len(indexed),debug=sum(x['meta']['is_likely_debug'] for x in original),indexed_offsets_with_aligned_hits=sum(i in refs for i in indexed),expanded=sum(x['max_bytes']>x['meta']['orig_byte_len'] for x in original),padding_hits=risk,candidate_types=Counter(k[1] for k in pool),extra_utf8_runs_2_or_more=all_kanas,wide_heuristic=wide,cp932_kana_runs=sjis,quiz_alias_candidates=quiz)
save('eboot.json',out)
print(out['candidate_types'],out['extra_utf8_runs_2_or_more'][:20],len(risk),len(quiz),len(sjis))
print([x for x in pool if x[1]=='Japanese suffix' or x[0] in ['0x1aa7d0','0x1aa834','0x1aac1c','0x1aa684']])

