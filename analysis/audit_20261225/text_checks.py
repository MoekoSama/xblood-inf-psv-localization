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

from rebuild_text import *
from extract_all_text import extract_trophy,extract_param_sfo,extract_eboot_ui
from exf1_font_tool import parse_tbl,parse_exf1,collect_gb2312_chars
from tempfile import TemporaryDirectory
from PIL import Image
P=ROOT/'outputs/text_json'
master=P/'all_text_zh_jp.json'
data=json.loads(load(master))
R=data['entries']
ids={x['id']:x for x in R}
split=[]
for key in data['sources']:
    split.extend(json.loads(load(P/'by_source'/(key+'.json'))))
report={'master_sha256':digest(master),'rows':len(R),'unique_ids':len(ids),'unique_jp':len({r['jp'] for r in R}),'nonempty_zh':sum(bool(r['zh']) for r in R),'split_exact':split==R,'bad_hashes':sum(hashlib.sha256(x['jp'].encode()).hexdigest()[:16]!=x['jp_sha256'] for x in R)}
for key,func in [('trophy_sfm',extract_trophy),('param_sfo',extract_param_sfo),('eboot_ui',extract_eboot_ui)]:
    report[key+'_exact']=func()==json.loads(load(P/'by_source'/(key+'.json')))
F=ROOT/'outputs/font_demo'
enc=make_sjis_encoder(F/'custom_charmap.json')
with PsarcArchive() as a:
    hed,dat=[a.read('table_tablepack.'+ext) for ext in ['hed','dat']]
    def race(h,d):
        return decode_token(next(blob for n,_,blob in parse_ypac(h,d)[2] if n=='race.dat'))
    orig=race(hed,dat)
    names={x['id']:x['jp'] for x in R if x['id'].startswith('tablepack/race.dat/') and x['id'].endswith('/eng_name')}
    rh,rd,count=rebuild_tablepack(hed,dat,names,enc)
    same=race(rh,rd)
    bad=[i for i,(x,y) in enumerate(zip(orig,same)) if x!=y]
    details=[]
    for i in range(8):
        start=i*186
        k=f'tablepack/race.dat/row_{i:04d}/desc'
        raw=orig[start+56:start+186].split(b'\0')[0]
        details.append(dict(id=k,offset=start+56,first_bytes=raw[:4].hex(),current_prefix=ids[k]['jp'][:10],corrected_prefix=raw.decode('cp932')[:10],raw_attributes=orig[start+47:start+56].hex(' '),changed_offset=start+47,before=orig[start+47],after=same[start+47]))
    report['race']=dict(identical_english_names_written=count,changed_offsets=bad,rows=details)
    identity={}
    es=a.read('event_script.dat')
    identity['script']=rebuild_event_script(es,{},enc)[0]==es
    identity['tablepack']=rebuild_tablepack(hed,dat,{},enc)[:2]==(hed,dat)
    for name in ['event_information','event_tutorial']:
        raw=a.read(name+'.dat')
        identity[name]=rebuild_page_file(raw,name,{},enc)[0]==raw
    raw=a.read('table_strtbl.gpd')
    identity['strtbl']=rebuild_strtbl(raw,{})[0]==raw
    E=EBOOT_DECRYPTED_PATH.read_bytes()
    identity['eboot']=rebuild_eboot_ui(E,master,{})[0]==E
    report['empty_identity']=identity
    report['supplement']={}
    for n in a.names:
        if not n.endswith(('.lod','.gpd')):continue
        raw=a.read(n)
        cols,rows=struct.unpack_from('<II',raw,8)
        p=raw.index(b'Parm')+4
        nr=struct.unpack_from('<H',raw,p)[0]
        p+=2
        cells=[]
        while p<len(raw):
            size=struct.unpack_from('<H',raw,p)[0]
            p+=2
            assert raw[p+size]==0
            cells.append(raw[p:p+size])
            p+=size+1
        assert len(cells)%cols==0
        encoding='cp932' if n in ['table_texparts.lod','table_bgm.gpd','table_se.gpd','table_voice.gpd'] else 'utf8'
        table=[b.decode(encoding) for b in cells]
        hits=[sum(bool(re.search('[ぁ-ヿ一-鿿]',v)) for v in table[i::cols]) for i in range(cols)]
        try:parse_gpd(raw,encoding);error=None
        except ValueError as ex:error=str(ex)
        report['supplement'][n]=dict(header=rows,parm=nr,physical=len(cells)//cols,jp_per_column=hits,strict_parser_error=error)
    ef=a.read('event_eveflag.dat')
    flags=[ef[p+17:p+72].split(b'\0')[0].decode('cp932') for p in range(0,len(ef),72)]
    report['flags']=dict(rows=len(flags),nonempty=sum(bool(x) for x in flags),jp=sum(bool(re.search('[ぁ-ヿ一-鿿]',v)) for v in flags))
    def maps(reader):
        s=dict(parse_tbl(reader('table_sjis2uni.tbl')))
        u={un:sj for sj,un in parse_tbl(reader('table_uni2sjis.tbl')) if un}
        conflicts={chr(un):[hex(sj),chr(s.get(sj,0))] for un,sj in u.items() if s.get(sj)!=un}
        return s,u,conflicts
    _,_,old=maps(a.read)
    s,u,new=maps(lambda n:(F/n).read_bytes())
    utf=[x for x in R if x['id'].startswith(('table_strtbl/','eboot/'))]
    impact={k:{'mapping':val,'records':[x['id'] for x in utf if k in x['jp']]} for k,val in new.items() if any(k in x['jp'] for x in utf)}
    chars=set(''.join(x['jp'] for x in R if x['encoding']=='cp932'))
    cov={}
    for f in sorted(F.glob('*.exp')):
        glyphs=parse_exf1(f.read_bytes())['glyphs']
        cov[f.name]=dict(target_pass=sum(s.get(u.get(ord(c)))==ord(c) and u.get(ord(c)) in glyphs for c in collect_gb2312_chars()),cp932_missing=sorted(c for c in chars if ord(c)>127 and int.from_bytes(enc(c),'big') not in glyphs))
    report['font']=dict(asymmetric_original=len(old),asymmetric_demo=len(new),affected_utf8=impact,coverage=cov)
    # Exercise the capacity calculation without saving executable output.
    replacement={'eboot/0x1aa670':'1234567890123456789'}
    demo,_=rebuild_eboot_ui(E,master,replacement)
    report['eboot_padding_probe']={'before':E[0x1aa680:0x1aa684].hex(),'after':demo[0x1aa680:0x1aa684].hex()}
report['controls']={}
with TemporaryDirectory(dir=D) as td:
    path=Path(td)/'probe.json'
    def probe(rows):
        path.write_text(json.dumps(rows,ensure_ascii=False),encoding='utf8')
        try:return load_translations(path)
        except ValueError:return {}
    for label,pattern in [('party_or_name',r'@y'),('number',r'@n'),('r_prefix',r'@r[0-9]?'),('percent_color',r'%\dr'),('dynamic_color',r'@%dr'),('newline',r'\n')]:
        rows=[x for x in R if re.search(pattern,x['jp'])]
        x=rows[0]
        zh=re.sub(pattern,'%d' if label=='dynamic_color' else '',x['jp'],count=1)
        report['controls'][label]=dict(pattern=pattern,records=len(rows),occurrences=sum(len(re.findall(pattern,k['jp'])) for k in rows),example=x['id'],changed_passes=bool(probe([{**x,'zh':zh}])))
    x=next(x for x in R if '@y' in x['jp'])
    report['translation_probes']={
        'duplicate_last_wins':probe([dict(id='test',jp='abc',zh='first'),dict(id='test',jp='abc',zh='last')]),
        'nul_accepted':bool(probe([dict(id='unknown',jp='abc',zh='a\0b')])),
        'altered_jp_accepted':bool(probe([{**x,'jp':'abc','zh':'test'}])),
        'unhandled_ids':sum(x['id'].startswith(('param_sfo/','trophy/')) for x in R)}
native=Counter()
for x in json.loads(load(ROOT/'analysis/image_manifest.json'))['images']:
    if x['fmt']!='png':continue
    with Image.open(x['output_path']) as im:
        native[str((im.mode,'A' in im.getbands() or 'transparency' in im.info))]+=1
report['native_modes']=native
save('text_checks.json',report)
print({k:v for k,v in report.items() if k not in ('race','supplement')})
print(report['race']['changed_offsets'],report['supplement'])

