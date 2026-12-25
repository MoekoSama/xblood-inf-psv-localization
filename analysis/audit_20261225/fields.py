import sys, struct, json, csv, re, collections
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / 'scripts'))
from xblood_core import PsarcArchive, parse_ypac, decode_token, parse_gpd, parse_page_container
from extract_all_text import TABLEPACK_SCHEMAS, SCRIPT_TEXT_OPCODES

out = Path('analysis/audit_20261225')
entries = json.loads(Path('outputs/text_json/all_text_zh_jp.json').read_text(encoding='utf-8'))['entries']
master = collections.defaultdict(list)
for e in entries:
    master[e['id']].append(e['jp'])
counts = collections.Counter()
ops = collections.Counter()
tables = {}
issues = []
candidates = []
checks = collections.Counter()
post_nul = []
pattern = re.compile(r'[\u3041-\u3096\u30a1-\u30fa\u3400-\u9fff\u3000-\u303fー々]{2,}')
kana = re.compile(r'[\u3041-\u3096\u30a1-\u30fa]')
def compare(key, value, group):
    if not value: return
    checks[group + ':records'] += 1
    if master.get(key) != [value]:
        issues.append({'type':'master_mismatch','id':key,'value':value,'master':master.get(key,[])})
def scan(buf, origin, base, kind):
    if not buf: return
    for enc in ('cp932','utf-8'):
        s = buf.decode(enc, errors='surrogateescape')
        for m in pattern.finditer(s):
            t = m.group()
            if not kana.search(t) and len(t) < 4: continue
            off = len(s[:m.start()].encode(enc, errors='surrogateescape'))
            candidates.append({'source':origin,'offset':base+off,'kind':kind,'encoding':enc,'text':t[:160]})
with PsarcArchive() as arc:
    raw = arc.read('event_script.dat')
    p = si = 0
    while p < len(raw):
        tag, size = struct.unpack_from('<II',raw,p)
        dec = decode_token(raw[p+8:p+8+size])
        padding = raw[p+8+size:(p+8+size+3)&~3]
        if any(padding): counts['event_nonzero_outer_padding'] += 1
        p = (p+8+size+3)&~3
        q = ri = 0
        while q < len(dec):
            if q+8 > len(dec): raise ValueError(('event header',si,q))
            op, n = struct.unpack_from('<II',dec,q)
            if q+8+n > len(dec): raise ValueError(('event size',si,q,n,len(dec)))
            ops[op] += 1
            pay = dec[q+8:q+8+n]
            origin = f'event_script/{tag:#010x}/rec_{ri:05d}_op{op}'
            if op in SCRIPT_TEXT_OPCODES:
                pre = 4 if op == 159 else 0
                if len(pay) < pre: issues.append({'type':'short_prefix','source':origin})
                field = pay[pre:]
                head, sep, tail = field.partition(b'\0')
                try: compare(origin,head.decode('cp932'),'event')
                except UnicodeDecodeError: issues.append({'type':'event_decode','source':origin})
                if any(tail):
                    counts['event_nonzero_after_nul'] += 1
                    issues.append({'type':'event_nonzero_after_nul','source':origin,'offset':q+8+pre+len(head)+1,'hex':tail.hex()})
                    scan(tail,origin,q+8+pre+len(head)+1,'after_nul')
                if not sep: counts['event_no_nul'] += 1
            else:
                scan(pay,origin,q+8,'outside_opcode')
            q += 8+n
            ri += 1
        if q != len(dec): issues.append({'type':'event_alignment','script':si})
        si += 1
    counts['scripts'] = si
    _,_, members = parse_ypac(arc.read('table_tablepack.hed'),arc.read('table_tablepack.dat'))
    for name,_,comp in members:
        data = decode_token(comp)
        schema = TABLEPACK_SCHEMAS.get(name)
        info = {'bytes':len(data),'schema':bool(schema)}
        tables[name] = info
        if not schema:
            scan(data,name,0,'unmapped_member')
            continue
        stride, fields = schema
        info.update(stride=stride,rows=len(data)//stride,remainder=len(data)%stride,fields=fields)
        if len(data)%stride: issues.append({'type':'table_stride','source':name})
        ordered = sorted(fields,key=lambda x:x[1])
        for row in range(len(data)//stride):
            start = row*stride
            cursor = 0
            for field,off,cap in ordered:
                if off < cursor or off+cap > stride: raise ValueError(('overlap',name,field))
                scan(data[start+cursor:start+off],name,start+cursor,'outside_schema')
                slot = data[start+off:start+off+cap]
                head,sep,tail = slot.partition(b'\0')
                key = f'tablepack/{name}/row_{row:04d}/{field}'
                try: compare(key,head.decode('cp932'),'tablepack')
                except UnicodeDecodeError: issues.append({'type':'slot_decode','id':key})
                if not sep: issues.append({'type':'slot_no_nul','id':key})
                if any(tail):
                    counts['table_nonzero_after_nul'] += 1
                    post_nul.append({'id':key,'offset':start+off+len(head)+1,'hex':tail.hex(),'head':head.decode('cp932',errors='replace')})
                    scan(tail,name,start+off+len(head)+1,'after_nul')
                cursor = off+cap
            scan(data[start+cursor:start+stride],name,start+cursor,'outside_schema')
    raw = arc.read('table_strtbl.gpd')
    _,_,cols,rows = parse_gpd(raw)
    counts['gpd_rows'] = len(rows)
    for i,row in enumerate(rows):
        if len(row) != 3: issues.append({'type':'gpd_columns','row':i})
        if len(row) >= 3:
            compare(f'table_strtbl/row_{i:04d}/{row[1] or row[0]}',row[2],'gpd')
        for j,value in enumerate(row):
            if j != 2 and value:
                checks[f'gpd_col_{j}:nonempty'] += 1
                if kana.search(value) or re.search(r'[\u3400-\u9fff]',value):
                    issues.append({'type':'gpd_nontext_column_japanese','row':i,'column':j,'value':value})
    for name in ('event_information','event_tutorial'):
        pages = parse_page_container(arc.read(name+'.dat'))
        counts[name+'_pages'] = len(pages)
        for page in pages:
            i = page['index']
            compare(f'{name}/page_{i:03d}/title',page['title'],name)
            for j,value in enumerate(page['lines']):
                compare(f'{name}/page_{i:03d}/line_{j:03d}',value,name)
summary = {'counts':counts,'opcodes':ops,'tables':tables,'gpd_columns':cols,'table_post_nul':post_nul,'checks':checks,'issues':issues,'candidate_counts':dict(collections.Counter((x['kind']+' / '+x['encoding']) for x in candidates)),'candidate_total':len(candidates)}
(out/'fields.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
with (out/'fields.csv').open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['source','offset','kind','encoding','text'])
    w.writeheader()
    w.writerows(candidates)
print(json.dumps({'counts':counts,'checks':checks,'issues':len(issues),'candidates':len(candidates)},ensure_ascii=False))


