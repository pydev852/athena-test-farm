import json,re,glob,collections,gzip,os
CUR='dQw4w9WgXcQ'
rows=[]
for D in sorted(glob.glob('r[345]/ytpre-*/*')):
    job=os.path.basename(D)
    if job in ('base-p2',): continue
    tl=open(D+'/timeline.txt').read()
    vs=[(float(m.group(1)),int(m.group(2)),m.group(3)) for m in re.finditer(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+)",tl,re.M)]
    ends={int(m.group(2)):float(m.group(1)) for m in re.finditer(r"^(\d+\.\d+) \S+ VIDEO_END (\d+)",tl,re.M)}
    fl=[json.loads(l) for l in open(D+'/mitm/flows.jsonl')]
    act=os.path.basename(D).split('-')[0]
    for t0,i,vid in vs:
        if vid!=CUR: continue
        if job.endswith('p1') and i>0: continue   # run 3: only the first play was a real fresh play of this video
        t1=ends.get(i,t0+200)
        w=[f for f in fl if t0<=f['t_req']<t1]
        yp=[f for f in w if f['host']=='youtubei.googleapis.com' and f['path'] in ('/youtubei/v1/player','/youtubei/v1/get_watch')]
        ab=[f for f in w if f['path'].startswith('/youtubei/v1/player/ad_break')]
        ini=[f for f in w if f['path']=='/initplayback' and f.get('resp_len',0)>10000]
        advids=set(); mixed=0; adfirst=None
        for f in w:
            v=(f.get('ump') or {}).get('vids') or []
            a=[x for x in v if x!=CUR]
            if a:
                advids|=set(a); adfirst=adfirst or round(f['t_req']-t0,1)
                if CUR in v: mixed+=1
        # ad ids from action log too
        if os.path.exists(D+'/mitm/actions.jsonl'):
            for l in open(D+'/mitm/actions.jsonl'):
                a=json.loads(l)
                if t0<=a['t']<t1 and a.get('ad_vid'): advids.add(a['ad_vid'])
        inplayer=any(any(x.encode() in (gzip.open(f"{D}/mitm/bodies/{f['body']}.resp.gz").read() if f.get('body') and os.path.exists(f"{D}/mitm/bodies/{f['body']}.resp.gz") else b'') for x in advids) for f in yp)
        rows.append(dict(job=job,i=i,path='onesie' if ini and not yp else ('player' if yp and not ini else ('both' if yp else 'none')),
             ads=len(advids), adlist=('player' if inplayer else ('onesie-mixed' if mixed else ('?' if advids else '-'))),
             ad_break=len(ab), adfirst=adfirst))
for r in rows: print(r)
c=collections.Counter((r['path'],r['ads']>0,r['adlist'],r['ad_break']) for r in rows)
print(len(rows),'plays'); 
for k,v in c.most_common(): print(v,k)
