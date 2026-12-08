import json,sys,re,os
j=sys.argv[1]; D=f"ytpre-{j}/{j}"
an={r['i']:r for r in json.load(open(f"{j}.json"))}
prog={r['i']:r for r in json.load(open(f"{D}/progress.json"))['videos']}
tl=open(f"{D}/timeline.txt").read()
for i,r in an.items():
    p=prog.get(i,{}); t0=p.get('t0')
    pr=[(round(m['t']-t0,1), 'A' if m.get('ad') else '-', (m['state'][0][2] if m['state'] else '')) for m in p.get('media',[])]
    adt=[t for t,a,_ in pr if a=='A']
    pos=[(t,int(x)) for t,a,x in pr if x not in ('',)]
    # first time content position > 1000 ms after which it increases
    cont=next((t for t,x in pos if x>1000),None)
    ui=re.findall(rf"UI -v{i}[ab] [^\n]*texts=(\[[^\n]*?\])", tl)
    bot=any('not a bot' in u for u in ui); err=any('error occurred' in u.lower() for u in ui)
    spons=any('Sponsored' in u for u in ui)
    ab=[(a['t'],a.get('err') or a.get('st')) for a in r['ad_break']]
    print(f"{j} #{i:2} {r['class']:16} ads={r['ad_vids'][:2]} player@{r['player_t']} onesie@{r['onesie_t']} ad_break={ab} "
          f"adMedia1={r['t_first_ad_media']} cont1={r['t_first_content_media']} nAct={len(r['actions'])} "
          f"probeAd={'%s..%s(%d)'%(adt[0],adt[-1],len(adt)) if adt else '-'} contPos>1s@{cont} lastpos={pos[-1] if pos else None} "
          f"backoff={r['backoffs'][:3]} sabrErr={r['sabr_errors'][:2]} ctx={r['ctx_updates']} {'BOT' if bot else ''}{'ERR' if err else ''}{' Spons' if spons else ''}")
