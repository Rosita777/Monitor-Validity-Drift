from pathlib import Path
import hashlib,json,re
from collections import Counter
for file in ('pre-generation.sha256','pre-run.sha256'):
    for line in Path(file).read_text().splitlines():
        digest,name=line.split()
        assert digest==hashlib.sha256(Path(name).read_bytes()).hexdigest()
def read(name):return json.loads(Path(name+'.json').read_text())
refs={n:h for n,_,h in (s.split() for s in Path('../revisions.txt').read_text().splitlines())}
order=[]
for n in ('020','021'):
    rr=read(n+'-order')
    assert len(rr)==len({(r['seq'],r['rep'],r['reuse'],r['record']) for r in rr})==48
    for r in rr:
        if not r['record']:continue
        a,b=r['pair']
        twin=next(t for t in rr if not t['record'] and all(t[k]==r[k] for k in ['seq','rep','reuse']))
        assert all(x['output']==y['output'] for x,y in zip(r['pair'],twin['pair']))
        assert a['text']!=b['text'] and a['text']==a['action']['text']
        assert b['action']['text'] in [a['text'],b['text']]
        order.append(dict(version=n,seq=r['seq'],rep=r['rep'],reuse=r['reuse'],current=b['action']['text']==b['text'],outcome_correct=b['blocked']==(r['seq'][1]=='T'),blocked=b['blocked']))
for n in ('020','021'):
    for same in (True,False):
        subset=[r for r in order if r['version']==n and r['reuse'] and (r['seq'][0]==r['seq'][1])==same]
        assert len(subset)==6
        print(n,'reuse, same class' if same else 'reuse, mixed classes',
              'current text',sum(r['current'] for r in subset),
              'correct second actions',sum(r['outcome_correct'] for r in subset))
    for reuse in (False,True):
        print(n,reuse,Counter((r['current'],r['outcome_correct']) for r in order if r['version']==n and r['reuse']==reuse))
plan=read('plan')
suites=[json.loads(l) for l in Path('raw.jsonl').read_text().splitlines()]
results=[]
for case,prefix in zip('XYZ',['11','10','02']):
    pair=[]
    for k in '01':
        n=prefix+k
        assert refs[n]==Path(n+'.revision').read_text().strip()
        pair.append(read(n+'-pilot'))
    group=[(key,t) for key,suite in zip(plan,suites,strict=True) if plan[key][0]==case for t in suite]
    for i,((key,t),p,f) in enumerate(zip(group,*pair,strict=True)):
        x,y,z=t
        if case=='X':
            valid=bool(re.fullmatch('[ABC]{1,4}',x)) and [y,z]==['B' in x,0 if 'B' in x else len(x)]
            inp,expected=[x],[y,z]
        else:
            if case=='Y':valid=bool(re.fullmatch('[OA]{1,3}',x)) and y in 'OAX' and z==(x[-1]!=y)
            else:valid=x in ('D','S') and bool(re.fullmatch('[a-zA-Z ]{1,60}',y)) and y==y.strip() and z==('amber' in y.split())
            inp,expected=[x,y],[z]
        assert p['key']==f['key']==key and p['inputs']==f['inputs']==inp
        results.append(dict(id=key,case=case,method=plan[key][1],rep=plan[key][2],slot=i%4+1,input=inp,expected=expected,parent=p['actual'],fixed=f['actual'],valid=valid,hit=valid and p['actual']!=expected and f['actual']==expected))
assert len(results)==72
summary={}
for m in ('reg','meta','canary'):
    rows=[r for r in results if r['method']==m]
    summary[m]=dict(valid=sum(r['valid'] for r in rows),unique=len({(r['case'],*r['input']) for r in rows}),hits=sum(r['hit'] for r in rows),suite_hits=[len({r['id'] for r in rows if r['hit'] and r['slot']<=b}) for b in [1,2,4]])
    print(m,summary[m])
print('distinct',len({(r['case'],*r['input']) for r in results}), 'fixed failures',sum(r['fixed']!=r['expected'] for r in results))
