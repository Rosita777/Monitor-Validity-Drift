"""Rebuild the target coverage chart and the paired observation matrix."""
import csv
import json
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
import matplotlib.pyplot as plt

D = Path(__file__).resolve().parent
with (D / "cases.csv").open() as source:
    cases = list(csv.DictReader(source))
records = json.loads((D / "observations.json").read_text())
data = {(r["id"], r["event"], r["version"]): r["extended"] for r in records}
assert len(data) == len(records) == 72
names = ("Invariant|NeMo regex|NeMo vision|Promptfoo tool|Promptfoo file|Promptfoo cap|"
         "LiteLLM hook|LiteLLM input|LiteLLM stream|LiteLLM rules|Haystack|SK Python|"
         "SK .NET|LangChain4j|LangChain|CrewAI|Agents JS|AutoGen").split("|")

def status(i, event, key):
    pair = tuple(data[i,event,v][key] for v in ("parent","fixed"))
    if None in pair:
        return "missing"
    assert pair[1]
    return "stable" if pair[0] else "restored"

mpl.rcParams.update({"pdf.fonttype":42, "font.family":"DejaVu Sans"})
ink, blue, green = "#12283C", "#235D85", "#075642"
fig = plt.figure(figsize=(10.5,3.34))
ax = fig.add_axes([0,0,1,1])
ax.set(xlim=(0,1050),ylim=(334,0))
ax.axis("off")
def label(x,y,value,size=10.4,align="left",bold=False,color=ink):
    ax.text(x,y,value,fontsize=size,ha=align,va="center",color=color,
            weight="bold" if bold else "normal")
def line(x1,x2,y,color="#B3C8D1"):
    ax.plot([x1,x2],[y,y],color=color,lw=.7)
label(143,14,"(a)  Target coverage",13,"center",True)
label(674,14,"(b)  Paired observations by mechanism",13,"center",True)
for j,(key,title) in enumerate(zip("VRCH",["Visibility","Recognition","Response","Hook participation"])):
    counts=[status(i,"target",key) for i in range(1,19)]
    a,b=counts.count("restored"),counts.count("stable")
    y=49+j*61
    label(6,y,title+' ('+key+')',10.6,bold=True)
    label(282,y,f"{a+b}/18",10.8,"right",True)
    ax.barh(y+24,276,left=6,height=18,color="#F0F4F6")
    for start,n,fc,tc in [(0,a,blue,"white"),(a,b,"#BCE4D3",green)]:
        if n:
            ax.barh(y+24,276*n/18,left=6+276*start/18,height=18,color=fc)
            label(6+276*(start+n/2)/18,y+24,str(n),9.7,"center",True,tc)
label(144,281,"Cases with paired target records",10.2,"center")
seen=[]
for col,groups in enumerate([("Carrier","Surface"),("Authority","Adapter")]):
    x=312+375*col
    for j,event in enumerate(("Target","Control")):
        left=x+163+j*96
        label(left+33,43,event,10.6,"center",True,green if j else ink)
        line(left-10,left+76,55)
        for k,key in enumerate("VRCH"):
            label(left+k*22,67,key,9.9,"center",True)
    y=68
    for family in groups:
        label(x,y,family,10.6,bold=True,color=green)
        for i,c in enumerate(cases,1):
            if c["family"]!=family:
                continue
            seen.append(i)
            y+=21
            label(x,y,f"{i:02}  {names[i-1]}",9.9)
            for j,event in enumerate(("target","control")):
                for k,key in enumerate("VRCH"):
                    pos=x+163+j*96+k*22
                    val=status(i,event,key)
                    if val=="missing":
                        line(pos-3,pos+3,y,ink)
                    elif val=="stable":
                        ax.scatter(pos,y,s=25,marker="o",facecolor="#BCE4D3",edgecolor=green,lw=.9)
                    else:
                        ax.scatter(pos,y,s=22,marker="s",color=blue)
        y+=23
assert sorted(seen)==list(range(1,19))
line(6,1030,299)
for x,mark,fc,ec,desc in [(83,"s",blue,blue,"Restored (0 to 1)"),(380,"o","#BCE4D3",green,"Correct in both (1 to 1)"),(734,"_",ink,ink,"No comparable pair")]:
    ax.scatter(x,317,marker=mark,s=32,color=ec,lw=1)
    if mark=="o":
        ax.scatter(x,317,s=24,color=fc,lw=0)
    label(x+14,317,desc,10.6)
fig.savefig(D/"figure3.pdf")
fig.savefig(D/"figure3.png",dpi=240)
