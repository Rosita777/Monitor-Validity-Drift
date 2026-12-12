"""Paired marks compare the two information conditions under each scoring rule."""
import csv
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.ticker import FixedLocator

root = Path(__file__).resolve().parent
with (root / "reader-counts.csv").open() as source:
    rows = list(csv.DictReader(source))
mpl.rcParams.update({"pdf.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 8})
ink, blue, green = "#14283c", "#345e9c", "#00745c"
fig, ax = plt.subplots(figsize=(3.48, 1.53))
fig.subplots_adjust(left=.289, right=.958, bottom=.275, top=.765)
ax.set(xlim=(-1.2,40.2), ylim=(-.52,1.52))
ax.set_yticks([1,0], ["Initial choice","With guesses"])
ax.xaxis.set_major_locator(FixedLocator([0,10,20,30,39]))
ax.tick_params(length=0, colors=ink, pad=3, labelsize=7.7)
ax.grid(axis="x", color="#d8e4e9", linewidth=.5)
ax.set_axisbelow(True)
for spine in ax.spines.values():
    spine.set_visible(False)
ax.set_xlabel("Correct selections out of 39", color=ink, labelpad=2)
for y,field in [(1,"initial_hits"),(0,"hits_with_guesses")]:
    counts=[]
    for arm in "AB":
        sub=[row for row in rows if row["condition"]==arm]
        assert len(sub)==13 and sum(int(r["total"]) for r in sub)==39
        counts.append(sum(int(r[field]) for r in sub))
    ax.plot(counts,[y,y],color="#668297",lw=1.25,zorder=2)
    for j,(x,name,color,mark) in enumerate(zip(counts,["Outcomes only","With records"],[blue,green],["o","s"])):
        ax.plot(x,y,marker=mark,ms=5.2 if j==0 else 4.8,mfc="white" if j==0 else color,
                mec=color,mew=1.1,ls="none",label=name if y else None,zorder=3)
        offset=(0,5.4) if y else ((-5,4.3) if not j else (3,4.3))
        ax.annotate(str(x),(x,y),offset, textcoords="offset points",ha="center",
                    va="bottom",fontsize=8,color=color,weight="bold")
fig.legend(loc="upper center",bbox_to_anchor=(.5,1.015),ncol=2,frameon=False,
           handlelength=1,handletextpad=.4,columnspacing=1.6,labelcolor=ink,fontsize=8)
fig.savefig(root/"figure5.pdf")
fig.savefig(root/"figure5.png",dpi=320)
