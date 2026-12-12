# Evidence and replication guide

Run the following in this directory with Python 3.10 or later. The audit uses
the standard library and reads local files only. It checks the file manifest
and exits with an error on inconsistent replay scores.

    python3 verify.py

## What the audit covers

| Paper result | Input files | What to check |
| --- | --- | --- |
| Cases and paired observations | cases.csv, revisions.txt, records.json, observations.json | 18 repairs in 11 project groups, 36 revisions, 72 records. A revision key such as 020 means case 02, parent (0). Fixed revisions end in 1. |
| Signal location | placement/audited-traces.json | In 04 and 05 the duplicate condition has the same first source in both versions. Only the repaired list contains the source copy. |
| Alternate routes | placement/route.json, placement/extension.json, placement/boundaries.json | Check order, nesting, delivery, rule loading and filter termination. In the order probe the tool named second requires a pause. |
| Control sensitivity | readers/stage-labels.json and records.json | Comparable controls with restored visibility and stable correct responses yield 7/10, 4/7, 2/5 and 0/3 under the successive table rows. Excluding only 09 gives 6/9. |
| Reader studies | readers/, reader-counts.csv | The stage task has 14/21 versus 13/21 agreements. Candidate identification gives 0/39 versus 34/39 initial hits and 36/39 versus 39/39 including guesses. |
| Request order | pilot/020-order.json, pilot/021-order.json | A tagged pair is the unit. Compare current text and action on request two. The log-disabled repeats validate outputs. |
| Generation pilot | pilot/kits/, plan.json, raw.jsonl and archived per-version outputs under pilot/ | X, Y and Z represent 11, 10 and 02. Each JSONL line follows the insertion order of plan.json. All three prompts reach six of six suites by input four. |

## Reading the records

V, R, C and H record input visibility, recognition, response and hook participation.
Null denotes an unavailable or inapplicable measurement. The raw endpoint and
intermediate fields are retained where recorded. Machine-local paths have been
removed. Case 09 uses compatible stream fields and a simulated consumer. The
target visibility and simulated decision reuse the marker predicate. Case 16
scores explicit refusal separately from the count of executed tools.

The two reader tasks have different answers and scoring rules. V2 stimuli include
field names in both conditions. Labels are [first reviewer, second reviewer,
adjudicated], with 5 indicating an unresolved case in the last column.
The stage categories are input transfer, rule evaluation, execution, multiple
independent changes, and insufficient evidence. V4.1 shows a separate table in B.
The participant pages were in Chinese. The stimuli retain the displayed order of choices
and the displayed values. Counts are aggregated. Free-text submissions and
identifying metadata are excluded. AI pilot rows are separate from reader data.

## Rebuild the statistical figures

Use a disposable copy of this directory. Install Matplotlib and run the scripts.

    python3 -m pip install matplotlib
    python3 plots.py
    python3 reader_plot.py

These write Figure 3 and Figure 5 as PDF and PNG. The other figures are
illustrations. The archive supports offline recomputation from recorded runs.
Full upstream environments, model generation, participant recruitment and
historical search are outside the offline procedure. The data include synthetic example addresses and markers.
