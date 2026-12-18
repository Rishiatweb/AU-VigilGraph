# Threat review priority

This synthetic dashboard panel implements [issue #68](https://github.com/Rishiatweb/AU-VigilGraph/issues/68). It uses only the typed notices in `demo_twin/demo_notices.json` and the matching FinBank demo scan. The panel is time-scoped to the selected scan, so notices dated after T1 do not appear in T1.

## Keep the measures separate

The risk score and severity come from the existing rule findings. Threat review does not change either. The panel shows a separate categorical review priority:

| Review priority | Condition | Analyst cue |
| --- | --- | --- |
| Analyst review | Current notice and direct observed host relationship | Check source provenance and the linked evidence |
| Monitor | Direct relationship, but every notice is stale | Revalidate with an approved source |
| No direct link | No qualifying host relationship in this scan | Do not attribute the notice to an asset |

One origin can supply several reports. The panel shows the newest report age, the number of current origins and repeated-origin notices. Syndication and repeated notices do not increase the rule score. “Multiple demo origins” describes fixture labels and does not prove real-world independence.

## Evidence path

A linked lead references three separate evidence groups where present: synthetic notice IDs, original observation IDs for the direct host relationship, and evidence IDs for the baseline finding. Selecting **Open linked evidence** opens the graph evidence drawer, where the observation ID is checked against its original artifact. An absent lead leaves the normal scan findings available and reports that no eligible synthetic lead was present at scan time.

All recommendations ask an analyst to review or revalidate. A lead is correlation evidence and does not establish that a threat caused an exposure. Analyst disposition remains pending unless an explicit, timestamped analyst decision is supplied to the review contract.
