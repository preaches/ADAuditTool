# Scoring a domain snapshot

ADSentinel reports risk on a scale from 0 to 100. Higher values mean greater observed risk. Coverage appears beside every score. A snapshot with no evaluated controls has an undefined score, displayed as “insufficient evidence.”

The current engine evaluates the registered checks and reports the maximum observed risk. Its coverage counts PASS, FAIL and WARNING results over all returned results, with one result per registered check in scope. Supplemental specifications in the [coverage matrix](COVERAGE_MATRIX.md) are excluded. The weighted alternative, exception handling and partial-scope accounting below describe the target model for future reports.

## Units of assessment

Use a single rules-pack version, baseline revision, domain, and collection window. The denominator is all applicable, selected rules. Exclude a rule as inapplicable only with positive inventory evidence, such as a complete inventory confirming the service is absent. Record the exclusion and its reason. A disabled collector, an unverified rule dependency, an absent policy export, and a denied read all remain in the denominator. Profile selection must be visible.

Each spec assigns an impact weight for a confirmed failure. The initial weights are Info 0, Low 20, Medium 50, High 75 and Critical 95. These editorial estimates support triage. Assign maturity 1 to foundational controls and 5 to advanced assurance controls. A rule keeps its assigned values across objects and runs of the same pack.

## Evaluation

For each rule, a confirmed FAIL contributes its full risk score. A WARNING contributes half its score only when the evidence demonstrates a policy concern requiring review. PASS contributes zero. Missing prerequisites produce NOT_EVALUATED. ERROR records a failed evaluator. Both leave the numeric contribution unknown. Information-only observations contribute zero. A missing comparison-tool ID does not affect a rule's evaluability.

Collapse multiple findings for one rule to the highest observed contribution. Preserve affected-object counts and all coverage gaps separately. A failure from a partially collected scope still counts as observed risk. Count a rule as fully evaluated only if its applicable scope was completely evaluated. An approved exception needs an owner, rationale, scope and expiration date and is shown alongside the original result. It does not erase the observed contribution.

## Category and overall scores

The category score is the largest observed contribution in that category. This prevents a large number of passing inventory checks from masking a severe failure. The default global score is the largest defined category score. Round only displayed values, to one decimal place. Partial scores are lower bounds on observed risk.

The weighted alternative is the arithmetic mean of defined category scores with equal category weights by default. A local profile may supply documented positive weights. Divide the weighted sum by the sum of weights for categories with a defined score. Disclose excluded categories and their weights. Never substitute zero for an unknown category.

Coverage is fully evaluated rules divided by applicable selected rules, with both counts shown. Also display counts of partial, unavailable and errored rules. If two category scores are 80 and 20 and a third category lacks evidence, the default global score is at least 80 and the equal-weight observed mean is 50 across two of three categories. One additional unavailable rule out of five applicable rules gives 4/5 coverage if the other four were fully evaluated.

## Maturity and comparisons

Report the highest consecutive level from 1 through 5 for which every applicable risk-bearing rule at that level and all lower levels passed with complete evidence. If level 1 has a confirmed gap, report “below level 1.” If evidence is insufficient to establish level 1, report “undetermined.” A level with no applicable assessed controls provides no evidence of attainment. Display any confirmed gap above the attained level. Compare scores only across matching scope, rules, baseline and weights. Show changed coverage beside the trend.
