# VulnGraph

Graph-based analysis of software dependencies and vulnerability priorities

## 1. Abstract

VulnGraph brings together the three preparatory exercises: dependency reconstruction, matching known vulnerable versions, and comparing remediation rankings. Three constructed application profiles and nine published CVE records were analyzed entirely offline. We measured which package/advisory pairs could be reached in each graph, then compared a CVSS-only order, a directness rule, and a small graph-aware score. The severity and graph-aware rankings had Spearman correlation 0.77, while their top-three sets shared 2 entries. The study cannot prove which ordering is safer; it shows what graph context changes and how fragile those changes are to a chosen weight.

The practical result is a reproducible miniature research pipeline with evidence tables, explicit scoring formulas, ablations and sensitivity plots. These outputs are a basis for discussing prioritization decisions, not a production vulnerability scanner.

## 2. Research question and motivation

The central question is whether information about how packages sit inside dependency graphs changes vulnerability remediation order compared with published severity alone. A severity-only list contains an assessment of each advisory but does not say how often the affected package appears across our sample applications, or whether it was selected directly. Graph analysis can provide those attributes, but it cannot directly measure exploitability.

I wanted the method to remain simple enough that each ranking decision could be checked by hand. Rather than learning weights from a small, unreliable target dataset, I declared them openly and tested their consequences. This is an exploratory comparison, not a trained predictor of exploit likelihood or breach loss.

## 3. Dataset, provenance and study design

The inputs contain 15 pinned package releases, 13 selected dependency edges, 3 hypothetical application profiles and 9 CVE records. Each CVE identifies a real public advisory, an affected version interval for the pinned historical branch, and an NVD CVSS 3.1 score. The advisory URL is preserved with each match. The package selection intentionally creates some overlap between the three profiles; it does not sample real deployed repositories.

It would be misleading to call these application graphs actual audits or complete lockfile reconstructions. The edge table is curated from package metadata and excludes platform-specific and optional dependencies. Each profile represents a plausible teaching configuration assembled from historical releases. We can investigate how a scoring rule behaves on these graphs, but no prevalence estimates or security claims can be generalized to current Python software from this dataset.

| Profile | Packages | CVE instances | Max depth |
|---|---|---|---|
| Web API example | 11 | 7 | 2 |
| Report CLI example | 7 | 5 | 1 |
| Admin portal example | 10 | 5 | 2 |

*Table 1. Graph and matched-CVE counts by constructed application profile.*

![Figure 1. Whether each package with a selected CVE appears in each example profile; this indicates reachability, not exploitability.](../figures/vulnerability_exposure_matrix.png)

*Figure 1. Whether each package with a selected CVE appears in each example profile; this indicates reachability, not exploitability.*

## 4. Graph construction and version matching

For each profile, a directed edge points from a package to another package it requires. Starting from the directly selected roots, the script collects reachable descendants. It records the minimum number of edges from any root to each package. A CVE matches an installed version when that version falls inside its recorded half-open affected range. Duplicate identifiers are excluded. Both the profile edge lists and the individual CVE matches are exported as CSV files for inspection.

Three graph features are then calculated for each matched advisory: (1) whether its package is direct in any of the profiles, (2) the number of distinct profile graphs in which that package is reachable, and (3) the average of its shortest root-to-package depths among those profiles. The number of root-to-package reachability relationships is also exported as an audit feature. Reaching a package is not equivalent to executing the vulnerable function.

## 5. Three prioritization methods

The baseline is the NVD CVSS 3.1 base score. The simple context baseline adds 0.65 points if a package is directly selected in at least one profile. The graph-aware method adds 0.55 points for that directness indicator, 0.70 points for each additional profile containing the package beyond the first, and 0.30 divided by (1 + mean minimum dependency depth). Higher values come first; equal scores use the CVE identifier for deterministic ordering.

These are ranking points, not a revised CVSS rating or a calibrated probability. Cross-profile reach rewards shared presence in this tiny sample, while the depth term slightly favors packages closer to a direct selection. The coefficients are illustrative assumptions chosen before analyzing the resulting scores. The report never treats a higher score as proof of greater exploit likelihood.

| CVE | CVSS rank | Simple rank | Graph rank |
|---|---|---|---|
| CVE-2022-28346 | 1 | 1 | 1 |
| CVE-2023-30861 | 6 | 2 | 2 |
| CVE-2023-43804 | 2 | 3 | 3 |
| CVE-2022-23491 | 3 | 4 | 4 |
| CVE-2023-25577 | 4 | 5 | 5 |
| CVE-2024-22195 | 8 | 8 | 6 |
| CVE-2023-30608 | 5 | 6 | 7 |
| CVE-2023-32681 | 7 | 7 | 8 |
| CVE-2023-45803 | 9 | 9 | 9 |

*Table 2. Full orderings for the nine unique CVE-package pairs; smaller rank is higher priority.*

![Figure 2. Raw NVD severity versus the graph-aware ranking points for the exact same advisories.](../figures/ranking_comparison.png)

*Figure 2. Raw NVD severity versus the graph-aware ranking points for the exact same advisories.*

## 6. Results and cases worth examining

The highest-ranked graph-aware record is CVE-2022-28346 in django, with 10.65 model points. This should not be interpreted as the 'most likely to be exploited' record. The same analysis gives a baseline-versus-graph rank correlation of 0.77 and a top-three overlap of 2 entries. Those values summarize the effect of our coefficients on this particular hand-picked sample.

The jinja2 example illustrates cross-profile reach. It appears in 3 profile graphs and therefore receives a larger shared-presence contribution than a package seen in only one. That is useful if one is comparing how many applications may need coordinated maintenance, but a repeated package need not be security-critical in every application. Conversely, the Django SQL-injection record remains serious on its published severity even though Django appears in fewer profiles.

The urllib3 entries offer another caution. Two CVEs affecting the same selected package version have different CVSS values, but identical graph context because their package location is the same. Graph structure should not erase the distinction between the underlying flaws. Flask's session advisory is also conditional on how sessions and reverse proxies are configured; graph reach alone does not settle that question.

## 7. Ablation and sensitivity experiments

Ablation removes one graph feature at a time while retaining the original inputs. Relative to the full ranking, the largest departure among these checks occurred for 'Only CVSS' (Spearman 0.77). This is a descriptive perturbation experiment: it reveals which parts of the chosen formula affect order, not which feature truly predicts incidents.

![Figure 3. Rank correlation after removing one score component at a time; CVSS-only is shown for orientation.](../figures/ablation_comparison.png)

*Figure 3. Rank correlation after removing one score component at a time; CVSS-only is shown for orientation.*

I also varied the reward for appearing in additional profiles from 0 to 1.50 while holding the directness and depth coefficients fixed. The rank correlation with the severity-only baseline was recalculated for every weight. This is important because a preference that produces a different top-three list only at one narrow weight should not be presented as a stable practical improvement.

![Figure 4. Sensitivity of the ranking to the assumed cross-profile coefficient; the vertical line marks the default setting.](../figures/weight_sensitivity.png)

*Figure 4. Sensitivity of the ranking to the assumed cross-profile coefficient; the vertical line marks the default setting.*

The complete ablation and sensitivity tables accompany the figures. Because the corpus is small and several advisory severities tie, even modest score adjustments can reorder records. This reinforces the need to show the formula and tie-breaking rule rather than presenting the final list without an explanation.

## 8. Implementation and verification

All data are local CSV files. The single Python script reads them, checks that the graphs are acyclic and the named packages exist, calculates the match and graph features, exports the CSV results, draws the plots, and rebuilds this report. No web service, login, vulnerability lookup API or interactive interface is needed. A normal CPU is sufficient. The output includes per-profile GraphML files so that arrows can be inspected independently of the report figures.

The self-test verifies the number of expected matched advisories, positive graph reachability, unique complete ranks, weight-sensitivity bounds, and the ablation identity for the unchanged model. The patched-version boundary checks are separately exercised by Project 2. These checks validate program behavior under the supplied input; they do not certify the completeness of external advisory information.

## 9. Limitations, what I learned, and conclusion

The largest limitation is the absence of ground-truth remediation outcomes or independently labeled urgency. Without them, it is not possible to claim the graph-aware method is better than CVSS-only ranking. The choice of deliberately vulnerable historical versions also means the reported counts cannot be interpreted as vulnerability prevalence, and the same curated catalogue is reused across hypothetical applications. Advisory scores can differ between NVD and the issuing authority; this project consistently uses NVD CVSS 3.1 for comparability but does not solve that disagreement.

I also learned that extra graph features do not automatically create better security decisions. For this dataset they make the order more sensitive to shared presence and closeness to selected roots. That could help a maintenance team coordinate upgrades across several applications, yet it can be misleading if the relevant code is unreachable or if one application is far more important than the others. Any real deployment would need verified lockfiles, reachability evidence, current advisories, impact analysis and remediation effort.

The project answers a narrower question with confidence: adding transparent dependency-graph attributes changes the ordering of some known vulnerability records, and the amount of change can be measured and challenged. For a university portfolio, the strongest part is the reproducible reasoning from a small question to a complete set of checks, data, plots and honest conclusions.

## 10. Appendix A: hand-checking the graph-aware score

A score is easier to trust when a reader can reproduce it with a calculator. For Django's CVE-2022-28346, the NVD base score is 9.8. Django is a direct root in the Admin portal example, appears in one of the three profiles, and has mean minimum depth zero. The extra terms are therefore 0.55 for directness, zero for extra profiles, and 0.30/(1+0) = 0.30 for depth. The total is 10.65 ranking points. A value above 10 is expected here precisely because this is not a CVSS score.

Flask's CVE-2023-30861 has NVD base score 7.5. Flask is directly selected and appears in two profiles. Its depth is zero in both, so the calculation is 7.5 + 0.55 + 0.70 + 0.30 = 9.05. The urllib3 record CVE-2023-43804 starts from NVD 8.1. It is reached transitively through Requests in two profiles, with mean depth one; the resulting 8.1 + 0 + 0.70 + 0.15 = 8.95. These checks explain why the two graph-aware values are close even though their published severity values differ.

Jinja2 is the most interesting reach example. It appears in three profiles and is a direct selection in one of them. Its mean minimum depth is two thirds: direct in the Report CLI example, and one step from Flask in each other profile. Starting from NVD 6.1, the calculation is 6.1 + 0.55 + 1.40 + 0.30/(1 + 0.667), or about 8.23 points. A package that appears in more example applications may be harder to coordinate updates for, but this formula does not prove more severe security consequences.

| Package | Profiles reached | Mean depth | Graph points |
|---|---|---|---|
| django | 1 | 0.0 | 10.65 |
| flask | 2 | 0.0 | 9.05 |
| urllib3 | 2 | 1.0 | 8.95 |
| certifi | 2 | 1.0 | 8.35 |
| werkzeug | 2 | 1.0 | 8.35 |
| jinja2 | 3 | 0.667 | 8.23 |
| sqlparse | 1 | 1.0 | 7.65 |
| requests | 2 | 0.0 | 7.65 |
| urllib3 | 2 | 1.0 | 5.05 |

*Table A1. The features that enter the transparent graph-aware calculation.*

## 11. Appendix B: interpretation of the experiments

The three ranking methods answer slightly different questions. CVSS-only orders the published vulnerability assessments. The simple context method asks whether a directly selected package should receive a small preference. The graph-aware rule adds how widely a package is found across the study profiles and how close it is to an application root. None of the methods encodes the actual probability that a vulnerability will be exploited in a service, or the estimated cost of applying a fix.

The ablation experiment is useful precisely because the score was not learned from labeled data. Removing cross-profile reach allows the reader to see how strongly the ordering depends on the shared-presence preference; removing directness or depth tests the smaller terms. The coefficients are not universal security constants. The sensitivity curve shows that stronger rewards for cross-profile exposure progressively move the final order away from CVSS-only. That pattern was produced by this dataset and score definition, not by evidence that the changed order is safer.

The two urllib3 CVEs are a small consistency check. Both belong to one installed package version and therefore share the same profile count and depth. The graph contribution is equal for both. They do not end up adjacent in the final ranking because their published severities are different. Keeping this distinction is important: a good graph feature describes where a package is used, while an advisory score describes a separate property of a specific flaw.

A reader should be cautious about the small sample. There are only three illustrative application profiles and nine selected CVEs. One additional direct root, one changed dependency edge, or one NVD score reassessment can alter an ordering. The ability to rerun the computation does not remove the possibility of sample-selection bias, nor does it make an illustrative model externally valid.

| Experiment | Rank agreement | Same top three |
|---|---|---|
| Full model | 1.0 | 3/3 |
| No directness | 0.9833 | 3/3 |
| No cross-profile reach | 0.95 | 3/3 |
| No depth | 0.9833 | 3/3 |
| Only CVSS | 0.7667 | 2/3 |

*Table B1. Ablation results reproduced from the executed experiment.*

## 12. Appendix C: reproducing and auditing the pipeline

The pipeline is organized so that results can be questioned one stage at a time. First, inspect data/packages.csv and data/dependencies.csv, then verify the direct roots listed in data/profiles.csv. Second, open a GraphML file or a profile network figure to check edge direction and reachability. Third, compare the versions in results/profile_vulnerability_exposure.csv with the affected intervals in data/advisories.csv. Finally, calculate a few scores using the formula above and verify the positions in ranking_methods.csv.

After running the project's self-test and normal execution, verify that the output folders contain the exposure table, three ranking methods, weight_sensitivity.csv, ablation_results.csv and the figures included in the report. The CSV files are the best starting point for independent checking because the plots are visual summaries of those numbers. The report is rebuilt from executed values by the same script, rather than filled in with placeholder findings.

The most important missing step for a real-world study is an independent outcome measure. A future extension could sample one actual repository lockfile at a documented revision, obtain recent advisory records at a fixed download date, and request a small set of independently reviewed remediation labels. That would enable an evaluation of usefulness rather than a comparison of scores alone. Until then, the conclusion remains about ordering behavior, not ranking accuracy.

I have intentionally not added exploitation demonstrations, automatic attacks, or a service scanner. They are unnecessary for the research question and would make this small portfolio harder to audit. The emphasis is on clear inputs, stable calculations, uncertainty, and results that a reviewer can reproduce on an ordinary computer.

## References and data provenance

[1] NVD - CVE-2022-28346 (Django). https://nvd.nist.gov/vuln/detail/CVE-2022-28346
[2] NVD - CVE-2023-43804 (urllib3). https://nvd.nist.gov/vuln/detail/CVE-2023-43804
[3] NVD - CVE-2023-30861 (Flask). https://nvd.nist.gov/vuln/detail/CVE-2023-30861
[4] NVD - CVE-2024-22195 (Jinja2). https://nvd.nist.gov/vuln/detail/CVE-2024-22195
[5] Flask 2.2.2 release page. https://pypi.org/project/Flask/2.2.2/
[6] Requests 2.28.1 release page. https://pypi.org/project/requests/2.28.1/
[7] Full local advisory and data provenance notes. ../data/SOURCES_AND_SCOPE.md
[8] FIRST CVSS specification. https://www.first.org/cvss/v3.1/specification-document

## Reproduction

`python project.py` — no network calls. Input files are in `data/`; outputs are regenerated in `results/`, `figures/` and `report/`.
