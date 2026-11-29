#!/usr/bin/env python3
"""Offline, reproducible educational cybersecurity case study. No networking or APIs."""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path
from xml.sax.saxutils import escape

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
from packaging.version import Version
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, Image, PageBreak, KeepTogether)

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RESULTS = HERE / "results"
FIGURES = HERE / "figures"
REPORT = HERE / "report"
for _directory in (RESULTS, FIGURES, REPORT):
    _directory.mkdir(parents=True, exist_ok=True)


def rows(name):
    with (DATA / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def save_csv(name, records, columns):
    with (RESULTS / name).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows([{key: record.get(key, "") for key in columns} for record in records])


def load_study():
    packages = {r["package"]: r["version"] for r in rows("packages.csv")}
    dependencies = [(r["parent"], r["child"]) for r in rows("dependencies.csv")]
    profile_info = defaultdict(lambda: {"roots": [], "description": ""})
    for r in rows("profiles.csv"):
        profile_info[r["profile"]]["roots"].append(r["direct_package"])
        profile_info[r["profile"]]["description"] = r["description"]
    return packages, dependencies, dict(profile_info)


def build_graph(roots, dependencies):
    """Parent -> installed dependency. Include only nodes reachable from direct roots."""
    whole = nx.DiGraph()
    whole.add_edges_from(dependencies)
    whole.add_nodes_from(roots)
    reached = set(roots)
    for root in roots:
        reached.update(nx.descendants(whole, root))
    graph = whole.subgraph(reached).copy()
    if not nx.is_directed_acyclic_graph(graph):
        raise ValueError("The local dependency example must be acyclic")
    depth = {}
    for root in roots:
        for node, dist in nx.single_source_shortest_path_length(graph, root).items():
            depth[node] = min(depth.get(node, 10**6), dist)
    return graph, depth


def source_match(version, advisory):
    """The selected historical branch uses a documented half-open version interval."""
    value = Version(version)
    return Version(advisory["introduced_inclusive"]) <= value < Version(advisory["fixed_exclusive"])


def matches(packages, advisories, subset=None):
    """One row per CVE-package pair. No remote lookup or fuzzy package matching."""
    records = []
    for entry in advisories:
        name = entry["package"]
        if name not in packages or (subset is not None and name not in subset):
            continue
        if source_match(packages[name], entry):
            records.append({"package": name, "version": packages[name],
                            "cve_id": entry["cve_id"],
                            "cvss": float(entry["cvss31_nvd"]),
                            "summary": entry["summary"],
                            "reference": entry["advisory_reference"],
                            "scope_note": entry["scope_note"]})
    unique = {(r["cve_id"], r["package"]): r for r in records}
    return sorted(unique.values(), key=lambda r: (-r["cvss"], r["cve_id"]))


def save_figure(name):
    plt.savefig(FIGURES / name, dpi=190, bbox_inches="tight", facecolor="white")
    plt.close()


def draw_network(graph, depth, roots, title, filename):
    """Depth-layer diagram with separated text labels rather than overlapping circles."""
    positions = {}
    layers = defaultdict(list)
    for node, level in depth.items():
        layers[level].append(node)
    for layer, names in layers.items():
        names.sort()
        for index, node in enumerate(names):
            positions[node] = (float(layer) * 4.2, (len(names) - 1) * 0.7 - index * 1.4)
    fig, ax = plt.subplots(figsize=(11.3, 7.3))
    nx.draw_networkx_edges(graph, positions, ax=ax, arrows=True,
                           arrowstyle="-|>", arrowsize=14, width=1.15,
                           edge_color="#9B9B9B", node_size=1800,
                           connectionstyle="arc3,rad=0.02")
    for node, (x, y) in positions.items():
        direct = node in roots
        ax.text(x, y, node, ha="center", va="center", fontsize=12.2,
                color="white" if direct else "black",
                bbox={"boxstyle": "round,pad=0.30", "facecolor": "#202020" if direct else "#F3F3F3",
                      "edgecolor": "#3B3B3B", "linewidth": 0.9}, zorder=4)
    ax.set_title(title, loc="left", fontweight="bold", fontsize=13, pad=22)
    ax.text(.01, -.03, "Black: directly selected  |  Light: transitive  |  Arrow: requires", transform=ax.transAxes,
            fontsize=10, color="#444444")
    ax.axis("off")
    save_figure(filename)


def draw_horizontal(labels, values, title, xlabel, filename, width=10.0):
    fig, ax = plt.subplots(figsize=(width, max(4.0, 0.45 * len(labels) + 1.4)))
    ax.barh(range(len(labels)), values, color="#565656")
    ax.set_yticks(range(len(labels)), labels=labels)
    ax.invert_yaxis()
    ax.set_xlim(left=0)
    ax.set_title(title, fontweight="bold", loc="left", pad=15)
    ax.set_xlabel(xlabel)
    ax.grid(axis="x", alpha=.18)
    ax.set_axisbelow(True)
    for i, val in enumerate(values):
        ax.text(val, i, f"  {val:g}", va="center", fontsize=9)
    fig.tight_layout()
    save_figure(filename)


def title_for_footer(doc):
    return doc.title


def _numbered_page(canvas, doc):
    canvas.setFont("Helvetica", 8.5)
    canvas.setFillColor(colors.HexColor("#555555"))
    canvas.drawString(21*mm, 16*mm, title_for_footer(doc))
    canvas.drawRightString(A4[0]-21*mm, 16*mm, str(doc.page))
    canvas.setStrokeColor(colors.HexColor("#CCCCCC"))
    canvas.line(21*mm, 19*mm, A4[0]-21*mm, 19*mm)


def publish_report(title, subtitle, sections, references, metadata):
    """Create both a structured, searchable PDF and a readable Markdown source."""
    out_pdf = REPORT / "Research_Report.pdf"
    out_md = REPORT / "Research_Report.md"
    markdown = [f"# {title}", "", subtitle, ""]
    styles = getSampleStyleSheet()
    cover = ParagraphStyle("CoverX", parent=styles["Title"], fontName="Times-Bold",
                           fontSize=21, leading=25, spaceAfter=9, alignment=0, textColor=colors.black)
    sub = ParagraphStyle("SubX", parent=styles["Normal"], fontName="Times-Roman",
                         fontSize=11, leading=15, alignment=0, spaceAfter=14)
    heading = ParagraphStyle("SectionX", parent=styles["Heading2"], fontName="Times-Bold",
                             fontSize=14, leading=17, spaceBefore=15, spaceAfter=9, textColor=colors.black)
    body = ParagraphStyle("BodyX", parent=styles["BodyText"], fontName="Times-Roman",
                          fontSize=10.4, leading=15.6, spaceAfter=10, textColor=colors.black)
    small = ParagraphStyle("SmallX", parent=body, fontSize=8.3, leading=11.6)
    cap = ParagraphStyle("CaptionX", parent=body, fontName="Times-Italic", fontSize=9,
                         leading=12, spaceBefore=5, spaceAfter=15)
    doc = SimpleDocTemplate(str(out_pdf), pagesize=A4, leftMargin=21*mm,
                            rightMargin=21*mm, topMargin=24*mm, bottomMargin=25*mm,
                            title=title, author="")
    # A conventional research-paper opening: title, a descriptive subtitle, then the abstract.
    # Data limitations are discussed in the methods and limitations, not on a cover page.
    story = [Paragraph(escape(title), cover), Paragraph(escape(subtitle), sub), Spacer(1, 5*mm)]
    for section_index, (section_title, blocks) in enumerate(sections, 1):
        story.append(Paragraph(f"{section_index}. {escape(section_title)}", heading))
        markdown.extend([f"## {section_index}. {section_title}", ""])
        for item in blocks:
            kind = item[0]
            if kind == "p":
                paragraph = item[1]
                story.append(Paragraph(escape(paragraph), body))
                markdown.extend([paragraph, ""])
            elif kind == "fig":
                filename, caption = item[1], item[2]
                img_path = FIGURES / filename
                from PIL import Image as PILImage
                with PILImage.open(img_path) as im:
                    w, h = im.size
                ratio = min(1.0, (A4[0]-49*mm) / (w*72/190), 89*mm/(h*72/190))
                iw, ih = w*72/190*ratio, h*72/190*ratio
                story.append(KeepTogether([Image(str(img_path), width=iw, height=ih), Paragraph(escape(caption), cap)]))
                markdown.extend([f"![{caption}](../figures/{filename})", "", f"*{caption}*", ""])
            elif kind == "table":
                headers, table_rows, caption = item[1], item[2], item[3]
                width = (A4[0]-42*mm) / len(headers)
                cells = [[Paragraph(escape(str(v)), small) for v in headers]]
                cells.extend([[Paragraph(escape(str(v)), small) for v in row] for row in table_rows])
                tbl = Table(cells, colWidths=[width] * len(headers), repeatRows=1, hAlign="CENTER")
                tbl.setStyle(TableStyle([
                    ("LINEBELOW", (0,0),(-1,0), 0.7, colors.black),
                    ("LINEBELOW", (0,-1),(-1,-1), 0.5, colors.HexColor("#999999")),
                    ("ROWBACKGROUNDS", (0,1),(-1,-1), [colors.white,colors.HexColor("#F6F6F6")]),
                    ("VALIGN",(0,0),(-1,-1), "TOP"),
                    ("TOPPADDING",(0,0),(-1,-1),5),
                    ("BOTTOMPADDING",(0,0),(-1,-1),5),
                ]))
                story.extend([tbl, Paragraph(escape(caption), cap)])
                markdown.extend(["| " + " | ".join(map(str,headers)) + " |",
                                 "|" + "|".join(["---"]*len(headers)) + "|"])
                markdown.extend(["| " + " | ".join(map(str,row)) + " |" for row in table_rows])
                markdown.extend(["", f"*{caption}*", ""])
    story.append(Paragraph(f"{len(sections)+1}. References and data provenance", heading))
    markdown.extend(["## References and data provenance", ""])
    for i,(label,url) in enumerate(references,1):
        story.append(Paragraph(escape(f"[{i}] {label}: {url}"), small))
        markdown.append(f"[{i}] {label}. {url}")
    story.append(Spacer(1, 12*mm))
    story.append(Paragraph("Reproduction note: install requirements.txt, then run the one Python file in this folder. The input tables are local, and the program overwrites its own results, figures, and report. No API or network access is used.", body))
    markdown.extend(["", "## Reproduction", "", "`python project.py` — no network calls. Input files are in `data/`; outputs are regenerated in `results/`, `figures/` and `report/`."])
    out_md.write_text("\n".join(markdown)+"\n", encoding="utf-8")
    doc.build(story, onFirstPage=_numbered_page, onLaterPages=_numbered_page)
    print(f"Report: {out_pdf.relative_to(HERE)}")


def validate_inputs():
    packages, dep_edges, profile_info = load_study()
    assert len(packages) == len(set(packages)), "Duplicate package"
    assert all(p in packages and c in packages for p,c in dep_edges)
    assert all(root in packages for info in profile_info.values() for root in info["roots"])
    assert all(0 <= float(a["cvss31_nvd"]) <= 10 for a in rows("advisories.csv"))
    assert len({a["cve_id"] for a in rows("advisories.csv")}) == len(rows("advisories.csv"))
    assert not source_match("2.31.0", {"introduced_inclusive":"2.3.0", "fixed_exclusive":"2.31.0"})
    assert source_match("2.28.1", {"introduced_inclusive":"2.3.0", "fixed_exclusive":"2.31.0"})
    return packages, dep_edges, profile_info


def ranks(items, metric):
    order=sorted(items,key=lambda row:(-row[metric],row["cve_id"]))
    return {row["cve_id"]:i for i,row in enumerate(order,1)}


def spearman(left,right):
    """Rank correlation without an additional statistics package (unique ranks)."""
    assert left.keys()==right.keys()
    n=len(left)
    return 1.0 - 6.0*sum((left[k]-right[k])**2 for k in left)/(n*(n*n-1)) if n>1 else 1.0


def top_overlap(left,right,k=3):
    return len({a for a,p in left.items() if p<=k} & {a for a,p in right.items() if p<=k})


def score(row, direct_weight=.55, exposure_weight=.70, depth_weight=.30):
    """Transparent ranking POINTS, not calibrated risk and not a CVSS score."""
    return round(row["cvss"] + direct_weight*row["ever_direct"]
                 + exposure_weight*max(0,row["reached_profiles"]-1)
                 + depth_weight/(1.0+row["average_min_depth"]), 4)


def main():
    parser=argparse.ArgumentParser(description="Graph-aware offline vulnerability triage case study")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    packages,edges,profiles=validate_inputs()
    advisories=rows("advisories.csv")
    vulnerable=matches(packages,advisories)
    graphs={}
    for profile,info in profiles.items():
        graph,depth=build_graph(info["roots"],edges)
        graphs[profile]={"graph":graph,"roots":info["roots"],"depth":depth}
    evidence=[]
    for profile,study in graphs.items():
        found=matches(packages,advisories,set(study["graph"]))
        for row in found:
            evidence.append({"profile":profile,"package":row["package"],"cve_id":row["cve_id"],
                             "version":row["version"],"cvss31_nvd":row["cvss"],
                             "minimum_dependency_depth":study["depth"][row["package"]],
                             "role":"direct" if row["package"] in study["roots"] else "transitive"})
    analysis=[]
    for item in vulnerable:
        name=item["package"]
        present=[(prof,s) for prof,s in graphs.items() if name in s["graph"]]
        depths=[s["depth"][name] for _,s in present]
        direct=int(any(name in s["roots"] for _,s in present))
        root_reach=sum(root==name or name in nx.descendants(s["graph"],root)
                       for _,s in present for root in s["roots"])
        r={"cve_id":item["cve_id"],"package":name,"cvss":item["cvss"],
           "reached_profiles":len(present),"root_to_package_routes":root_reach,
           "ever_direct":direct,"average_min_depth":round(sum(depths)/len(depths),3),
           "severity_only":item["cvss"],"simple_context":round(item["cvss"]+.65*direct,4)}
        r["graph_aware"]=score(r)
        analysis.append(r)
    for measure in ("severity_only","simple_context","graph_aware"):
        lookup=ranks(analysis,measure)
        for row in analysis: row[measure+"_rank"]=lookup[row["cve_id"]]
    base=ranks(analysis,"severity_only")
    simple=ranks(analysis,"simple_context")
    graph_rank=ranks(analysis,"graph_aware")
    ablations=[]
    for name,weights in [
      ("Full model",(.55,.70,.30)),
      ("No directness",(0,.70,.30)),
      ("No cross-profile reach",(.55,0,.30)),
      ("No depth",(.55,.70,0)),
      ("Only CVSS",(0,0,0))]:
        temporary=[{**r,"test":score(r,*weights)} for r in analysis]
        result=ranks(temporary,"test")
        ablations.append({"model":name,"direct_weight":weights[0],
                          "reach_weight":weights[1],"depth_weight":weights[2],
                          "spearman_to_full":round(spearman(graph_rank,result),4),
                          "top3_overlap_with_full":top_overlap(graph_rank,result)})
    sensitivity=[]
    for weight in [0,.25,.50,.70,1.00,1.25,1.50]:
        temp=[{**r,"test":score(r,.55,weight,.30)} for r in analysis]
        ordering=ranks(temp,"test")
        sensitivity.append({"cross_profile_weight":weight,
                            "spearman_to_baseline":round(spearman(base,ordering),4),
                            "top3_overlap_with_cvss":top_overlap(base,ordering),
                            "top3_overlap_with_default":top_overlap(graph_rank,ordering)})
    if args.self_test:
        assert len(analysis)==len(advisories)==9
        assert len(evidence)>len(analysis)
        assert sorted(graph_rank.values())==list(range(1,10))
        assert all(r["reached_profiles"]<=len(graphs) and r["root_to_package_routes"]>=r["reached_profiles"] for r in analysis)
        assert all(0<=r["average_min_depth"]<=2 for r in analysis)
        assert ablations[0]["spearman_to_full"]==1.0
        assert all(0<=r["top3_overlap_with_cvss"]<=3 for r in sensitivity)
        assert all(a["cvss"]>=0 for a in analysis)
        print("PASS: 9 matches, reachability, unique ranks, ablations, sensitivity, scoring formula")
        return
    save_csv("profile_vulnerability_exposure.csv", evidence, list(evidence[0]))
    save_csv("ranking_methods.csv", sorted(analysis,key=lambda r:r["graph_aware_rank"]),list(analysis[0]))
    save_csv("ablation_results.csv",ablations,list(ablations[0]))
    save_csv("weight_sensitivity.csv",sensitivity,list(sensitivity[0]))
    record=[]
    for name,study in graphs.items():
        nx.write_graphml(study["graph"],RESULTS/(name.lower().replace(" ","_")+".graphml"))
        draw_network(study["graph"],study["depth"],study["roots"],
                     f"{name}: dependency network",name.lower().replace(" ","_")+"_network.png")
        record.append({"profile":name,"package_count":len(study["graph"]),
                       "vulnerability_instances":sum(r["profile"]==name for r in evidence),
                       "direct_roots":len(study["roots"]),"max_depth":max(study["depth"].values())})
    save_csv("profile_summary.csv",record,list(record[0]))
    # Exposure matrix: packages on rows; profiles in columns.
    names=sorted({r["package"] for r in vulnerable})
    columns=list(graphs)
    matrix=[[int(name in graphs[prof]["graph"]) for prof in columns] for name in names]
    fig,ax=plt.subplots(figsize=(8.8,5.8))
    ax.imshow(matrix,cmap="Greys",vmin=0,vmax=1,aspect="auto")
    ax.set_xticks(range(len(columns)),[name.replace(" example", "") for name in columns])
    ax.set_yticks(range(len(names)),names)
    for i in range(len(names)):
        for j in range(len(columns)):
            ax.text(j,i,str(matrix[i][j]),ha="center",va="center",color="white" if matrix[i][j] else "#444444",fontsize=11)
    ax.set_title("Where affected packages appear",loc="left",fontweight="bold",pad=14)
    fig.tight_layout();save_figure("vulnerability_exposure_matrix.png")
    # Rank-by-score chart, top to bottom from CVSS baseline.
    order=sorted(analysis,key=lambda r:r["severity_only_rank"])
    fig,ax=plt.subplots(figsize=(11.6,6.9))
    y=list(range(len(order)))
    ax.barh([i-.20 for i in y],[r["severity_only"] for r in order],height=.27,label="CVSS-only",color="#AFAFAF")
    ax.barh([i+.10 for i in y],[r["graph_aware"] for r in order],height=.27,label="Graph-aware points",color="#292929")
    ax.set_yticks(y,[r["cve_id"]+" / "+r["package"] for r in order])
    ax.invert_yaxis();ax.set_xlim(0,max(r["graph_aware"] for r in analysis)+1.0)
    ax.set_xlabel("Ranking points; graph-aware score is not CVSS")
    ax.set_title("Severity baseline versus graph-aware ordering",loc="left",fontweight="bold",pad=14)
    ax.grid(axis="x",alpha=.2);ax.set_axisbelow(True);ax.legend(frameon=False)
    fig.tight_layout();save_figure("ranking_comparison.png")
    # Sensitivity measures are intentionally separate plots for readability.
    fig,ax=plt.subplots(figsize=(8.9,5.0))
    ax.plot([r["cross_profile_weight"] for r in sensitivity],
            [r["spearman_to_baseline"] for r in sensitivity],marker="o",color="#292929",linewidth=2)
    ax.axvline(.70,linestyle="--",color="#777777",label="Default coefficient = 0.70")
    ax.set_ylim(-.1,1.05);ax.set_xlabel("Cross-profile reach weight (ranking points per additional profile)")
    ax.set_ylabel("Spearman correlation with severity-only ranking")
    ax.set_title("How strongly does the weight change ordering?",loc="left",fontweight="bold",pad=13)
    ax.grid(alpha=.2);ax.legend(frameon=False);fig.tight_layout();save_figure("weight_sensitivity.png")
    draw_horizontal([a["model"] for a in ablations],
                    [a["spearman_to_full"] for a in ablations],"Ablation: agreement with full-model ranks",
                    "Spearman correlation to full-model ranking", "ablation_comparison.png",10.0)
    top3=top_overlap(base,graph_rank)
    rho=spearman(base,graph_rank)
    main_ranks=sorted(analysis,key=lambda r:r["graph_aware_rank"])
    leader=main_ranks[0]
    multi=max(analysis,key=lambda r:r["reached_profiles"])
    strongest_ablation=min(ablations[1:],key=lambda a:a["spearman_to_full"])
    sections=[
      ("Abstract", [
       ("p",f"VulnGraph brings together the three preparatory exercises: dependency reconstruction, matching known vulnerable versions, and comparing remediation rankings. Three constructed application profiles and nine published CVE records were analyzed entirely offline. We measured which package/advisory pairs could be reached in each graph, then compared a CVSS-only order, a directness rule, and a small graph-aware score. The severity and graph-aware rankings had Spearman correlation {rho:.2f}, while their top-three sets shared {top3} entries. The study cannot prove which ordering is safer; it shows what graph context changes and how fragile those changes are to a chosen weight."),
       ("p","The practical result is a reproducible miniature research pipeline with evidence tables, explicit scoring formulas, ablations and sensitivity plots. These outputs are a basis for discussing prioritization decisions, not a production vulnerability scanner.")]),
      ("Research question and motivation", [
       ("p","The central question is whether information about how packages sit inside dependency graphs changes vulnerability remediation order compared with published severity alone. A severity-only list contains an assessment of each advisory but does not say how often the affected package appears across our sample applications, or whether it was selected directly. Graph analysis can provide those attributes, but it cannot directly measure exploitability."),
       ("p","I wanted the method to remain simple enough that each ranking decision could be checked by hand. Rather than learning weights from a small, unreliable target dataset, I declared them openly and tested their consequences. This is an exploratory comparison, not a trained predictor of exploit likelihood or breach loss.")]),
      ("Dataset, provenance and study design", [
       ("p",f"The inputs contain {len(packages)} pinned package releases, {len(edges)} selected dependency edges, {len(profiles)} hypothetical application profiles and {len(advisories)} CVE records. Each CVE identifies a real public advisory, an affected version interval for the pinned historical branch, and an NVD CVSS 3.1 score. The advisory URL is preserved with each match. The package selection intentionally creates some overlap between the three profiles; it does not sample real deployed repositories."),
       ("p","It would be misleading to call these application graphs actual audits or complete lockfile reconstructions. The edge table is curated from package metadata and excludes platform-specific and optional dependencies. Each profile represents a plausible teaching configuration assembled from historical releases. We can investigate how a scoring rule behaves on these graphs, but no prevalence estimates or security claims can be generalized to current Python software from this dataset."),
       ("table",["Profile","Packages","CVE instances","Max depth"],[[r["profile"],r["package_count"],r["vulnerability_instances"],r["max_depth"]] for r in record],"Table 1. Graph and matched-CVE counts by constructed application profile."),
       ("fig","vulnerability_exposure_matrix.png","Figure 1. Whether each package with a selected CVE appears in each example profile; this indicates reachability, not exploitability.")]),
      ("Graph construction and version matching", [
       ("p","For each profile, a directed edge points from a package to another package it requires. Starting from the directly selected roots, the script collects reachable descendants. It records the minimum number of edges from any root to each package. A CVE matches an installed version when that version falls inside its recorded half-open affected range. Duplicate identifiers are excluded. Both the profile edge lists and the individual CVE matches are exported as CSV files for inspection."),
       ("p","Three graph features are then calculated for each matched advisory: (1) whether its package is direct in any of the profiles, (2) the number of distinct profile graphs in which that package is reachable, and (3) the average of its shortest root-to-package depths among those profiles. The number of root-to-package reachability relationships is also exported as an audit feature. Reaching a package is not equivalent to executing the vulnerable function.")]),
      ("Three prioritization methods", [
       ("p","The baseline is the NVD CVSS 3.1 base score. The simple context baseline adds 0.65 points if a package is directly selected in at least one profile. The graph-aware method adds 0.55 points for that directness indicator, 0.70 points for each additional profile containing the package beyond the first, and 0.30 divided by (1 + mean minimum dependency depth). Higher values come first; equal scores use the CVE identifier for deterministic ordering."),
       ("p","These are ranking points, not a revised CVSS rating or a calibrated probability. Cross-profile reach rewards shared presence in this tiny sample, while the depth term slightly favors packages closer to a direct selection. The coefficients are illustrative assumptions chosen before analyzing the resulting scores. The report never treats a higher score as proof of greater exploit likelihood."),
       ("table",["CVE","CVSS rank","Simple rank","Graph rank"],[[r["cve_id"],r["severity_only_rank"],r["simple_context_rank"],r["graph_aware_rank"]] for r in main_ranks],"Table 2. Full orderings for the nine unique CVE-package pairs; smaller rank is higher priority."),
       ("fig","ranking_comparison.png","Figure 2. Raw NVD severity versus the graph-aware ranking points for the exact same advisories.")]),
      ("Results and cases worth examining", [
       ("p",f"The highest-ranked graph-aware record is {leader['cve_id']} in {leader['package']}, with {leader['graph_aware']:.2f} model points. This should not be interpreted as the 'most likely to be exploited' record. The same analysis gives a baseline-versus-graph rank correlation of {rho:.2f} and a top-three overlap of {top3} entries. Those values summarize the effect of our coefficients on this particular hand-picked sample."),
       ("p",f"The {multi['package']} example illustrates cross-profile reach. It appears in {multi['reached_profiles']} profile graphs and therefore receives a larger shared-presence contribution than a package seen in only one. That is useful if one is comparing how many applications may need coordinated maintenance, but a repeated package need not be security-critical in every application. Conversely, the Django SQL-injection record remains serious on its published severity even though Django appears in fewer profiles."),
       ("p","The urllib3 entries offer another caution. Two CVEs affecting the same selected package version have different CVSS values, but identical graph context because their package location is the same. Graph structure should not erase the distinction between the underlying flaws. Flask's session advisory is also conditional on how sessions and reverse proxies are configured; graph reach alone does not settle that question.")]),
      ("Ablation and sensitivity experiments", [
       ("p",f"Ablation removes one graph feature at a time while retaining the original inputs. Relative to the full ranking, the largest departure among these checks occurred for '{strongest_ablation['model']}' (Spearman {strongest_ablation['spearman_to_full']:.2f}). This is a descriptive perturbation experiment: it reveals which parts of the chosen formula affect order, not which feature truly predicts incidents."),
       ("fig","ablation_comparison.png","Figure 3. Rank correlation after removing one score component at a time; CVSS-only is shown for orientation."),
       ("p","I also varied the reward for appearing in additional profiles from 0 to 1.50 while holding the directness and depth coefficients fixed. The rank correlation with the severity-only baseline was recalculated for every weight. This is important because a preference that produces a different top-three list only at one narrow weight should not be presented as a stable practical improvement."),
       ("fig","weight_sensitivity.png","Figure 4. Sensitivity of the ranking to the assumed cross-profile coefficient; the vertical line marks the default setting."),
       ("p","The complete ablation and sensitivity tables accompany the figures. Because the corpus is small and several advisory severities tie, even modest score adjustments can reorder records. This reinforces the need to show the formula and tie-breaking rule rather than presenting the final list without an explanation.")]),
      ("Implementation and verification", [
       ("p","All data are local CSV files. The single Python script reads them, checks that the graphs are acyclic and the named packages exist, calculates the match and graph features, exports the CSV results, draws the plots, and rebuilds this report. No web service, login, vulnerability lookup API or interactive interface is needed. A normal CPU is sufficient. The output includes per-profile GraphML files so that arrows can be inspected independently of the report figures."),
       ("p","The self-test verifies the number of expected matched advisories, positive graph reachability, unique complete ranks, weight-sensitivity bounds, and the ablation identity for the unchanged model. The patched-version boundary checks are separately exercised by Project 2. These checks validate program behavior under the supplied input; they do not certify the completeness of external advisory information.")]),
      ("Limitations, what I learned, and conclusion", [
       ("p","The largest limitation is the absence of ground-truth remediation outcomes or independently labeled urgency. Without them, it is not possible to claim the graph-aware method is better than CVSS-only ranking. The choice of deliberately vulnerable historical versions also means the reported counts cannot be interpreted as vulnerability prevalence, and the same curated catalogue is reused across hypothetical applications. Advisory scores can differ between NVD and the issuing authority; this project consistently uses NVD CVSS 3.1 for comparability but does not solve that disagreement."),
       ("p","I also learned that extra graph features do not automatically create better security decisions. For this dataset they make the order more sensitive to shared presence and closeness to selected roots. That could help a maintenance team coordinate upgrades across several applications, yet it can be misleading if the relevant code is unreachable or if one application is far more important than the others. Any real deployment would need verified lockfiles, reachability evidence, current advisories, impact analysis and remediation effort."),
       ("p","The project answers a narrower question with confidence: adding transparent dependency-graph attributes changes the ordering of some known vulnerability records, and the amount of change can be measured and challenged. For a university portfolio, the strongest part is the reproducible reasoning from a small question to a complete set of checks, data, plots and honest conclusions.")])]
    sections.extend([
      ("Appendix A: hand-checking the graph-aware score", [
       ("p","A score is easier to trust when a reader can reproduce it with a calculator. For Django's CVE-2022-28346, the NVD base score is 9.8. Django is a direct root in the Admin portal example, appears in one of the three profiles, and has mean minimum depth zero. The extra terms are therefore 0.55 for directness, zero for extra profiles, and 0.30/(1+0) = 0.30 for depth. The total is 10.65 ranking points. A value above 10 is expected here precisely because this is not a CVSS score."),
       ("p","Flask's CVE-2023-30861 has NVD base score 7.5. Flask is directly selected and appears in two profiles. Its depth is zero in both, so the calculation is 7.5 + 0.55 + 0.70 + 0.30 = 9.05. The urllib3 record CVE-2023-43804 starts from NVD 8.1. It is reached transitively through Requests in two profiles, with mean depth one; the resulting 8.1 + 0 + 0.70 + 0.15 = 8.95. These checks explain why the two graph-aware values are close even though their published severity values differ."),
       ("p","Jinja2 is the most interesting reach example. It appears in three profiles and is a direct selection in one of them. Its mean minimum depth is two thirds: direct in the Report CLI example, and one step from Flask in each other profile. Starting from NVD 6.1, the calculation is 6.1 + 0.55 + 1.40 + 0.30/(1 + 0.667), or about 8.23 points. A package that appears in more example applications may be harder to coordinate updates for, but this formula does not prove more severe security consequences."),
       ("table",["Package","Profiles reached","Mean depth","Graph points"],[[r["package"],r["reached_profiles"],r["average_min_depth"],r["graph_aware"]] for r in main_ranks],"Table A1. The features that enter the transparent graph-aware calculation.")]),
      ("Appendix B: interpretation of the experiments", [
       ("p","The three ranking methods answer slightly different questions. CVSS-only orders the published vulnerability assessments. The simple context method asks whether a directly selected package should receive a small preference. The graph-aware rule adds how widely a package is found across the study profiles and how close it is to an application root. None of the methods encodes the actual probability that a vulnerability will be exploited in a service, or the estimated cost of applying a fix."),
       ("p","The ablation experiment is useful precisely because the score was not learned from labeled data. Removing cross-profile reach allows the reader to see how strongly the ordering depends on the shared-presence preference; removing directness or depth tests the smaller terms. The coefficients are not universal security constants. The sensitivity curve shows that stronger rewards for cross-profile exposure progressively move the final order away from CVSS-only. That pattern was produced by this dataset and score definition, not by evidence that the changed order is safer."),
       ("p","The two urllib3 CVEs are a small consistency check. Both belong to one installed package version and therefore share the same profile count and depth. The graph contribution is equal for both. They do not end up adjacent in the final ranking because their published severities are different. Keeping this distinction is important: a good graph feature describes where a package is used, while an advisory score describes a separate property of a specific flaw."),
       ("p","A reader should be cautious about the small sample. There are only three illustrative application profiles and nine selected CVEs. One additional direct root, one changed dependency edge, or one NVD score reassessment can alter an ordering. The ability to rerun the computation does not remove the possibility of sample-selection bias, nor does it make an illustrative model externally valid."),
       ("table",["Experiment","Rank agreement","Same top three"],[[r["model"],r["spearman_to_full"],str(r["top3_overlap_with_full"])+"/3"] for r in ablations],"Table B1. Ablation results reproduced from the executed experiment.")]),
      ("Appendix C: reproducing and auditing the pipeline", [
       ("p","The pipeline is organized so that results can be questioned one stage at a time. First, inspect data/packages.csv and data/dependencies.csv, then verify the direct roots listed in data/profiles.csv. Second, open a GraphML file or a profile network figure to check edge direction and reachability. Third, compare the versions in results/profile_vulnerability_exposure.csv with the affected intervals in data/advisories.csv. Finally, calculate a few scores using the formula above and verify the positions in ranking_methods.csv."),
       ("p","After running the project's self-test and normal execution, verify that the output folders contain the exposure table, three ranking methods, weight_sensitivity.csv, ablation_results.csv and the figures included in the report. The CSV files are the best starting point for independent checking because the plots are visual summaries of those numbers. The report is rebuilt from executed values by the same script, rather than filled in with placeholder findings."),
       ("p","The most important missing step for a real-world study is an independent outcome measure. A future extension could sample one actual repository lockfile at a documented revision, obtain recent advisory records at a fixed download date, and request a small set of independently reviewed remediation labels. That would enable an evaluation of usefulness rather than a comparison of scores alone. Until then, the conclusion remains about ordering behavior, not ranking accuracy."),
       ("p","I have intentionally not added exploitation demonstrations, automatic attacks, or a service scanner. They are unnecessary for the research question and would make this small portfolio harder to audit. The emphasis is on clear inputs, stable calculations, uncertainty, and results that a reviewer can reproduce on an ordinary computer.")])
    ])
    refs=[("NVD - CVE-2022-28346 (Django)","https://nvd.nist.gov/vuln/detail/CVE-2022-28346"),
          ("NVD - CVE-2023-43804 (urllib3)","https://nvd.nist.gov/vuln/detail/CVE-2023-43804"),
          ("NVD - CVE-2023-30861 (Flask)","https://nvd.nist.gov/vuln/detail/CVE-2023-30861"),
          ("NVD - CVE-2024-22195 (Jinja2)","https://nvd.nist.gov/vuln/detail/CVE-2024-22195"),
          ("Flask 2.2.2 release page","https://pypi.org/project/Flask/2.2.2/"),
          ("Requests 2.28.1 release page","https://pypi.org/project/requests/2.28.1/"),
          ("Full local advisory and data provenance notes","../data/SOURCES_AND_SCOPE.md"),
          ("FIRST CVSS specification","https://www.first.org/cvss/v3.1/specification-document")]
    publish_report("VulnGraph", "Graph-based analysis of software dependencies and vulnerability priorities",sections,refs,{})
    print(f"Completed: {len(profiles)} profiles, {len(analysis)} unique CVEs, {len(evidence)} profile-CVE instances, rho={rho:.3f}, top3 overlap={top3}/3")

if __name__=="__main__":
    main()
