#builds docs/workflow/phishing-detector-workflow.pdf (one tall page per part) and an svg per part
#run from anywhere:  python3 docs/workflow/build.py
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wf_engine import Page, KINDS, W, wrap, esc, SANS, MONO
import wf_content as C

OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)
CHROME = "/usr/bin/chromium"


# ---------------------------------------------------------------------------------
# page 0: architecture overview drawn by hand
# ---------------------------------------------------------------------------------
def draw_box(p, x, y, w, title, lines, kind="step", min_h=0):
    fill, stroke, tc, dashed = KINDS[kind]
    tl = wrap(title, w - 24, 15, True)
    dl = []
    for l in lines:
        dl += wrap(l, w - 24, 12.5)
    h = max(min_h, 12 + len(tl) * 19 + (4 + len(dl) * 16 if dl else 0) + 12)
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    p.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="2"{dash}/>')
    ty = y + 26
    for l in tl:
        p.text(x + w / 2, ty, l, 15, tc, bold=True, anchor="middle")
        ty += 19
    ty -= 4
    for l in dl:
        p.text(x + 12, ty + 8, l, 12.5, "#374151" if tc != "#ffffff" else "#e5e7eb")
        ty += 16
    return h


def layer(p, y, label, items, tint, x0=250, x1=1960, gap=22):
    #items = [(title, lines, kind, weight)], returns (bottom y, centres)
    total = sum(i[3] for i in items)
    avail = x1 - x0 - gap * (len(items) - 1)
    x = x0
    hs, cxs = [], []
    boxes = []
    for title, lines, kind, wt in items:
        w = avail * wt / total
        boxes.append((x, w, title, lines, kind))
        cxs.append(x + w / 2)
        x += w + gap
    #two passes so every box in a row has the same height
    heights = []
    for (x, w, title, lines, kind) in boxes:
        tl = wrap(title, w - 24, 15, True)
        n = sum(len(wrap(l, w - 24, 12.5)) for l in lines)
        heights.append(12 + len(tl) * 19 + (4 + n * 16 if lines else 0) + 12)
    h = max(heights)
    p.add(f'<rect x="0" y="{y-16}" width="{W}" height="{h+32}" fill="{tint}"/>')
    p.text(24, y + 22, label[0], 17, "#0f172a", bold=True)
    for i, ln in enumerate(label[1:]):
        p.text(24, y + 44 + i * 16, ln, 12, "#64748b", italic=True)
    for (x, w, title, lines, kind) in boxes:
        draw_box(p, x, y, w, title, lines, kind, min_h=h)
    return y + h, cxs


def link(p, x1, y1, x2, y2, color="#475569", label=None, dash=None):
    ym = (y1 + y2) / 2
    d = f' stroke-dasharray="{dash}"' if dash else ""
    p.add(f'<polyline points="{x1},{y1} {x1},{ym} {x2},{ym} {x2},{y2}" fill="none" stroke="{color}" stroke-width="2"{d} marker-end="url(#ag)"/>')
    if label:
        p.text((x1 + x2) / 2 + 6, ym - 5, label, 11.5, color, bold=True)


def part0():
    p = Page("PART 0  |  Architecture overview and how to read this document",
             "ML-based phishing page detector: from raw feeds, through features and training, to the CLI, the API and the Chrome extension")
    y = 140
    # legend --------------------------------------------------------------------
    p.text(40, y + 14, "HOW TO READ THE FLOWCHARTS (Parts A to H)", 18, "#0f172a", bold=True)
    leg = [("start", "START / END"), ("step", "process step"), ("data", "file read or written"), ("ext", "outside world: internet, Docker, Chromium"),
           ("call", "CALL: jumps into another file"), ("ret", "RETURN: comes back"), ("err", "error / exit / phishing outcome"),
           ("sus", "suspicious / fallback"), ("ok", "legit / success outcome"), ("jump", "continues on next page")]
    x = 40
    yy = y + 34
    for i, (k, lab) in enumerate(leg):
        fill, stroke, tc, dashed = KINDS[k]
        col, row = i % 5, i // 5
        bx, by = 40 + col * 380, yy + row * 46
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        p.add(f'<rect x="{bx}" y="{by}" width="46" height="26" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="2"{dash}/>')
        p.text(bx + 56, by + 18, lab, 13, "#111827")
    yy += 100
    notes = ["LEFT column: the file name once per band (bold, under a dotted line) and the function in blue, joined to its step by a dotted leader.",
             "CENTRE: the flow, top to bottom. Diamond = a decision. A branch on the right that ends in a dark pill is an early exit.",
             "PURPLE bands and arrows: code that runs because another file CALLed it. The CALL box jumps in, the RETURN box comes back to the caller.",
             "RIGHT column: why the step exists, the maths, the numbers, and the weak spots to be honest about."]
    for n in notes:
        p.text(40, yy + 12, "• " + n, 13, "#334155")
        yy += 20
    y = yy + 34

    # layers ---------------------------------------------------------------------
    b1, c1 = layer(p, y, ("1  DATA SOURCES", "raw, outside", "Part A"), [
        ("OpenPhish feed", ["300 live phishing URLs", "data/openphish.txt", "label 1, training"], "data", 1),
        ("OpenPhish fresh feed", ["300 later URLs", "data/openphish_fresh.txt", "validation only"], "data", 1),
        ("Tranco top-1M", ["rank,domain list", "data/top-1m.csv", "treated as legit"], "data", 1),
        ("Curated login pages", ["51 real URLs with paths", "src/curated_legit_urls.py"], "data", 1),
        ("Crawled real legit URLs", ["homepage as browsers land + 3 internal links per site", "legit_crawled_train.txt (596), _val.txt (727)"], "data", 1.2),
        ("Brand icons", ["21 brands, 19 hashed", "data/brand_favicons.json"], "data", 1),
    ], "#f0fdf4")
    y = b1 + 60
    b2, c2 = layer(p, y, ("2  COLLECTION", "scripts, run by hand", "Part A"), [
        ("curl", ["OpenPhish feed, Tranco list"], "ext", 1),
        ("collect_legit_urls.py", ["crawls top sites over HTTPS", "(legit only, normal HTTP client)"], "step", 1.2),
        ("brand_favicons.py", ["downloads icons, perceptual hash (phash)"], "step", 1.2),
    ], "#ffffff")
    for cx in c1[:3]:
        link(p, cx, b1, c2[0], y, "#94a3b8")
    link(p, c1[4], b1, c2[1], y)
    link(p, c1[5], b1, c2[2], y)
    y = b2 + 60
    b3, c3 = layer(p, y, ("3  PREPROCESSING", "features for every URL", "Parts B and C"), [
        ("features.py", ["13 URL features: length, dots, hyphens, subdomains, IP host, @, shortener, suspicious words, brand edit distance, TLD, entropy, path length, https", "WHOIS age (built, not used by models)", "Levenshtein, Shannon entropy"], "step", 1.7),
        ("build_dataset.py", ["orchestrates: loads URLs, calls features.py and content_features.py, one row per URL", "python src/build_dataset.py"], "step", 1.2),
        ("content_features.py (host side)", ["SSRF guard: public IPs only", "docker run with limits", "4 page features + fetch_ok", "favicon brand match", "runs: docker run -> sandbox"], "ext", 1.4),
        ("src/sandbox/ (Docker container)", ["entrypoint.sh: iptables allowlist, drop privileges", "fetch.py: Chromium via Playwright, downloads off", "test_isolation.py: 10 checks"], "err", 1.5),
    ], "#eff6ff")
    link(p, c2[1], b2, c3[1], y)
    link(p, c2[2], b2, c3[2], y)
    #curated login pages go straight into build_dataset, routed through the gap between boxes
    gx = 751
    p.add(f'<polyline points="{c1[3]},{b1} {c1[3]},{b1+30} {gx},{b1+30} {gx},{y-28} {c3[1]},{y-28} {c3[1]},{y}" fill="none" stroke="#94a3b8" stroke-width="2" marker-end="url(#ag)"/>')
    y = b3 + 60
    b4, c4 = layer(p, y, ("4  STORED DATA", "gitignored, rebuilt by scripts"), [
        ("data/dataset.csv", ["751 rows x 21 columns (13 URL + age + 4 content + fetch_ok + url + label)", "300 phishing, 451 legit"], "data", 1.6),
        ("whois_cache.json, content_cache.json", ["so rebuilds do not re-query WHOIS or reopen pages"], "data", 1.2),
    ], "#ffffff")
    link(p, c3[1], b3, c4[0], y)
    link(p, c3[2], b3, c4[1], y)
    y = b4 + 60
    b5, c5 = layer(p, y, ("5  TRAINING", "Part D"), [
        ("train.py: fast model", ["Random Forest 200 trees, depth 10, balanced", "13 URL features, 751 rows", "grouped CV F1 0.815", "-> data/model.joblib"], "step", 1.2),
        ("train.py: deep model", ["13 + 4 content features, 290 rows whose page loaded", "grouped CV F1 0.796", "-> data/model_deep.joblib"], "step", 1.2),
        ("SHAP (TreeExplainer)", ["global ranking and per-URL reasons"], "step", 0.8),
    ], "#fefce8")
    link(p, c4[0], b4, c5[0], y)
    link(p, c4[0], b4, c5[1], y)
    y = b5 + 60
    b6, c6 = layer(p, y, ("6  EVALUATION", "Part E", "output in reports/"), [
        ("evaluate.py", ["precision, recall, F1, AUC, confusion matrix", "charts + per-URL SHAP bars"], "step", 1),
        ("validate_holdout.py", ["fresh feed + 723 real crawled legit URLs the model never saw"], "step", 1),
        ("list_flagged.py", ["every URL the extension would warn on"], "step", 1),
        ("ablation.py", ["with/without domain age"], "step", 0.8),
    ], "#f0f9ff")
    link(p, c5[0], b5, c6[0], y)
    link(p, c5[0], b5, c6[1], y)
    link(p, c5[0], b5, c6[2], y)
    y = b6 + 60
    b7, c7 = layer(p, y, ("7  SERVING", "Parts F and G"), [
        ("classify.py (CLI)", ["classify(url, deep)", "verdict, confidence, SHAP reasons", "0.5 / 0.7 thresholds"], "step", 1.1),
        ("backend/api.py (Flask, localhost:5000)", ["calls classify() from classify.py", "/scan/fast: known-sites list, else classify()", "/scan/deep: sandbox + deep model"], "step", 1.3),
        ("extension/ (Chrome MV3)", ["background.js: onBeforeNavigate -> /scan/fast", "warning.html: Go back / Proceed anyway", "popup: fast verdict + Deep scan"], "step", 1.4),
        ("USER", ["browses; sees nothing for safe pages, a warning page for P >= 0.7"], "start", 0.9),
    ], "#f5f3ff")
    #the saved models reach the serving row through the right-hand gutter
    ytr = b5 - 40
    p.add(f'<polyline points="1960,{ytr} 1984,{ytr} 1984,{y+40} 1960,{y+40}" fill="none" stroke="#7e22ce" stroke-width="2" marker-end="url(#ap)"/>')
    p.text(1976, (ytr + y) / 2, "models", 11, "#7e22ce", bold=True, anchor="end")
    y = b7 + 70

    # trust boundaries --------------------------------------------------------------
    p.add(f'<rect x="40" y="{y}" width="1920" height="190" rx="10" fill="#fff7ed" stroke="#ea580c" stroke-width="2"/>')
    p.text(60, y + 28, "TRUST BOUNDARIES (what is trusted, what is not)", 17, "#9a3412", bold=True)
    tb = ["1. Every URL (feed or user) is untrusted text. Phishing URLs are only ever scored as text unless the sandbox opens them.",
          "2. The host resolves DNS and keeps only public IPv4 addresses (SSRF guard). No public IP means the container never starts.",
          "3. A page is only opened inside the container: per-IP firewall, no capabilities, read-only filesystem, limits, 60 s timeout, downloads off.",
          "4. The container's output is untrusted JSON: only known fields are read, and the favicon hash is computed on the host.",
          "5. The extension never loads or renders the suspicious page. It only asks the local backend for a verdict. The backend binds to 127.0.0.1 only.",
          "6. URLs shown in the extension are inserted as plain text (textContent), never as HTML, so a crafted URL cannot run script."]
    for i, l in enumerate(tb):
        p.text(60, y + 56 + i * 22, l, 13.5, "#431407")
    y += 230
    p.text(40, y, "Pages that follow: A data collection | B dataset build and preprocessing | C sandbox | D training | E evaluation and results | F classifying one URL | G backend and extension | H limits", 13, "#475569")
    return p.svg(y + 20)


# ---------------------------------------------------------------------------------
# build everything
# ---------------------------------------------------------------------------------
def to_pdf(svg_path, pdf_path, height):
    html_path = svg_path.replace(".svg", ".html")
    svg = open(svg_path).read()
    with open(html_path, "w") as f:
        f.write(f'<!doctype html><html><head><meta charset="utf-8"><style>@page {{ size: {W}px {int(height)}px; margin: 0 }}'
                f'html,body {{ margin:0; padding:0 }} svg {{ display:block }}</style></head><body>{svg}</body></html>')
    subprocess.run([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={pdf_path}", "file://" + html_path], check=True, capture_output=True)


def main():
    pages = [("00-architecture", None)]
    for letter, fn in zip("abcdefgh", [C.part_a, C.part_b, C.part_c, C.part_d, C.part_e, C.part_f, C.part_g, C.part_h]):
        pages.append((f"0{'abcdefgh'.index(letter)+1}-part-{letter}", fn))
    pdfs = []
    for name, fn in pages:
        if fn is None:
            svg, H = part0()
        else:
            title, sub, nodes = fn()
            svg, H = Page(title, sub).build(nodes)
        sp = os.path.join(OUT, name + ".svg")
        open(sp, "w").write(svg)
        pp = os.path.join(OUT, name + ".pdf")
        to_pdf(sp, pp, H)
        pdfs.append(pp)
        print(f"{name}: {W} x {H:.0f}px")
    from pypdf import PdfWriter
    w = PdfWriter()
    for pp in pdfs:
        w.append(pp)
    final = os.path.join(HERE, "phishing-detector-workflow.pdf")
    with open(final, "wb") as f:
        w.write(f)
    print("wrote", final)


if __name__ == "__main__":
    main()
