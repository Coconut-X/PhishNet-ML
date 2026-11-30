#tiny layout engine that draws a top-to-bottom flowchart as svg.
#left column: file / function names with dotted leaders, centre: the flow, right: notes
import html
import textwrap

W = 2000
LEFT_X = 30
CX = 960
BOXW = 600
NOTE_X = 1500
NOTE_W = 470
GAP = 36

SANS = "DejaVu Sans, Verdana, sans-serif"
MONO = "DejaVu Sans Mono, monospace"

#kind -> (fill, stroke, text colour, dashed)
KINDS = {
    "step": ("#ffffff", "#2563eb", "#111827", False),
    "data": ("#fef9c3", "#ca8a04", "#111827", False),
    "ext": ("#e0f2fe", "#0369a1", "#111827", False),
    "call": ("#f3e8ff", "#7e22ce", "#111827", False),
    "ret": ("#ffffff", "#7e22ce", "#111827", True),
    "err": ("#fee2e2", "#b91c1c", "#111827", False),
    "ok": ("#dcfce7", "#15803d", "#111827", False),
    "sus": ("#fef3c7", "#b45309", "#111827", False),
    "start": ("#1f2937", "#1f2937", "#ffffff", False),
    "end": ("#7f1d1d", "#7f1d1d", "#ffffff", False),
    "done": ("#14532d", "#14532d", "#ffffff", False),
    "jump": ("#e5e7eb", "#6b7280", "#111827", True),
}
PREFIX = {"call": "CALL ▶ ", "ret": "RETURN ◀ "}


def esc(s):
    return html.escape(str(s), quote=True)


def wrap(text, px, fs, bold=False):
    n = max(6, int(px / (fs * (0.66 if bold else 0.61))))
    out = []
    for para in str(text).split("\n"):
        out += textwrap.wrap(para, n, break_long_words=True) or [""]
    return out


#node builders ---------------------------------------------------------------
def S(title, d=None, fn=None, note=None, kind="step"):
    return {"t": "step", "title": title, "d": d or [], "fn": fn, "note": note, "kind": kind}


def G(q, exits, yes="Yes", fn=None, note=None, no="No"):
    #guard: main flow continues straight down on "yes", the failing case exits to the right
    return {"t": "guard", "q": q, "exits": exits, "yes": yes, "no": no, "fn": fn, "note": note}


def D(q, branches, fn=None, note=None):
    #multi way decision, branches = [(label, [nodes])], an empty list means "just continue"
    return {"t": "dec", "q": q, "branches": branches, "fn": fn, "note": note}


def B(file, sub="", color="#eff6ff", call=False):
    return {"t": "band", "file": file, "sub": sub, "color": color, "call": call}


class Page:
    def __init__(self, title, subtitle):
        self.out = []
        self.bands = []
        self.cur = None  #[y_start, file, sub, color, call]
        self.call = False
        self.title, self.subtitle = title, subtitle
        self.y = 130

    # primitives ------------------------------------------------------------
    def add(self, s):
        self.out.append(s)

    def text(self, x, y, s, fs=14, fill="#111827", bold=False, mono=False, anchor="start", italic=False):
        fam = MONO if mono else SANS
        w = "700" if bold else "400"
        st = "italic" if italic else "normal"
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{fs}" font-weight="{w}" '
                 f'font-style="{st}" fill="{fill}" text-anchor="{anchor}">{esc(s)}</text>')

    def arrow(self, x, y1, y2, color=None, label=None):
        c = color or ("#7e22ce" if self.call else "#475569")
        mk = "ap" if c == "#7e22ce" else "ag"
        self.add(f'<line x1="{x:.1f}" y1="{y1:.1f}" x2="{x:.1f}" y2="{y2:.1f}" stroke="{c}" stroke-width="2" marker-end="url(#{mk})"/>')
        if label:
            self.text(x + 8, (y1 + y2) / 2 + 4, label, 12, c, bold=True)

    def line(self, x1, y1, x2, y2, color="#475569", dash=None, w=2):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" stroke-width="{w}"{d}/>')

    # box -------------------------------------------------------------------
    def box(self, n, cx, width, y, top):
        fill, stroke, tc, dashed = KINDS[n["kind"]]
        bw = min(BOXW, width - 16)
        pill = n["kind"] in ("start", "end", "done", "jump")
        raw = n["title"]
        for w in ("RETURN ", "CALL "):
            if n["kind"] in PREFIX and raw.startswith(w):
                raw = raw[len(w):]
        title = PREFIX.get(n["kind"], "") + raw
        tl = wrap(title, bw - 28, 15.5, True)
        dl = []
        for item in n["d"]:
            dl += wrap(item, bw - 28, 13)
        h = 14 + len(tl) * 20 + (6 + len(dl) * 17 if dl else 0) + 12
        x = cx - bw / 2
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        sw = 3 if n["kind"] == "call" else 2
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{h:.1f}" rx="{h/2 if pill and not dl and len(tl)==1 else 10}" '
                 f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}/>')
        ty = y + 14 + 14
        for ln in tl:
            self.text(cx, ty, ln, 15.5, tc, bold=True, anchor="middle")
            ty += 20
        ty += -2
        for ln in dl:
            self.text(x + 14, ty + 8, ln, 13, "#374151" if tc != "#ffffff" else "#e5e7eb")
            ty += 17
        if top:
            self.side(n, x, x + bw, y, h)
        return y + h, h

    def side(self, n, xl, xr, y, h):
        #function label on the left with a dotted leader, note on the right
        fn = n.get("fn")
        mid = y + min(h / 2, 30)
        if fn:
            lines = wrap(fn, 330, 13)
            for i, ln in enumerate(lines[:3]):
                self.text(LEFT_X + 10, mid + 4 + i * 16 - (len(lines[:3]) - 1) * 8, ln, 13, "#1d4ed8", mono=True)
            wpx = max(len(l) for l in lines[:3]) * 7.9
            self.line(LEFT_X + 18 + wpx, mid, xl - 4, mid, "#94a3b8", "2 5", 1.6)
        if n.get("note"):
            nl = wrap(n["note"], NOTE_W - 26, 13)
            nh = len(nl) * 17 + 16
            self.line(xr + 4, mid, NOTE_X - 4, mid, "#cbd5e1", "2 5", 1.4)
            self.add(f'<rect x="{NOTE_X}" y="{y:.1f}" width="{NOTE_W}" height="{nh}" rx="6" fill="#f8fafc" stroke="#e2e8f0"/>')
            self.add(f'<rect x="{NOTE_X}" y="{y:.1f}" width="4" height="{nh}" fill="#f59e0b"/>')
            for i, ln in enumerate(nl):
                self.text(NOTE_X + 14, y + 22 + i * 17, ln, 13, "#334155")
            n["_note_h"] = nh
        else:
            n["_note_h"] = 0

    # diamond ---------------------------------------------------------------
    def diamond(self, q, cx, width, y):
        hw = min(240, width / 2 - 8)
        ql = wrap(q, hw * 1.1, 14, True)
        h = max(86, len(ql) * 18 + 54)
        pts = f"{cx},{y} {cx+hw},{y+h/2} {cx},{y+h} {cx-hw},{y+h/2}"
        self.add(f'<polygon points="{pts}" fill="#fef3c7" stroke="#d97706" stroke-width="2"/>')
        ty = y + h / 2 - (len(ql) - 1) * 9 + 5
        for ln in ql:
            self.text(cx, ty, ln, 14, "#111827", bold=True, anchor="middle")
            ty += 18
        return h, hw

    # sequence ----------------------------------------------------------------
    def seq(self, nodes, cx, width, y, top):
        last = None      #where the next element is placed from (bottom of previous, or header)
        src = None       #where the connecting arrow starts, None = no arrow
        terminal = False
        for n in nodes:
            t = n["t"]
            if terminal and t != "band":
                continue   #flow already ended, skip until the next file band starts a new flow
            if t == "band":
                src_new = None if terminal else last
                last = self.start_band(n, last)
                src = src_new
                terminal = False
                continue
            ytop = y if last is None else last + GAP
            if src is not None:
                self.arrow(cx, src, ytop)
            if t == "step":
                bottom, h = self.box(n, cx, width, ytop, top)
                last, src = bottom, bottom
                if top and n["_note_h"] > h:
                    last = ytop + n["_note_h"]
                if n["kind"] in ("end", "done"):
                    terminal = True
            elif t == "guard":
                h, hw = self.diamond(n["q"], cx, width, ytop)
                mid = ytop + h / 2
                if top:
                    self.side(n, cx - hw, cx + hw, ytop, h)
                xw, xe = 240, 1360
                self.line(cx + hw, mid, xe, mid, "#b91c1c")
                self.text(cx + hw + 8, mid - 6, n["no"], 12, "#b91c1c", bold=True)
                self.arrow(xe, mid, mid + GAP, color="#b91c1c")
                yb, _ = self._chain(n["exits"], xe, xw, mid + GAP, None)
                bottom = ytop + h
                self.text(cx + 8, bottom + 22, n["yes"], 12, "#15803d", bold=True)
                src = bottom
                last = max(bottom, yb, ytop + n.get("_note_h", 0))
            elif t == "dec":
                h, hw = self.diamond(n["q"], cx, width, ytop)
                if top:
                    self.side(n, cx - hw, cx + hw, ytop, h)
                ybus = ytop + h + 26
                self.line(cx, ytop + h, cx, ybus)
                nb = len(n["branches"])
                seg = width / nb
                xs = [cx - width / 2 + seg * (i + 0.5) for i in range(nb)]
                y0 = ybus + 40
                self.line(min(xs), ybus, max(xs), ybus)
                bottoms, terms = [], []
                for (label, nodes2), xi in zip(n["branches"], xs):
                    self.arrow(xi, ybus, y0)
                    self.text(xi + 8, ybus + 18, label, 12, "#b45309", bold=True)
                    if nodes2:
                        yb, term = self._chain(nodes2, xi, seg - 24, y0, None)
                    else:
                        yb, term = y0, False
                    bottoms.append(yb)
                    terms.append(term)
                if all(terms):
                    last = max(bottoms)
                    terminal = True
                    continue
                ym = max(bottoms) + 30
                live = [xi for xi, tm in zip(xs, terms) if not tm]
                for xi, yb, tm in zip(xs, bottoms, terms):
                    if not tm:
                        self.line(xi, yb, xi, ym)
                self.line(min(live + [cx]), ym, max(live + [cx]), ym)
                self.add(f'<circle cx="{cx}" cy="{ym}" r="4" fill="#475569"/>')
                last = src = ym
                last = max(last, ytop + n.get("_note_h", 0))
        return (last if last is not None else y), terminal

    def _chain(self, nodes, cx, width, y, _):
        #a vertical chain inside a branch, no side labels or notes
        saved = self.call
        yb, term = self.seq(nodes, cx, width, y, False)
        self.call = saved
        return yb, term

    # bands -------------------------------------------------------------------
    def start_band(self, n, last):
        if self.cur:
            self.close_band(last if last is not None else self.y)
        ysep = (last + 14) if last is not None else self.y
        self.cur = [ysep, n["file"], n["sub"], n["color"], n["call"]]
        self.call = n["call"]
        #dotted separator across the whole width, file name under it on the left
        self.line(0, ysep, W, ysep, "#64748b", "3 6", 1.6)
        self.text(LEFT_X + 10, ysep + 26, n["file"], 17, "#7e22ce" if n["call"] else "#0f172a", bold=True, mono=True)
        if n["sub"]:
            for i, ln in enumerate(wrap(n["sub"], 360, 12)[:2]):
                self.text(LEFT_X + 10, ysep + 44 + i * 15, ln, 12, "#64748b", italic=True)
        self._band_y = ysep + 66
        #arrow runs through the header from the previous element
        return ysep + 66 - GAP

    def close_band(self, yend):
        ys, f, sub, color, call = self.cur
        self.bands.append((ys, yend + 14, color))
        self.cur = None

    # final svg -----------------------------------------------------------------
    def svg(self, y_end):
        if self.cur:
            self.close_band(y_end)
        H = y_end + 70
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H:.0f}" viewBox="0 0 {W} {H:.0f}">'
                '<defs>'
                '<marker id="ag" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#475569"/></marker>'
                '<marker id="ap" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#7e22ce"/></marker>'
                '</defs>'
                f'<rect width="{W}" height="{H:.0f}" fill="#ffffff"/>')
        bands = "".join(f'<rect x="0" y="{a:.1f}" width="{W}" height="{b-a:.1f}" fill="{c}"/>' for a, b, c in self.bands)
        banner = (f'<rect x="0" y="0" width="{W}" height="104" fill="#0f172a"/>'
                  f'<text x="40" y="52" font-family="{SANS}" font-size="32" font-weight="700" fill="#ffffff">{esc(self.title)}</text>'
                  f'<text x="40" y="84" font-family="{SANS}" font-size="16" fill="#cbd5e1">{esc(self.subtitle)}</text>'
                  f'<text x="{LEFT_X+10}" y="124" font-family="{SANS}" font-size="12" fill="#64748b">FILE / FUNCTION (left)</text>'
                  f'<text x="{CX}" y="124" font-family="{SANS}" font-size="12" fill="#64748b" text-anchor="middle">FLOW (top to bottom)</text>'
                  f'<text x="{NOTE_X}" y="124" font-family="{SANS}" font-size="12" fill="#64748b">EXPLANATION (right)</text>')
        return head + bands + banner + "".join(self.out) + "</svg>", H

    def build(self, nodes):
        self.y = 134
        y, _ = self.seq(nodes, CX, 1000, self.y, True)
        return self.svg(y)
