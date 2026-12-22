#!/usr/bin/env python3
"""Dashboard PyQt5 per gli eventi auditd ad alto impatto + tab Threat Intel (letta da snapshot.json)."""
import collections, csv, datetime, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import auditlib as A
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QFileSystemWatcher
from PyQt5.QtGui import QBrush, QColor, QFont
from PyQt5.QtWidgets import (QAbstractItemView, QAction, QApplication, QComboBox, QFileDialog, QLabel, QLineEdit,
                             QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QTableWidget,
                             QTableWidgetItem, QTabWidget, QToolBar, QVBoxLayout, QHBoxLayout, QWidget)

RANGES = [("Ultimi 10 minuti", "recent"), ("Ora corrente", "this-hour"), ("Oggi", "today"),
          ("Ieri", "yesterday"), ("Questa settimana", "this-week"), ("Dal boot", "boot")]
TXT = ["white", "white", "black", "white", "white"]

SNAPSHOT_PATH = "/run/auditd-applet/snapshot.json"
# colori threat (indipendenti da quelli audit per non confondere le scale)
THREAT_COLORS = {"alta": "#e74c3c", "media": "#e67e22", "bassa": "#3498db"}
THREAT_TXT    = {"alta": "white",   "media": "white",   "bassa": "white"}
THREAT_SEV_RANK = {"alta": 2, "media": 1, "bassa": 0}


def _fmt_ago(epoch):
    if not epoch: return "mai"
    s = max(0, int(time.time() - epoch))
    if s < 60:   return f"{s} s fa"
    if s < 3600: return f"{s//60} min fa"
    if s < 86400: return f"{s//3600} h fa"
    return f"{s//86400} gg fa"


def fmt(t, full=False):
    return datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S" if full else "%d/%m %H:%M:%S")


class NumItem(QTableWidgetItem):
    def __init__(self, text, val):
        super().__init__(text)
        self.val = val

    def __lt__(self, o):
        return self.val < o.val if isinstance(o, NumItem) else super().__lt__(o)


def sev_item(s):
    it = NumItem(A.SEV_NAMES[s], s)
    it.setBackground(QBrush(QColor(A.SEV_COLORS[s])))
    it.setForeground(QBrush(QColor(TXT[s])))
    f = it.font(); f.setBold(True); it.setFont(f)
    it.setTextAlignment(Qt.AlignCenter)
    return it


def mk_table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setAlternatingRowColors(True)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setStretchLastSection(True)
    return t


class Loader(QThread):
    done = pyqtSignal(object, str, str, str)

    def __init__(self, rng):
        super().__init__()
        self.rng = rng

    def run(self):
        try:
            ev = A.load_events(self.rng)
            self.done.emit(ev, A.run_helper("rules"), A.run_helper("status"), "")
        except Exception as ex:
            self.done.emit([], "", "", str(ex))


class Win(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Audit Monitor")
        self.resize(1380, 780)
        self.events, self.view = [], []

        tb = QToolBar(); tb.setMovable(False); self.addToolBar(tb)
        self.rng = QComboBox()
        for l, v in RANGES:
            self.rng.addItem(l, v)
        self.rng.setCurrentIndex(2)
        self.minsev = QComboBox()
        for s in (4, 3, 2, 1, 0):
            self.minsev.addItem(f"Gravità ≥ {A.SEV_NAMES[s]}", s)
        self.minsev.setCurrentIndex(3)
        self.search = QLineEdit(); self.search.setClearButtonEnabled(True); self.search.setMinimumWidth(340)
        self.search.setPlaceholderText("Filtra: utente, processo, percorso, chiave…")
        self.act_refresh = QAction("Aggiorna", self); self.act_refresh.triggered.connect(self.load)
        a_seen = QAction("Segna come letto", self); a_seen.triggered.connect(self.mark_seen)
        a_csv = QAction("Esporta CSV", self); a_csv.triggered.connect(self.export)
        for w in (self.rng, self.minsev, self.search):
            tb.addWidget(w)
        tb.addActions([self.act_refresh, a_seen, a_csv])

        tabs = QTabWidget(); self.setCentralWidget(tabs)
        # tab Eventi
        self.table = mk_table(["Gravità", "Ultimo", "Categoria", "Evento", "Utente", "Processo", "Dettaglio", "N"])
        self.detail = QPlainTextEdit(readOnly=True)
        self.detail.setFont(QFont("monospace", 9))
        sp = QSplitter(Qt.Vertical); sp.addWidget(self.table); sp.addWidget(self.detail); sp.setSizes([520, 220])
        tabs.addTab(sp, "Eventi")
        # tab Riepilogo
        w = QWidget(); lay = QVBoxLayout(w)
        self.badges = QLabel(); self.badges.setTextFormat(Qt.RichText)
        self.sumtab = mk_table(["Gravità", "Categoria", "Chiave / evento", "Aggregati", "Occorrenze", "Ultimo", "Utenti"])
        lay.addWidget(self.badges); lay.addWidget(self.sumtab)
        tabs.addTab(w, "Riepilogo")
        # tab Regole
        w = QWidget(); lay = QVBoxLayout(w)
        self.status = QLabel(); self.status.setTextFormat(Qt.RichText); self.status.setWordWrap(True)
        self.ruletab = mk_table(["Gravità", "Chiave", "Regole", "Occorrenze", "Significato"])
        lay.addWidget(self.status); lay.addWidget(self.ruletab)
        tabs.addTab(w, "Regole e stato")

        # tab Threat intel (letto da snapshot.json, world-readable)
        w = QWidget(); lay = QVBoxLayout(w)
        top = QHBoxLayout()
        self.threat_badges = QLabel(); self.threat_badges.setTextFormat(Qt.RichText)
        top.addWidget(self.threat_badges, 1)
        btn_refresh_threat = QPushButton("Aggiorna snapshot")
        btn_refresh_threat.clicked.connect(self.load_threat)
        top.addWidget(btn_refresh_threat)
        lay.addLayout(top)
        self.threat_status = QLabel(); self.threat_status.setTextFormat(Qt.RichText); self.threat_status.setWordWrap(True)
        lay.addWidget(self.threat_status)
        self.threat_table = mk_table(["Gravità", "Target", "IOC", "Conf", "Fonti",
                                      "Malware/tag", "Primo visto", "Ultimo visto", "N"])
        self.threat_detail = QPlainTextEdit(readOnly=True); self.threat_detail.setFont(QFont("monospace", 9))
        sp = QSplitter(Qt.Vertical); sp.addWidget(self.threat_table); sp.addWidget(self.threat_detail); sp.setSizes([480, 220])
        lay.addWidget(sp)
        self.threat_table.currentCellChanged.connect(lambda r, c, pr, pc: self.show_threat_detail(r))
        tabs.addTab(w, "Threat intel")
        self._threat = None
        # monitor del file snapshot: aggiorna in real-time senza polling
        self._threat_watcher = QFileSystemWatcher([SNAPSHOT_PATH]) if os.path.exists(SNAPSHOT_PATH) else None
        if self._threat_watcher:
            self._threat_watcher.fileChanged.connect(lambda _p: self.load_threat())

        self.search.textChanged.connect(self.refill)
        self.minsev.currentIndexChanged.connect(self.refill)
        self.rng.currentIndexChanged.connect(self.load)
        self.table.currentCellChanged.connect(lambda r, c, pr, pc: self.show_detail(r))
        self.load()
        self.load_threat()

    # ── caricamento ──
    def load(self):
        self.statusBar().showMessage("Caricamento…")
        self.act_refresh.setEnabled(False)
        self.t0 = time.time()
        self.loader = Loader(self.rng.currentData())
        self.loader.done.connect(self.on_loaded)
        self.loader.start()

    def on_loaded(self, ev, rules, status, err):
        self.act_refresh.setEnabled(True)
        if err:
            self.statusBar().showMessage("Errore")
            QMessageBox.warning(self, "Errore", err + "\n\nControlla che helper e sudoers siano installati (install-root.sh).")
            return
        self.events = ev
        self.refill(); self.build_summary(); self.build_rules(rules, status)
        self.statusBar().showMessage(f"{len(ev)} eventi aggregati — {time.time() - self.t0:.1f}s")

    # ── tab Eventi ──
    def refill(self):
        ms, q = self.minsev.currentData(), self.search.text().lower()
        self.view = [e for e in sorted(self.events, key=lambda e: -e["end"])
                     if e["sev"] >= ms and (not q or q in " ".join(str(e[k]) for k in
                        ("label", "cat", "key", "who", "proc", "detail")).lower())]
        t = self.table
        t.setSortingEnabled(False)
        t.setRowCount(len(self.view))
        for r, e in enumerate(self.view):
            s = sev_item(e["sev"]); s.setData(Qt.UserRole, r)
            cells = [s, NumItem(fmt(e["end"]), e["end"]), QTableWidgetItem(e["cat"]), QTableWidgetItem(e["label"]),
                     QTableWidgetItem(e["who"]), QTableWidgetItem(e["proc"]), QTableWidgetItem(e["detail"]),
                     NumItem(str(e["n"]), e["n"])]
            for c, it in enumerate(cells):
                t.setItem(r, c, it)
            if e["n"] > 1:
                cells[1].setToolTip(f"{fmt(e['ts'])} → {fmt(e['end'])}")
        for c in (0, 1, 2, 3, 4, 5, 7):
            t.resizeColumnToContents(c)
        t.setSortingEnabled(True)
        t.sortByColumn(1, Qt.DescendingOrder)

    def show_detail(self, row):
        it = self.table.item(row, 0)
        if not it:
            return
        e = self.view[it.data(Qt.UserRole)]
        when = fmt(e["ts"]) + (f" → {fmt(e['end'])}  (×{e['n']})" if e["n"] > 1 else "")
        head = (f"[{A.SEV_NAMES[e['sev']]}] {e['label']}\nQuando:    {when}\nUtente:    {e['who']}    "
                f"Processo: {e['proc']}    TTY: {e['tty']}\nDettaglio: {e['detail']}\n\n")
        if e["members"]:
            body = "── comandi ──\n" + "\n".join(f"{fmt(t)}  {d}" for t, d in e["members"])
        else:
            body = "── record grezzi (primo evento) ──\n" + "\n".join(e["raw"])
        self.detail.setPlainText(head + body)

    # ── tab Riepilogo ──
    def build_summary(self):
        rows = collections.Counter(e["sev"] for e in self.events)
        self.badges.setText("&nbsp;&nbsp;".join(
            f"<span style='color:{A.SEV_COLORS[s]};font-size:20px'>●</span> <b>{A.SEV_NAMES[s]}</b> {rows.get(s, 0)}"
            for s in (4, 3, 2, 1, 0)))
        agg = {}
        for e in self.events:
            a = agg.setdefault(e["key"] or e["label"], {"sev": 0, "cat": e["cat"], "ev": 0, "n": 0, "last": 0,
                                                        "who": collections.Counter()})
            a["sev"] = max(a["sev"], e["sev"]); a["ev"] += 1; a["n"] += e["n"]
            a["last"] = max(a["last"], e["end"]); a["who"][e["who"]] += e["n"]
        t = self.sumtab
        t.setSortingEnabled(False)
        t.setRowCount(len(agg))
        for r, (k, a) in enumerate(sorted(agg.items(), key=lambda kv: (-kv[1]["sev"], -kv[1]["n"]))):
            vals = [sev_item(a["sev"]), QTableWidgetItem(a["cat"]), QTableWidgetItem(k), NumItem(str(a["ev"]), a["ev"]),
                    NumItem(str(a["n"]), a["n"]), NumItem(fmt(a["last"]), a["last"]),
                    QTableWidgetItem(", ".join(f"{u}({c})" for u, c in a["who"].most_common(3)))]
            for c, it in enumerate(vals):
                t.setItem(r, c, it)
        t.resizeColumnsToContents(); t.setSortingEnabled(True)

    # ── tab Regole e stato ──
    def build_rules(self, rules, status):
        st = {}
        for l in status.splitlines():
            p = l.split()
            if len(p) == 2:
                st[p[0]] = p[1]
        msgs = []
        en = st.get("enabled", "?")
        if en == "0":
            msgs.append("<b style='color:#e74c3c'>AUDIT DISABILITATO</b>")
        elif en == "2":
            msgs.append("✔ configurazione <b>immutabile</b> (-e 2): le regole non sono modificabili fino al riavvio")
        else:
            msgs.append("regole attive ma <b>modificabili</b> (-e 1): a regole stabili valuta -e 2")
        lost = int(st.get("lost", 0) or 0)
        if lost:
            msgs.append(f"<b style='color:#e74c3c'>{lost} eventi persi</b> — aumenta il backlog o riduci il rumore")
        bl, lim = int(st.get("backlog", 0) or 0), int(st.get("backlog_limit", 1) or 1)
        if bl > 0.8 * lim:
            msgs.append(f"<b style='color:#e67e22'>backlog quasi pieno</b> ({bl}/{lim})")
        self.status.setText(" &nbsp;·&nbsp; ".join(msgs + [f"failure={st.get('failure', '?')}  backlog={bl}/{lim}"]))

        nrules = collections.Counter(k for l in rules.splitlines() for k in re.findall(r"-k\s+(\S+)", l))
        occ = collections.Counter()
        for e in self.events:
            occ[e["key"]] += e["n"]
        t = self.ruletab
        t.setSortingEnabled(False)
        keys = sorted(set(nrules) | {k for k in occ if k})
        t.setRowCount(len(keys))
        for r, k in enumerate(keys):
            sev, _, desc = A.KEYS.get(k, (1, "", "(chiave non riconosciuta)"))
            vals = [sev_item(sev), QTableWidgetItem(k), NumItem(str(nrules.get(k, 0)), nrules.get(k, 0)),
                    NumItem(str(occ.get(k, 0)), occ.get(k, 0)), QTableWidgetItem(desc)]
            for c, it in enumerate(vals):
                t.setItem(r, c, it)
        t.resizeColumnsToContents(); t.setSortingEnabled(True); t.sortByColumn(0, Qt.DescendingOrder)

    # ── tab Threat intel ──
    def load_threat(self):
        try:
            with open(SNAPSHOT_PATH, "r", encoding="utf-8") as f:
                self._threat = json.load(f)
            if self._threat.get("schema") != "auditd-applet.snapshot/1":
                raise ValueError(f"schema sconosciuto: {self._threat.get('schema')}")
        except FileNotFoundError:
            self._threat = None
            self.threat_badges.setText("<b>Threat intel</b> — snapshot assente in " + SNAPSHOT_PATH)
            self.threat_status.setText("Controlla che auditd-applet sia installato e che "
                                       "<code>audapp-matcher.timer</code> sia attivo.")
            self.threat_table.setRowCount(0); self.threat_detail.clear()
            return
        except Exception as e:
            self._threat = None
            self.threat_badges.setText(f"<b>Threat intel</b> — errore lettura snapshot: {e}")
            self.threat_table.setRowCount(0); self.threat_detail.clear()
            return
        # il watcher si "stacca" dopo il rename atomico del matcher: re-attach ad ogni load
        if self._threat_watcher and SNAPSHOT_PATH not in self._threat_watcher.files():
            self._threat_watcher.addPath(SNAPSHOT_PATH)
        self._render_threat()

    def _render_threat(self):
        t = self._threat or {}
        c = t.get("counts") or {}
        health = t.get("health", "ok")
        badges = "&nbsp;&nbsp;".join(
            f"<span style='color:{THREAT_COLORS[s]};font-size:20px'>●</span> <b>{s}</b> {c.get(s, 0)}"
            for s in ("alta", "media", "bassa"))
        hflag = " &nbsp;·&nbsp; <span style='color:#e67e22'><b>⚠ DEGRADED</b></span>" if health != "ok" else ""
        self.threat_badges.setText(badges + hflag)
        sync = _fmt_ago(t.get("last_ioc_sync"))
        run = _fmt_ago(t.get("last_match_run"))
        self.threat_status.setText(
            f"IOC sync: <b>{sync}</b>  &nbsp;·&nbsp;  matcher: <b>{run}</b>  &nbsp;·&nbsp;  "
            f"alert nuovi urgenti (ultimi 5 min): <b>{t.get('new_urgent', 0)}</b>")
        alerts = t.get("alerts", [])
        self._threat_view = alerts
        table = self.threat_table
        table.setSortingEnabled(False)
        table.setRowCount(len(alerts))
        for r, a in enumerate(alerts):
            sev = a.get("severity", "bassa")
            rank = THREAT_SEV_RANK.get(sev, 0)
            ioc = a.get("ioc") or {}
            tgt = a.get("target") or {}
            tgt_kind_sym = {"dst_ip": "→", "src_ip": "←", "domain": "@", "sha256": "#"}.get(tgt.get("kind"), "·")
            tgt_text = f"{tgt_kind_sym} {tgt.get('value')}" if tgt.get("value") else "—"

            sev_cell = NumItem(sev, rank)
            sev_cell.setBackground(QBrush(QColor(THREAT_COLORS[sev])))
            sev_cell.setForeground(QBrush(QColor(THREAT_TXT[sev])))
            f = sev_cell.font(); f.setBold(True); sev_cell.setFont(f)
            sev_cell.setTextAlignment(Qt.AlignCenter)
            sev_cell.setData(Qt.UserRole, r)                    # index su _threat_view

            ioc_text = f"{ioc.get('type', '?')}  {ioc.get('value', '?')}"
            malw = ioc.get("malware") or ""
            cells = [
                sev_cell,
                QTableWidgetItem(tgt_text),
                QTableWidgetItem(ioc_text),
                NumItem(str(ioc.get("confidence", "?")), ioc.get("confidence") or 0),
                NumItem(str(ioc.get("sources", "?")), ioc.get("sources") or 0),
                QTableWidgetItem(malw),
                NumItem(fmt(a.get("first_seen") or 0), a.get("first_seen") or 0),
                NumItem(fmt(a.get("last_seen") or 0), a.get("last_seen") or 0),
                NumItem(str(a.get("count", 1)), a.get("count", 1)),
            ]
            for col, it in enumerate(cells):
                table.setItem(r, col, it)
        for col in range(table.columnCount() - 1):
            table.resizeColumnToContents(col)
        table.setSortingEnabled(True)
        table.sortByColumn(0, Qt.DescendingOrder)   # gravità alta in cima
        # auto-mostra il primo
        if alerts:
            self.show_threat_detail(0)

    def show_threat_detail(self, row):
        it = self.threat_table.item(row, 0)
        if not it or not self._threat:
            return
        idx = it.data(Qt.UserRole)
        if idx is None or idx >= len(self._threat_view):
            return
        a = self._threat_view[idx]
        ioc = a.get("ioc") or {}
        tgt = a.get("target") or {}
        lines = [
            f"[{a.get('severity','?').upper()}] alert id {a.get('id')}  (count {a.get('count',1)})",
            f"Primo visto: {fmt(a.get('first_seen') or 0, True)}",
            f"Ultimo visto: {fmt(a.get('last_seen') or 0, True)}",
            "",
            "── IOC ──",
            f"  tipo         : {ioc.get('type')}",
            f"  valore       : {ioc.get('value')}",
            f"  classe       : {ioc.get('class')}",
            f"  confidence   : {ioc.get('confidence')}",
            f"  fonti        : {ioc.get('sources')}  (1 = una sola sorgente abuse.ch)",
            f"  malware/tag  : {ioc.get('malware') or '—'}",
            "",
            "── Target ──",
            f"  kind         : {tgt.get('kind') or '—'}  (dst_ip | src_ip | domain | sha256)",
            f"  valore       : {tgt.get('value') or '—'}",
            "",
            "── Indagine suggerita ──",
        ]
        if tgt.get("kind") in ("dst_ip", "src_ip"):
            lines += [
                f"  whois {tgt['value']}",
                f"  getent hosts {tgt['value']}",
                f"  curl -sS -H 'Auth-Key: <key>' -d 'host={tgt['value']}' "
                "https://urlhaus-api.abuse.ch/v1/host/ | python3 -m json.tool",
            ]
        elif tgt.get("kind") == "domain":
            lines += [
                f"  dig {tgt['value']}",
                f"  curl -sS -H 'Auth-Key: <key>' -d 'host={tgt['value']}' "
                "https://urlhaus-api.abuse.ch/v1/host/ | python3 -m json.tool",
            ]
        elif tgt.get("kind") == "sha256":
            lines += [
                f"  curl -sS -H 'Auth-Key: <key>' -d 'hash={tgt['value']}' "
                "https://mb-api.abuse.ch/api/v1/ | python3 -m json.tool",
            ]
        lines += [
            "",
            "Allowlist (silenzia questo IOC):",
            f"  echo '{ (tgt.get('kind') or 'ip').replace('dst_ip','ip').replace('src_ip','ip') } "
            f"{tgt.get('value') or ioc.get('value')}' | sudo tee -a /etc/auditd-applet/allowlist.conf",
        ]
        self.threat_detail.setPlainText("\n".join(lines))

    # ── azioni ──
    def mark_seen(self):
        A.mark_seen()
        self.statusBar().showMessage("Eventi segnati come letti (il badge dell'applet si azzera al prossimo refresh)")

    def export(self):
        p, _ = QFileDialog.getSaveFileName(self, "Esporta CSV", "audit-eventi.csv", "CSV (*.csv)")
        if not p:
            return
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["inizio", "fine", "gravita", "categoria", "evento", "utente", "processo", "dettaglio", "occorrenze"])
            for e in self.view:
                w.writerow([fmt(e["ts"], True), fmt(e["end"], True), A.SEV_NAMES[e["sev"]], e["cat"], e["label"],
                            e["who"], e["proc"], e["detail"], e["n"]])


if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = Win(); w.show()
    sys.exit(app.exec_())
