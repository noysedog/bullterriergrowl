// auditd-monitor@parrot — applet Cinnamon
// v2.0.0 (M5): aggiunta sezione Threat intel letta da snapshot.json tramite Gio.FileMonitor.
// Parte audit invariata: sudo polling ogni REFRESH_SECS per compatibilità con la dashboard.
const Applet = imports.ui.applet;
const PopupMenu = imports.ui.popupMenu;
const GLib = imports.gi.GLib;
const Gio = imports.gi.Gio;
const Util = imports.misc.util;
const St = imports.gi.St;

const DIR = GLib.get_home_dir() + "/.local/share/audit-monitor";
const REFRESH_SECS = 300;      // polling audit via helper sudo: non scendere troppo
const RANGE = "today";
const SNAPSHOT = "/run/auditd-applet/snapshot.json";

// colori per audit (CRITICO/ALTO/MEDIO/BASSO/INFO) + per threat intel (alta/media/bassa)
const COLORS_AUDIT = { CRITICO: "#e74c3c", ALTO: "#e67e22", MEDIO: "#d4ac0d", BASSO: "#3498db", INFO: "#7f8c8d" };
const COLORS_THREAT = { alta: "#e74c3c", media: "#e67e22", bassa: "#3498db" };

function _escape(s) {
    return GLib.markup_escape_text(String(s == null ? "" : s), -1);
}

function _ago(epoch) {
    if (!epoch) return "mai";
    const s = Math.max(0, Math.round(Date.now() / 1000 - epoch));
    if (s < 60) return s + " s fa";
    if (s < 3600) return Math.round(s / 60) + " min fa";
    if (s < 86400) return Math.round(s / 3600) + " h fa";
    return Math.round(s / 86400) + " gg fa";
}

class AuditApplet extends Applet.TextIconApplet {
    constructor(metadata, orientation, panelHeight, instanceId) {
        super(orientation, panelHeight, instanceId);
        this.set_applet_icon_symbolic_name("security-high-symbolic");
        this.set_applet_tooltip("Audit + Threat Intel");
        this.menuManager = new PopupMenu.PopupMenuManager(this);
        this.menu = new Applet.AppletPopupMenu(this, orientation);
        this.menuManager.addMenu(this.menu);

        this._audit = { error: "Caricamento audit…" };
        this._threat = null;         // null = snapshot assente / non ancora letto

        // audit: polling via sudo (invariato)
        this._refreshAudit();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, REFRESH_SECS, () => {
            this._refreshAudit();
            return GLib.SOURCE_CONTINUE;
        });

        // threat: lettura immediata + Gio.FileMonitor (no polling)
        this._loadSnapshot();
        try {
            const f = Gio.File.new_for_path(SNAPSHOT);
            this._mon = f.monitor_file(Gio.FileMonitorFlags.NONE, null);
            this._monId = this._mon.connect("changed", (_m, _f, _o, event) => {
                // interessano i change e il creato (dopo os.replace), non il delete
                if (event === Gio.FileMonitorEvent.CHANGED
                    || event === Gio.FileMonitorEvent.CHANGES_DONE_HINT
                    || event === Gio.FileMonitorEvent.CREATED
                    || event === Gio.FileMonitorEvent.RENAMED) {
                    this._loadSnapshot();
                }
            });
        } catch (e) {
            global.logError("audit-applet: FileMonitor non attivato: " + e);
        }

        // fallback: anche se il monitor fallisse, ri-leggi lo snapshot ogni 30s come degraded path
        this._snapTimer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 30, () => {
            this._loadSnapshot();
            return GLib.SOURCE_CONTINUE;
        });
    }

    on_applet_clicked() { this.menu.toggle(); }

    on_applet_removed_from_panel() {
        if (this._timer) GLib.source_remove(this._timer);
        if (this._snapTimer) GLib.source_remove(this._snapTimer);
        if (this._mon && this._monId) {
            try { this._mon.disconnect(this._monId); } catch (e) { }
            try { this._mon.cancel(); } catch (e) { }
        }
    }

    // ───────────── audit (invariato) ─────────────
    _refreshAudit() {
        try {
            const proc = new Gio.Subprocess({
                argv: ["python3", DIR + "/auditlib.py", "summary", RANGE],
                flags: Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
            });
            proc.init(null);
            proc.communicate_utf8_async(null, null, (p, res) => {
                try {
                    const [, out] = p.communicate_utf8_finish(res);
                    this._audit = JSON.parse(out);
                } catch (e) {
                    this._audit = { error: String(e) };
                }
                this._render();
            });
        } catch (e) {
            this._audit = { error: String(e) };
            this._render();
        }
    }

    // ───────────── threat intel ─────────────
    _loadSnapshot() {
        try {
            const f = Gio.File.new_for_path(SNAPSHOT);
            const [ok, contents] = f.load_contents(null);
            if (!ok) throw new Error("load_contents false");
            // GJS: contents è Uint8Array → stringa
            const text = (typeof contents === "string") ? contents
                : new TextDecoder("utf-8").decode(contents);
            const s = JSON.parse(text);
            if (!s || s.schema !== "auditd-applet.snapshot/1") throw new Error("schema sconosciuto");
            this._threat = s;
        } catch (e) {
            // snapshot assente o parse fallito: mostriamo "non disponibile", non andiamo in errore
            this._threat = { _missing: true, _err: String(e) };
        }
        this._render();
    }

    // ───────────── rendering ─────────────
    _item(markup, reactive = false) {
        const it = new PopupMenu.PopupMenuItem("", { reactive: reactive });
        it.label.clutter_text.set_markup(markup);
        return it;
    }

    _row(color, markup, onClick) {
        const it = new PopupMenu.PopupBaseMenuItem();
        const dot = new St.Label({ text: "●" });
        dot.set_style(`color: ${color || COLORS_AUDIT.INFO}; font-size: 15px; padding-right: 8px;`);
        const lbl = new St.Label();
        lbl.clutter_text.set_markup(markup);
        it.addActor(dot);
        it.addActor(lbl);
        if (onClick) it.connect("activate", onClick);
        return it;
    }

    _iconAndBadge() {
        // priorità: threat alta → CRITICO audit → threat media → ALTO audit → MEDIO → ok
        const d = this._audit || {};
        const t = this._threat || {};
        const auditC = (d.counts || {});
        const threatC = (t.counts || {});
        const degraded = t._missing || t.health === "degraded";

        let icon = "security-high-symbolic";
        if (threatC.alta > 0 || auditC.CRITICO > 0) icon = "security-low-symbolic";
        else if (threatC.media > 0 || auditC.ALTO > 0) icon = "security-medium-symbolic";
        else if (degraded) icon = "dialog-warning-symbolic";

        const urgentAudit = d.new_urgent || 0;
        const urgentThreat = t.new_urgent || 0;
        const totUrgent = urgentAudit + urgentThreat;
        this.set_applet_icon_symbolic_name(icon);
        this.set_applet_label(totUrgent > 0 ? String(totUrgent) : "");

        let tip = `Audit: ${urgentAudit} nuovi ALTO/CRITICO`;
        tip += `  ·  Threat: ${threatC.alta || 0} alta, ${threatC.media || 0} media`;
        if (degraded) tip += "  ·  stato DEGRADED";
        this.set_applet_tooltip(tip);
    }

    _render() {
        this.menu.removeAll();
        this._iconAndBadge();

        // ── sezione Audit ──
        const d = this._audit || {};
        if (d.error) {
            this.menu.addMenuItem(this._item("<b>Audit — errore</b>"));
            this.menu.addMenuItem(this._item(_escape(d.error.substring(0, 180))));
        } else {
            const c = d.counts || {};
            this.menu.addMenuItem(this._item(`<b>Audit — ${_escape(d.range || "")}</b>`));
            for (const s of ["CRITICO", "ALTO", "MEDIO", "BASSO"]) {
                this.menu.addMenuItem(this._row(COLORS_AUDIT[s], `${s}   <b>${c[s] || 0}</b>`,
                    () => Util.spawn(["python3", DIR + "/audit-dashboard.py"])));
            }
            if ((d.top || []).length) {
                this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
                for (const e of d.top) {
                    const hh = new Date(e.ts * 1000).toTimeString().substring(0, 5);
                    const n = e.n > 1 ? ` ×${e.n}` : "";
                    const txt = _escape(`${hh}  ${e.label}${n} — ${e.who}`);
                    this.menu.addMenuItem(this._row(COLORS_AUDIT[e.sev], txt,
                        () => Util.spawn(["python3", DIR + "/audit-dashboard.py"])));
                }
            }
        }

        // ── separatore + sezione Threat intel ──
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const t = this._threat || {};
        if (t._missing) {
            this.menu.addMenuItem(this._item("<b>Threat intel</b>  —  <i>snapshot non disponibile</i>"));
            this.menu.addMenuItem(this._item(`<small>${_escape("verifica che auditd-applet sia installato (matcher + ioc-sync)")}</small>`));
        } else {
            const tc = t.counts || {};
            let head = "<b>Threat intel</b>";
            if (t.health === "degraded") head += " <span color='#e67e22'>⚠ degraded</span>";
            this.menu.addMenuItem(this._item(head));
            // conteggi per gravità
            this.menu.addMenuItem(this._row(COLORS_THREAT.alta,  `alta    <b>${tc.alta || 0}</b>`));
            this.menu.addMenuItem(this._row(COLORS_THREAT.media, `media   <b>${tc.media || 0}</b>`));
            this.menu.addMenuItem(this._row(COLORS_THREAT.bassa, `bassa   <b>${tc.bassa || 0}</b>`));
            // ultimi alert (max 5 nel popup per non invadere)
            const alerts = (t.alerts || []).slice(0, 5);
            if (alerts.length) {
                this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
                // intestazione tipo-tabella
                this.menu.addMenuItem(this._item(
                    "<small><b>IOC                     target                   conf · fonti · visto · ×</b></small>"));
                for (const a of alerts) {
                    const ioc = a.ioc || {};
                    const target = a.target || {};
                    const kindShort = { dst_ip: "→", src_ip: "←", domain: "@", sha256: "#" }[target.kind] || "·";
                    const tgt = target.value ? `${kindShort} ${target.value}` : "—";
                    const malw = ioc.malware ? ` <i>${_escape(ioc.malware)}</i>` : "";
                    const sources = ioc.sources || 1;
                    const conf = ioc.confidence != null ? ioc.confidence : "?";
                    const hh = _ago(a.last_seen);
                    // riga principale: IOC + target
                    const line = `<b>${_escape(ioc.type || "?")}</b> `
                               + `${_escape(ioc.value || "?")}  `
                               + `<small>${_escape(tgt)}</small>`;
                    this.menu.addMenuItem(this._row(COLORS_THREAT[a.severity] || COLORS_AUDIT.INFO, line));
                    // riga secondaria: metadata (conf, fonti, malware, when, count)
                    const meta = `<small>    conf <b>${_escape(conf)}</b>  ·  fonti <b>${_escape(sources)}</b>${malw}  ·  ${_escape(hh)}`
                               + (a.count > 1 ? `  ·  <b>×${a.count}</b>` : "") + "</small>";
                    this.menu.addMenuItem(this._item(meta));
                }
            }
            // stato di salute: last sync + last match
            this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
            const sync = t.last_ioc_sync ? _ago(t.last_ioc_sync) : "mai";
            const run  = t.last_match_run ? _ago(t.last_match_run) : "mai";
            this.menu.addMenuItem(this._item(
                `<small>IOC sync: ${_escape(sync)}  ·  matcher: ${_escape(run)}</small>`));
        }

        // ── azioni ──
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const dash = new PopupMenu.PopupMenuItem("Apri dashboard audit…");
        dash.connect("activate", () => Util.spawn(["python3", DIR + "/audit-dashboard.py"]));
        this.menu.addMenuItem(dash);
        const ref = new PopupMenu.PopupMenuItem("Aggiorna ora");
        ref.connect("activate", () => { this._refreshAudit(); this._loadSnapshot(); });
        this.menu.addMenuItem(ref);
    }
}

function main(metadata, orientation, panelHeight, instanceId) {
    return new AuditApplet(metadata, orientation, panelHeight, instanceId);
}
