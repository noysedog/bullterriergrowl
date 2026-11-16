const Applet = imports.ui.applet;
const PopupMenu = imports.ui.popupMenu;
const GLib = imports.gi.GLib;
const Gio = imports.gi.Gio;
const Util = imports.misc.util;
const St = imports.gi.St;

const DIR = GLib.get_home_dir() + "/.local/share/audit-monitor";
const REFRESH_SECS = 300;      // ogni refresh invoca sudo -> genera pochi eventi audit: non scendere troppo
const RANGE = "today";         // recent | this-hour | today | yesterday | this-week | boot
const COLORS = { CRITICO: "#e74c3c", ALTO: "#e67e22", MEDIO: "#d4ac0d", BASSO: "#3498db", INFO: "#7f8c8d" };

class AuditApplet extends Applet.TextIconApplet {
    constructor(metadata, orientation, panelHeight, instanceId) {
        super(orientation, panelHeight, instanceId);
        this.set_applet_icon_symbolic_name("security-high-symbolic");
        this.set_applet_tooltip("Audit Monitor");
        this.menuManager = new PopupMenu.PopupMenuManager(this);
        this.menu = new Applet.AppletPopupMenu(this, orientation);
        this.menuManager.addMenu(this.menu);
        this._render({ error: "Caricamento…" });
        this._refresh();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, REFRESH_SECS, () => {
            this._refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    on_applet_clicked() { this.menu.toggle(); }

    on_applet_removed_from_panel() {
        if (this._timer) GLib.source_remove(this._timer);
    }

    _refresh() {
        try {
            const proc = new Gio.Subprocess({
                argv: ["python3", DIR + "/auditlib.py", "summary", RANGE],
                flags: Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
            });
            proc.init(null);
            proc.communicate_utf8_async(null, null, (p, res) => {
                try {
                    const [, out] = p.communicate_utf8_finish(res);
                    this._render(JSON.parse(out));
                } catch (e) { this._render({ error: String(e) }); }
            });
        } catch (e) { this._render({ error: String(e) }); }
    }

    _item(markup, reactive = false) {
        const it = new PopupMenu.PopupMenuItem("", { reactive: reactive });
        it.label.clutter_text.set_markup(markup);
        return it;
    }

    // riga con pallino colorato per gravità (stile inline sul pallino: il tema non lo sbiadisce)
    _row(sev, markup) {
        const it = new PopupMenu.PopupBaseMenuItem();
        const dot = new St.Label({ text: "●" });
        dot.set_style(`color: ${COLORS[sev] || COLORS.INFO}; font-size: 15px; padding-right: 8px;`);
        const lbl = new St.Label();
        lbl.clutter_text.set_markup(markup);
        it.addActor(dot);
        it.addActor(lbl);
        it.connect("activate", () => Util.spawn(["python3", DIR + "/audit-dashboard.py"]));
        return it;
    }

    _render(d) {
        this.menu.removeAll();
        if (d.error) {
            this.set_applet_icon_symbolic_name("dialog-warning-symbolic");
            this.set_applet_label("");
            this.set_applet_tooltip("Audit Monitor: errore");
            this.menu.addMenuItem(this._item("<b>Errore</b>"));
            this.menu.addMenuItem(this._item(GLib.markup_escape_text(d.error.substring(0, 160), -1)));
        } else {
            const c = d.counts || {};
            const urgent = d.new_urgent || 0;
            this.set_applet_icon_symbolic_name(c.CRITICO ? "security-low-symbolic"
                : (c.ALTO ? "security-medium-symbolic" : "security-high-symbolic"));
            this.set_applet_label(urgent > 0 ? String(urgent) : "");
            this.set_applet_tooltip(`Audit Monitor — ${urgent} nuovi eventi ALTO/CRITICO`);
            this.menu.addMenuItem(this._item(`<b>Audit — ${d.range}</b>`));
            for (const s of ["CRITICO", "ALTO", "MEDIO", "BASSO"]) {
                this.menu.addMenuItem(this._row(s, `${s}   <b>${c[s] || 0}</b>`));
            }
            if ((d.top || []).length) {
                this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
                for (const e of d.top) {
                    const hh = new Date(e.ts * 1000).toTimeString().substring(0, 5);
                    const n = e.n > 1 ? ` ×${e.n}` : "";
                    const txt = GLib.markup_escape_text(`${hh}  ${e.label}${n} — ${e.who}`, -1);
                    this.menu.addMenuItem(this._row(e.sev, txt));
                }
            }
        }
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const dash = new PopupMenu.PopupMenuItem("Apri dashboard…");
        dash.connect("activate", () => Util.spawn(["python3", DIR + "/audit-dashboard.py"]));
        this.menu.addMenuItem(dash);
        const ref = new PopupMenu.PopupMenuItem("Aggiorna ora");
        ref.connect("activate", () => this._refresh());
        this.menu.addMenuItem(ref);
    }
}

function main(metadata, orientation, panelHeight, instanceId) {
    return new AuditApplet(metadata, orientation, panelHeight, instanceId);
}
