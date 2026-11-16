#!/usr/bin/env python3
"""auditlib — parsing, classificazione e aggregazione degli eventi auditd (solo libreria standard)."""
import collections, json, os, pwd, re, subprocess, sys, time

HELPER = ["sudo", "-n", "/usr/local/libexec/audit-viewer-helper"]
SEEN_FILE = os.path.expanduser("~/.local/state/audit-monitor/seen")
SEV_NAMES = ["INFO", "BASSO", "MEDIO", "ALTO", "CRITICO"]
SEV_COLORS = ["#7f8c8d", "#3498db", "#d4ac0d", "#e67e22", "#e74c3c"]

# chiave audit (-k) -> (gravità 0-4, categoria, descrizione)
KEYS = {
    "auditlog": (4, "Audit", "Manomissione dei log audit"),
    "auditconfig": (4, "Audit", "Modifica configurazione audit"),
    "audittools": (3, "Audit", "Esecuzione tool audit"),
    "modules": (4, "Kernel", "Modulo kernel caricato/rimosso"),
    "KEXEC": (4, "Kernel", "kexec: sostituzione del kernel"),
    "modprobe": (3, "Kernel", "Modifica config modprobe"),
    "sysctl": (3, "Kernel", "Modifica sysctl"),
    "boot": (4, "Boot", "Modifica GRUB"),
    "libpath": (4, "Persistenza", "Modifica percorsi librerie (ld.so)"),
    "code_injection": (4, "Injection", "ptrace: scrittura codice (POKETEXT)"),
    "data_injection": (4, "Injection", "ptrace: scrittura dati (POKEDATA)"),
    "register_injection": (4, "Injection", "ptrace: scrittura registri (SETREGS)"),
    "etcpasswd": (4, "Identità", "Modifica passwd/shadow"),
    "etcgroup": (3, "Identità", "Modifica group/gshadow"),
    "opasswd": (3, "Identità", "Modifica opasswd"),
    "actions": (4, "Privilegi", "Modifica sudoers"),
    "passwd_modification": (3, "Identità", "Esecuzione passwd"),
    "user_modification": (3, "Identità", "Gestione utenti"),
    "group_modification": (3, "Identità", "Gestione gruppi"),
    "priv_esc": (2, "Privilegi", "sudo / su"),
    "pam": (4, "Autenticazione", "Modifica PAM / security"),
    "login": (2, "Accessi", "Modifica login.defs / faillog"),
    "session": (2, "Accessi", "Modifica wtmp / btmp"),
    "sshd": (4, "SSH", "Modifica sshd_config"),
    "ssh_keys": (4, "SSH", "Modifica ~/.ssh"),
    "persistence": (3, "Persistenza", "Autostart / systemd utente"),
    "shell_init": (3, "Persistenza", "Modifica init della shell"),
    "systemd": (3, "Persistenza", "Modifica /etc/systemd"),
    "init": (3, "Persistenza", "Modifica /etc/init.d"),
    "cron": (3, "Persistenza", "Modifica cron"),
    "mac_policy": (3, "Difese", "Modifica AppArmor"),
    "firewall": (3, "Difese", "Modifica firewall"),
    "docker": (2, "Difese", "Modifica config Docker"),
    "network_modifications": (2, "Rete", "Modifica hostname / hosts"),
    "network": (2, "Rete", "Modifica /etc/network"),
    "time": (2, "Sistema", "Modifica orologio di sistema"),
    "localtime": (1, "Sistema", "Modifica timezone"),
    "mount": (2, "Sistema", "mount / umount"),
    "swap": (1, "Sistema", "swapon / swapoff"),
    "specialfiles": (2, "Sistema", "Creazione file speciali (mknod)"),
    "etcissue": (1, "Sistema", "Modifica issue"),
    "software_mgmt": (1, "Software", "Gestione pacchetti"),
    "unauthedfileaccess": (3, "Accessi", "Accesso negato a file sensibile"),
    "power_abuse": (2, "Privilegi", "Root opera su file di altri in /home"),
    "root_cmd": (0, "Esecuzione", "Comando eseguito come root"),
}

# record senza chiave audit ma rilevanti
NONSYS = {
    "ADD_USER": (3, "Identità", "Utente creato"), "DEL_USER": (3, "Identità", "Utente eliminato"),
    "ADD_GROUP": (3, "Identità", "Gruppo creato"), "DEL_GROUP": (3, "Identità", "Gruppo eliminato"),
    "USER_CHAUTHTOK": (3, "Identità", "Cambio password"), "CHGRP_ID": (3, "Identità", "Cambio GID"),
    "CHUSER_ID": (3, "Identità", "Cambio UID"),
    "CONFIG_CHANGE": (4, "Audit", "Configurazione audit modificata"),
    "DAEMON_ABORT": (4, "Audit", "auditd terminato in modo anomalo"),
    "DAEMON_END": (4, "Audit", "auditd arrestato"),
    "USER_LOGIN": (2, "Accessi", "Login"),
    "AVC": (2, "Difese", "AppArmor: accesso negato"),
}
UNITS = re.compile(r"^(auditd|ssh|sshd|ufw|nftables|apparmor|docker|cron|rsyslog|systemd-journald)(\.service)?$")

SUS_BIN = {"useradd", "usermod", "userdel", "groupadd", "groupmod", "passwd", "chpasswd", "insmod", "rmmod",
           "modprobe", "chattr", "setcap", "mkfifo", "nc", "ncat", "netcat", "socat", "visudo", "crontab", "ssh-keygen"}
SUS_RE = re.compile(r"/dev/tcp/|bash\s+-i\b|chmod\s+\S*(\+s|[2467][0-7]{3})\b|python3?\s+-c\b|perl\s+-e\b|"
                    r"base64\s+(-d|--decode)|(curl|wget)[^|]*\|\s*(ba)?sh")
SELF = re.compile(r"audit-viewer-helper|\b(ausearch|auditctl|aureport)\b")   # rumore generato dal viewer stesso
LOOSE = {"power_abuse"}

HDR = re.compile(r"^type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$")
TOK = re.compile(r"""([A-Za-z_][\w-]*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S+)""")


# ───────────────────────── parsing ─────────────────────────
def _kv(s):
    out = {}
    for k, v in TOK.findall(s):
        out.setdefault(k, v)
    return out


def fields(rest):
    d = {}
    m = re.search(r"msg='([^']*)'", rest)          # record USER_*: campi annidati
    if m:
        d.update(_kv(m.group(1)))
        rest = rest[:m.start()] + " " + rest[m.end():]
    for k, v in _kv(rest).items():
        d.setdefault(k, v)
    return d


def S(d, k, default=""):
    v = d.get(k)
    return default if v is None else (v[1:-1] if v[:1] in "\"'" else v)


def H(d, k, default=""):
    """Valore testuale; se non quotato e in esadecimale (encoding di auditd) lo decodifica."""
    v = d.get(k)
    if v is None:
        return default
    if v[:1] == '"':
        return v[1:-1]
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ").strip()
        except ValueError:
            pass
    return v


def parse(lines):
    evs = {}
    for ln in lines:
        m = HDR.match(ln.strip())
        if not m:
            continue
        typ, sec, ms, ser, rest = m.groups()
        e = evs.setdefault((sec, ms, ser), {"ts": float(f"{sec}.{ms}"), "recs": {}, "raw": []})
        e["recs"].setdefault(typ, []).append(fields(rest))
        e["raw"].append(ln.strip())
    return list(evs.values())


_names = {}


def _un(v):
    if v in (None, "", "4294967295", "-1"):
        return "unset"
    if v not in _names:
        try:
            _names[v] = pwd.getpwuid(int(v)).pw_name
        except (KeyError, ValueError):
            _names[v] = str(v)
    return _names[v]


def _who(sc):
    a = S(sc, "AUID") or _un(sc.get("auid"))
    u = S(sc, "UID") or _un(sc.get("uid"))
    if a in ("unset", ""):
        return u or "sistema"
    return a if a == u else f"{a}→{u}"


# ───────────────────── classificazione ─────────────────────
def _mk(ts, sev, cat, label, key="", who="", proc="", detail="", tty="", ses="", raw=None):
    return {"ts": ts, "end": ts, "sev": sev, "cat": cat, "label": label, "key": key, "who": who, "proc": proc,
            "detail": detail, "tty": tty, "ses": ses, "n": 1, "raw": raw or [], "members": None, "burst": False}


def classify(e):
    r, ts, raw = e["recs"], e["ts"], e["raw"]
    sc = r["SYSCALL"][0] if "SYSCALL" in r else None
    if sc:
        keys = [k for k in S(sc, "key").split("\x1d") if k and k != "(null)"]
        if keys:
            key = max(keys, key=lambda k: KEYS.get(k, (1,))[0])
            sev, cat, label = KEYS.get(key, (1, "Altro", key))
            ok = S(sc, "success") == "yes"
            cmd = ""
            if "EXECVE" in r:
                ex = r["EXECVE"][0]
                cmd = " ".join(H(ex, f"a{i}") for i in range(int(S(ex, "argc", "0") or 0)))
            paths = list(dict.fromkeys(H(p, "name") for p in r.get("PATH", []) if H(p, "name")))
            exe, tty, proc = H(sc, "exe"), S(sc, "tty"), H(sc, "comm")
            sysname = S(sc, "SYSCALL") or f"syscall {S(sc, 'syscall')}"
            detail = cmd or f"{sysname} {', '.join(paths)}".strip()
            if key == "root_cmd" and not ok:           # ricerche PATH fallite (ENOENT): rumore
                return None
            if key in ("root_cmd", "priv_esc", "audittools") and tty in ("(none)", "") and SELF.search(detail):
                return None
            if key == "priv_esc":
                if re.search(r"(^|\s)(-s|-i|--login|--shell)(\s|$)", cmd) or exe.endswith("/su"):
                    sev, label = 3, "Shell root aperta (sudo -s / su)"
                else:
                    label = "Comando eseguito via sudo"
            elif key == "unauthedfileaccess" and any("/audit" in p for p in paths):
                label = "Accesso negato alla configurazione audit"
            elif key == "root_cmd" and (os.path.basename(exe) in SUS_BIN or SUS_RE.search(cmd)):
                sev, label = 3, "Comando root da verificare"
            if not ok and key != "unauthedfileaccess":
                label += " (fallito)"
            it = _mk(ts, sev, cat, label, key, _who(sc), proc, detail, tty, S(sc, "ses"), raw)
            it["burst"] = key == "root_cmd" and sev == 0
            return it
    for typ, recs in r.items():
        d = recs[0]
        res, exe = S(d, "res"), H(d, "exe")
        proc = os.path.basename(exe)
        if typ == "USER_AUTH" and res != "success":
            return _mk(ts, 3, "Autenticazione", "Autenticazione fallita", who=H(d, "acct"), proc=proc, raw=raw,
                       detail=f"{exe} tty={S(d, 'terminal')} addr={S(d, 'addr')}")
        if typ in NONSYS or typ.startswith("ANOM_"):
            sev, cat, label = NONSYS.get(typ, (3, "Anomalia", f"Anomalia {typ[5:]}"))
            if typ == "USER_LOGIN":
                sev = 2 if res == "success" else 3
            det = " ".join(f"{k}={S(d, k)}" for k in ("op", "acct", "id", "key", "res") if d.get(k))
            return _mk(ts, sev, cat, label, who=S(d, "AUID") or H(d, "acct"), proc=proc, detail=det, raw=raw)
        if typ in ("SERVICE_START", "SERVICE_STOP") and UNITS.match(S(d, "unit")):
            unit = S(d, "unit")
            sev = 4 if unit.startswith("auditd") and typ == "SERVICE_STOP" else 2
            return _mk(ts, sev, "Servizi", f"Servizio {unit} {'avviato' if typ == 'SERVICE_START' else 'fermato'}",
                       who="sistema", proc="systemd", detail=f"unit={unit} res={res}", raw=raw)
    return None


def collapse(items):
    """Unisce ripetizioni identiche e raggruppa le raffiche di comandi root."""
    out, last, bursts = [], {}, {}
    for it in sorted(items, key=lambda x: x["ts"]):
        if it["burst"]:
            sig = (it["who"], it["ses"], it["tty"])
            b = bursts.get(sig)
            if b and it["ts"] - b["end"] <= 5:
                b["end"] = it["ts"]; b["n"] += 1; b["procs"][it["proc"]] += 1
                b["members"].append((it["ts"], it["detail"]))
                continue
            it["procs"] = collections.Counter([it["proc"]])
            it["members"] = [(it["ts"], it["detail"])]
            bursts[sig] = it
            out.append(it)
            continue
        sig = (it["key"], it["who"], it["proc"], it["label"], "" if it["key"] in LOOSE else it["detail"])
        p = last.get(sig)
        if p and it["ts"] - p["end"] <= 60:
            p["end"] = it["ts"]; p["n"] += 1
            continue
        last[sig] = it
        out.append(it)
    for b in out:
        if b["burst"]:
            b["sev"] = 0 if b["n"] > 3 else 1
            if b["n"] > 1:
                b["label"] = f"{b['n']} comandi eseguiti come root"
                b["detail"] = "  ".join(f"{p}×{c}" for p, c in b["procs"].most_common(6))
                b["proc"] = "(vari)"
    return out


# ───────────────────────── I/O ─────────────────────────
def run_helper(*args, timeout=180):
    p = subprocess.run(HELPER + list(args), capture_output=True, text=True, errors="replace", timeout=timeout)
    if p.returncode:
        raise RuntimeError((p.stderr or "").strip() or f"helper: codice {p.returncode}")
    return p.stdout


def load_events(rng="today"):
    lines = run_helper("events", rng).splitlines()
    return collapse([c for c in (classify(e) for e in parse(lines)) if c])


def seen_ts():
    try:
        return float(open(SEEN_FILE).read())
    except (OSError, ValueError):
        return 0.0


def mark_seen():
    os.makedirs(os.path.dirname(SEEN_FILE), exist_ok=True)
    with open(SEEN_FILE, "w") as f:
        f.write(str(time.time()))


def summary(rng="today"):
    ev = load_events(rng)
    seen = seen_ts()
    top = sorted((e for e in ev if e["sev"] >= 3), key=lambda e: -e["end"])[:6]
    return {"range": rng,
            "counts": dict(collections.Counter(SEV_NAMES[e["sev"]] for e in ev)),
            "new_urgent": sum(1 for e in ev if e["sev"] >= 3 and e["end"] > seen),
            "top": [{"ts": e["end"], "sev": SEV_NAMES[e["sev"]], "label": e["label"], "who": e["who"],
                     "detail": e["detail"][:90], "n": e["n"]} for e in top]}


if __name__ == "__main__":
    try:
        print(json.dumps(summary(sys.argv[2] if len(sys.argv) > 2 else "today")))
    except Exception as ex:
        print(json.dumps({"error": str(ex)}))
