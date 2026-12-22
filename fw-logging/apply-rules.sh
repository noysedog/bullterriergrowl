#!/bin/bash
# apply-rules.sh — costruisce (idempotente) le catene AUDAPP_* e gli ipset vuoti per IPv4 e IPv6.
#
# Chiamato in M1 come ExecStart dell'unità systemd audapp-firewall-log.service.
# Idempotenza: ogni regola viene aggiunta solo se `iptables -C` conferma che non c'è già.
# Non modifica mai le regole preesistenti: aggiunge solo i salti in testa a INPUT/OUTPUT verso catene proprie.
# Flag: --dry-run  stampa i comandi senza eseguirli.
#       --check    stampa lo stato (regole + ipset) e esce.

set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

CHAIN_BLOCK=AUDAPP_BLOCK
CHAIN_OUT=AUDAPP_OUT
CHAIN_IN=AUDAPP_IN
SET4=audapp_block4
SET6=audapp_block6
NFLOG_GROUP=31
PREFIX_OUT="AUDAPP:OUT "
PREFIX_IN="AUDAPP:IN "

DRY=0
MODE=apply
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --check)   MODE=check ;;
    -h|--help)
      sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done

run() {
  if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; return 0; fi
  "$@"
}

need_root() {
  if [ "$EUID" -ne 0 ] && [ "$DRY" -eq 0 ]; then
    echo "Serve root (sudo). Usa --dry-run per vedere i comandi senza eseguirli." >&2
    exit 1
  fi
}

# ────────── check mode ──────────
if [ "$MODE" = check ]; then
  echo "=== ipset ==="
  ipset list -n 2>/dev/null | grep -E "^${SET4}$|^${SET6}$" || echo "(nessuno)"
  for ipt in iptables ip6tables; do
    echo "=== $ipt ==="
    for c in "$CHAIN_BLOCK" "$CHAIN_OUT" "$CHAIN_IN"; do
      if $ipt -n -L "$c" >/dev/null 2>&1; then
        echo "catena $c presente:"
        $ipt -n -L "$c" --line-numbers | sed 's/^/  /'
      else
        echo "catena $c assente"
      fi
    done
    echo "salti in INPUT/OUTPUT (solo AUDAPP_*):"
    $ipt -n -L INPUT  --line-numbers | awk '/AUDAPP_/{print "  INPUT  " $0}'
    $ipt -n -L OUTPUT --line-numbers | awk '/AUDAPP_/{print "  OUTPUT " $0}'
  done
  exit 0
fi

need_root

# ────────── ipset vuoti (hash:ip con timeout) ──────────
ensure_set() {
  local name="$1" family="$2"
  if ! ipset list -n 2>/dev/null | grep -qx "$name"; then
    run ipset create "$name" hash:ip family "$family" timeout 0 maxelem 65536
  fi
}
ensure_set "$SET4" inet
ensure_set "$SET6" inet6

# ────────── costruzione catene idempotente ──────────
# Il motore è "ensure_rule": -C per verificare, -A o -I per aggiungere solo se manca.
ensure_chain() {
  local ipt="$1" chain="$2"
  if ! $ipt -n -L "$chain" >/dev/null 2>&1; then
    run $ipt -N "$chain"
  fi
}

# aggiunge in coda alla catena solo se la regola non esiste già
append_once() {
  local ipt="$1" chain="$2"; shift 2
  if ! $ipt -C "$chain" "$@" 2>/dev/null; then
    run $ipt -A "$chain" "$@"
  fi
}

# inserisce in testa alla catena *solo se* la regola non esiste già
# (non si può usare -I con -C diretto perché -C non controlla la posizione; l'importante è che ci sia una sola volta)
insert_once() {
  local ipt="$1" chain="$2"; shift 2
  if ! $ipt -C "$chain" "$@" 2>/dev/null; then
    run $ipt -I "$chain" 1 "$@"
  fi
}

build_v4() {
  local ipt=iptables set="$SET4"
  ensure_chain $ipt "$CHAIN_BLOCK"
  ensure_chain $ipt "$CHAIN_OUT"
  ensure_chain $ipt "$CHAIN_IN"

  # BLOCK: predisposto, oggi SOLO match sull'ipset (nessun -j DROP finché policy response.conf è off)
  # (in M4+ la policy inserirà qui una regola -m set --match-set audapp_block4 dst -j DROP)
  # Nulla da fare in BLOCK ora.

  # OUT: escludi lo, locali/multicast/broadcast, RFC1918, link-local; poi hashlimit 1/min per destinazione -> NFLOG
  append_once $ipt "$CHAIN_OUT" -o lo -j RETURN
  append_once $ipt "$CHAIN_OUT" -m addrtype --dst-type LOCAL,MULTICAST,BROADCAST -j RETURN
  append_once $ipt "$CHAIN_OUT" -d 10.0.0.0/8 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d 172.16.0.0/12 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d 192.168.0.0/16 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d 169.254.0.0/16 -j RETURN
  append_once $ipt "$CHAIN_OUT" \
    -m hashlimit --hashlimit-name audapp_out --hashlimit-mode dstip \
    --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
    -j NFLOG --nflog-group "$NFLOG_GROUP" --nflog-prefix "$PREFIX_OUT"

  # IN: specchio su source
  append_once $ipt "$CHAIN_IN" -i lo -j RETURN
  append_once $ipt "$CHAIN_IN" -s 10.0.0.0/8 -j RETURN
  append_once $ipt "$CHAIN_IN" -s 172.16.0.0/12 -j RETURN
  append_once $ipt "$CHAIN_IN" -s 192.168.0.0/16 -j RETURN
  append_once $ipt "$CHAIN_IN" -s 169.254.0.0/16 -j RETURN
  append_once $ipt "$CHAIN_IN" \
    -m hashlimit --hashlimit-name audapp_in --hashlimit-mode srcip \
    --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
    -j NFLOG --nflog-group "$NFLOG_GROUP" --nflog-prefix "$PREFIX_IN"

  # salti in testa a INPUT/OUTPUT
  # Ordine richiesto dalla spec: AUDAPP_BLOCK PRIMA di tutto (futuro drop), poi il logging solo su connessioni NEW.
  insert_once $ipt OUTPUT -m conntrack --ctstate NEW -j "$CHAIN_OUT"
  insert_once $ipt OUTPUT -j "$CHAIN_BLOCK"
  insert_once $ipt INPUT  -m conntrack --ctstate NEW -j "$CHAIN_IN"
  insert_once $ipt INPUT  -j "$CHAIN_BLOCK"
}

build_v6() {
  local ipt=ip6tables set="$SET6"
  ensure_chain $ipt "$CHAIN_BLOCK"
  ensure_chain $ipt "$CHAIN_OUT"
  ensure_chain $ipt "$CHAIN_IN"

  # OUT: escludi ::1, ULA fc00::/7, link-local fe80::/10, multicast ff00::/8
  append_once $ipt "$CHAIN_OUT" -o lo -j RETURN
  append_once $ipt "$CHAIN_OUT" -m addrtype --dst-type LOCAL,MULTICAST -j RETURN
  append_once $ipt "$CHAIN_OUT" -d ::1/128 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d fc00::/7 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d fe80::/10 -j RETURN
  append_once $ipt "$CHAIN_OUT" -d ff00::/8 -j RETURN
  append_once $ipt "$CHAIN_OUT" \
    -m hashlimit --hashlimit-name audapp6_out --hashlimit-mode dstip \
    --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
    -j NFLOG --nflog-group "$NFLOG_GROUP" --nflog-prefix "$PREFIX_OUT"

  append_once $ipt "$CHAIN_IN" -i lo -j RETURN
  append_once $ipt "$CHAIN_IN" -s ::1/128 -j RETURN
  append_once $ipt "$CHAIN_IN" -s fc00::/7 -j RETURN
  append_once $ipt "$CHAIN_IN" -s fe80::/10 -j RETURN
  append_once $ipt "$CHAIN_IN" -s ff00::/8 -j RETURN
  append_once $ipt "$CHAIN_IN" \
    -m hashlimit --hashlimit-name audapp6_in --hashlimit-mode srcip \
    --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
    -j NFLOG --nflog-group "$NFLOG_GROUP" --nflog-prefix "$PREFIX_IN"

  insert_once $ipt OUTPUT -m conntrack --ctstate NEW -j "$CHAIN_OUT"
  insert_once $ipt OUTPUT -j "$CHAIN_BLOCK"
  insert_once $ipt INPUT  -m conntrack --ctstate NEW -j "$CHAIN_IN"
  insert_once $ipt INPUT  -j "$CHAIN_BLOCK"
}

build_v4
build_v6

echo "apply-rules: OK (dry=$DRY)"
