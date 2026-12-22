"""auditd-applet — sync IOC da sorgenti esterne (solo libreria standard).

L'UNICO modulo del sistema con accesso di rete. Unità systemd `audapp-ioc-sync.service`
limita l'accesso a famiglie di socket AF_INET/AF_INET6/AF_UNIX; tutti gli altri servizi hanno
RestrictAddressFamilies=AF_UNIX e non possono fare richieste in uscita.
"""
__version__ = "0.3.0"
