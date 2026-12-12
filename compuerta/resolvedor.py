"""Resolvedor de la compuerta: contesta SOLO los nombres del plan, con las IP fijadas.
Todo lo demás recibe NXDOMAIN y queda anotado (intentos de rebinding o de túnel DNS).
Corre como UID sin privilegios; el cortafuegos no le deja ninguna salida."""

import json
import time
from pathlib import Path

from dnslib import AAAA, QTYPE, RCODE, RR, A
from dnslib.server import BaseResolver, DNSLogger, DNSServer

CONFIG = Path('/etc/salvo/compuerta.json')
LOG = Path('/var/log/salvo/dns.jsonl')


class Plan(BaseResolver):
    def __init__(self):
        self._mtime = 0.0
        self.hosts: dict[str, list[str]] = {}

    def _recargar(self):
        m = CONFIG.stat().st_mtime if CONFIG.exists() else 0.0
        if m != self._mtime:
            data = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
            abierta = data.get('abierta') and time.time() < data.get('hasta_epoch', 0)
            self.hosts = {h: v['ips'] for h, v in data.get('hosts', {}).items()} if abierta else {}
            self._mtime = m

    def resolve(self, request, handler):
        self._recargar()
        reply = request.reply()
        q = request.q
        nombre = str(q.qname).rstrip('.').lower()
        ips = self.hosts.get(nombre)
        if ips is None:
            reply.header.rcode = RCODE.NXDOMAIN
        else:
            for ip in ips:
                if q.qtype in (QTYPE.A, QTYPE.ANY) and ':' not in ip:
                    reply.add_answer(RR(q.qname, QTYPE.A, rdata=A(ip), ttl=60))
                if q.qtype in (QTYPE.AAAA, QTYPE.ANY) and ':' in ip:
                    reply.add_answer(RR(q.qname, QTYPE.AAAA, rdata=AAAA(ip), ttl=60))
        with LOG.open('a') as f:
            f.write(
                json.dumps(
                    {
                        'ts': time.time(),
                        'nombre': nombre,
                        'tipo': QTYPE[q.qtype],
                        'respuesta': 'ok' if ips else 'NXDOMAIN',
                    }
                )
                + '\n'
            )
        return reply


if __name__ == '__main__':
    r = Plan()
    servidores = [
        DNSServer(
            r,
            address='127.0.0.1',
            port=53,
            logger=DNSLogger('-request,-reply,-truncated,-error,-recv,-send,-data'),
        ),
        DNSServer(
            r,
            address='127.0.0.1',
            port=53,
            tcp=True,
            logger=DNSLogger('-request,-reply,-truncated,-error,-recv,-send,-data'),
        ),
    ]
    for s in servidores:
        s.start_thread()
    while all(s.isAlive() for s in servidores):
        time.sleep(1)
