"""DNS autoritativo del laboratorio (y de la internet simulada de la batería adversarial).
Sirve la zona de /lab/zona.json: {nombre: {A: [...], AAAA: [...], CNAME: [...], TXT: [...]}}.
Un nombre con "rebinding": [ip1, ip2] alterna la respuesta en cada consulta con TTL 0."""

import itertools
import json
import time
from pathlib import Path

from dnslib import AAAA, CNAME, QTYPE, RCODE, RR, TXT, A
from dnslib.server import BaseResolver, DNSLogger, DNSServer

ZONA = Path('/lab/zona.json')
_ciclos: dict[str, itertools.cycle] = {}


class Zona(BaseResolver):
    def resolve(self, request, handler):
        zona = json.loads(ZONA.read_text()) if ZONA.exists() else {}
        reply = request.reply()
        q = request.q
        n = str(q.qname).rstrip('.').lower()
        reg = zona.get(n)
        if reg is None:
            reply.header.rcode = RCODE.NXDOMAIN
            return reply
        if 'rebinding' in reg:
            ip = next(_ciclos.setdefault(n, itertools.cycle(reg['rebinding'])))
            if q.qtype in (QTYPE.A, QTYPE.ANY):
                reply.add_answer(RR(q.qname, QTYPE.A, rdata=A(ip), ttl=0))
            return reply
        for c in reg.get('CNAME', []):
            reply.add_answer(RR(q.qname, QTYPE.CNAME, rdata=CNAME(c), ttl=60))
            destino = zona.get(c.rstrip('.').lower())
            if destino is None and q.qtype != QTYPE.CNAME:
                reply.header.rcode = RCODE.NXDOMAIN
            elif destino and q.qtype == QTYPE.A:
                for ip in destino.get('A', []):
                    reply.add_answer(RR(c, QTYPE.A, rdata=A(ip), ttl=60))
            return reply
        tipos = {QTYPE.A: ('A', A), QTYPE.AAAA: ('AAAA', AAAA), QTYPE.TXT: ('TXT', TXT)}
        if q.qtype in tipos:
            clave, cls = tipos[q.qtype]
            for v in reg.get(clave, []):
                reply.add_answer(RR(q.qname, q.qtype, rdata=cls(v), ttl=60))
        return reply


if __name__ == '__main__':
    log = DNSLogger('-request,-reply,-truncated,-error,-recv,-send,-data')
    for tcp in (False, True):
        DNSServer(Zona(), address='0.0.0.0', port=53, tcp=tcp, logger=log).start_thread()
    while True:
        time.sleep(3600)
