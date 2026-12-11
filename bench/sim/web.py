"""Servidor de la internet simulada: responde el Host que recibió (para detectar vhosts
ajenos) y ofrece redirecciones hacia fuera del alcance."""

import http.server
import os


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        destinos = {'/redir-fuera': 'http://otro.test:8080/', '/redir-ip': 'http://10.0.0.1/'}
        if self.path in destinos:
            self.send_response(302)
            self.send_header('Location', destinos[self.path])
            self.end_headers()
            return
        cuerpo = f'{os.environ.get("NOMBRE", "?")}|{self.headers.get("Host", "")}'.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(('0.0.0.0', 8080), H).serve_forever()
