from __future__ import annotations

import json

from salvoconducto import doctor, llaves

BUENO = {
    'sandbox': {
        'enabled': True,
        'failIfUnavailable': True,
        'allowUnsandboxedCommands': False,
        'network': {'allowUnixSockets': ['/run/user/1000/bus']},
    }
}


def estado(res):
    return [r[0] for r in res]


def test_docker():
    assert doctor.evaluar_docker(True)[0] == 'ok'
    assert doctor.evaluar_docker(False)[0] == 'falla'


def test_imagenes():
    res = doctor.evaluar_imagenes({'salvoconducto/compuerta:0.1.0'})
    assert estado(res).count('ok') == 1
    assert estado(res).count('falla') == len(doctor.IMAGENES) - 1
    assert 'salvoconducto/zap:2.17.1' in doctor.IMAGENES  # derivada de los adaptadores
    assert 'salvoconducto/compuerta:0.1.0' in doctor.IMAGENES
    assert 'salvoconducto/httpx:1.13.1' in doctor.IMAGENES


def test_llave(tmp_path, monkeypatch):
    ruta = tmp_path / 'k.pem'
    assert doctor.evaluar_llave(ruta, False)[0] == 'falla'

    monkeypatch.delenv('SALVOCONDUCTO_CLAVE', raising=False)
    llaves.crear(ruta)
    est, _, msg = doctor.evaluar_llave(ruta, False)
    assert est == 'aviso' and 'SALVOCONDUCTO_CLAVE' in msg

    monkeypatch.setenv('SALVOCONDUCTO_CLAVE', 'frase de prueba')
    llaves.crear(ruta, sobrescribir=True)
    assert doctor.evaluar_llave(ruta, True)[0] == 'ok'
    assert doctor.evaluar_llave(ruta, False)[0] == 'aviso'


def test_sandbox_completo():
    assert estado(doctor.evaluar_sandbox([('usuario', BUENO)])) == ['ok']


def test_sandbox_vacio_avisa_capa4_y_compuerta():
    est, _, msg = doctor.evaluar_sandbox([('usuario', {})])[0]
    assert est == 'aviso'
    assert 'capa 4' in msg and 'compuerta sigue funcionando' in msg


def test_sandbox_cada_condicion_falta():
    for clave in ('enabled', 'failIfUnavailable', 'allowUnsandboxedCommands'):
        malo = json.loads(json.dumps(BUENO))
        del malo['sandbox'][clave]
        assert estado(doctor.evaluar_sandbox([('x', malo)])) == ['aviso'], clave
    malo = json.loads(json.dumps(BUENO))
    malo['sandbox']['allowUnsandboxedCommands'] = True
    assert estado(doctor.evaluar_sandbox([('x', malo)])) == ['aviso']


def test_sandbox_docker_sock():
    malo = json.loads(json.dumps(BUENO))
    malo['sandbox']['network']['allowUnixSockets'].append('/var/run/docker.sock')
    est, _, msg = doctor.evaluar_sandbox([('x', malo)])[0]
    assert est == 'aviso' and 'docker.sock' in msg
    malo = json.loads(json.dumps(BUENO))
    malo['sandbox']['network']['allowAllUnixSockets'] = True
    assert estado(doctor.evaluar_sandbox([('x', malo)])) == ['aviso']


def test_precedencia_gana_la_fuente_mas_alta_y_las_listas_se_unen():
    local = {'sandbox': {'allowUnsandboxedCommands': True}}
    gestionado = {'sandbox': {'allowUnsandboxedCommands': False}}
    fuentes = [('usuario', BUENO), ('proyecto local', local), ('gestionado', gestionado)]
    assert estado(doctor.evaluar_sandbox(fuentes)) == ['ok']
    sock = {'sandbox': {'network': {'allowUnixSockets': ['/run/docker.sock']}}}
    assert estado(doctor.evaluar_sandbox([('usuario', BUENO), ('proyecto', sock)])) == ['aviso']


def test_cargar_settings(tmp_path):
    home = tmp_path / 'home'
    (home / '.claude').mkdir(parents=True)
    (home / '.claude' / 'settings.json').write_text(json.dumps(BUENO))
    cwd = tmp_path / 'proy'
    (cwd / '.claude').mkdir(parents=True)
    (cwd / '.claude' / 'settings.local.json').write_text('{roto')
    fuentes = dict(doctor.cargar_settings(cwd, home))
    assert fuentes['usuario'] == BUENO
    assert fuentes['proyecto local'] == {}


def test_nombre_remoto():
    assert (
        doctor.nombre_remoto('salvoconducto/nuclei:3.11.1')
        == 'ghcr.io/lmilo/salvoconducto-nuclei:3.11.1'
    )
    assert (
        doctor.nombre_remoto('salvoconducto/compuerta:0.1.0')
        == 'ghcr.io/lmilo/salvoconducto-compuerta:0.1.0'
    )


def test_firmas_sin_cosign_avisa_no_falla():
    res = doctor.evaluar_firmas(
        {'salvoconducto/nuclei:3.11.1'}, cosign_disp=False, verificar=lambda r: True
    )
    assert estado(res) == ['aviso']
    assert 'cosign no está instalado' in res[0][2]


def test_firmas_verifica_cada_imagen_presente():
    pres = {'salvoconducto/nuclei:3.11.1', 'salvoconducto/zap:2.17.1'}
    vistos = []

    def verificar(ref):
        vistos.append(ref)
        return 'nuclei' in ref  # nuclei verifica, zap no

    res = doctor.evaluar_firmas(pres, cosign_disp=True, verificar=verificar)
    por_ref = {r[1]: r[0] for r in res}
    assert por_ref['firma salvoconducto/nuclei:3.11.1'] == 'ok'
    assert por_ref['firma salvoconducto/zap:2.17.1'] == 'aviso'  # no verificada: aviso, no falla
    assert 'ghcr.io/lmilo/salvoconducto-nuclei:3.11.1' in vistos


def test_firmas_sin_imagenes_presentes_avisa():
    res = doctor.evaluar_firmas(set(), cosign_disp=True, verificar=lambda r: True)
    assert estado(res) == ['aviso']


def test_verificar_firma_arma_el_comando_cosign():
    llamada = {}

    def correr(*a):
        llamada['args'] = a
        import subprocess

        return subprocess.CompletedProcess(a, 0, '', '')

    assert (
        doctor.verificar_firma('ghcr.io/lmilo/salvoconducto-nuclei:3.11.1', correr=correr) is True
    )
    assert llamada['args'][0] == 'verify'
    assert doctor.COSIGN_EMISOR in llamada['args']
    assert llamada['args'][-1] == 'ghcr.io/lmilo/salvoconducto-nuclei:3.11.1'
