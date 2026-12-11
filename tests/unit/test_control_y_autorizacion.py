from datetime import UTC, datetime

from conftest import AHORA

from salvoconducto import autorizacion as autz
from salvoconducto import control as ctl


def test_token_atado_al_contenido(aut):
    e = ctl.nuevo_estado(aut)
    t = ctl.token(e)
    assert t.startswith(f'sc1-{aut.id}-{e.hash[:16]}-')
    registro = {'_salvoconducto.cliente.test': [ctl.CLAVE_TXT + t]}
    ok, cub, _ = ctl.verificar(
        aut, e, txt=lambda n: registro.get(n, []), web=lambda h: None, ahora=AHORA
    )
    assert ok and set(cub) == {x.host for x in aut.alcance.incluidos}
    # el cliente "amplía" el alcance sin publicar un token nuevo
    aut.alcance.incluidos[0].puertos.append(22)
    ok, _, probs = ctl.verificar(aut, e, txt=lambda n: registro.get(n, []), web=lambda h: None)
    assert not ok and 'cambió' in probs[0]


def test_well_known_cubre_solo_su_host(aut):
    e = ctl.nuevo_estado(aut)
    t = ctl.token(e)
    ok, cub, probs = ctl.verificar(
        aut, e, txt=lambda n: [], web=lambda h: t if h == 'app.cliente.test' else None
    )
    assert not ok and cub == {'app.cliente.test': 'well-known'} and len(probs) == 2


def test_token_parecido_no_sirve(aut):
    e = ctl.nuevo_estado(aut)
    t = ctl.token(e)
    falsos = [ctl.CLAVE_TXT + t[:-1], ctl.CLAVE_TXT + t + 'x', t]
    ok, _, _ = ctl.verificar(aut, e, txt=lambda n: falsos, web=lambda h: t + ' extra')
    assert not ok


def test_autorizacion_completa_valida(aut, cat):
    ps = autz.validar(aut, cat, ahora=AHORA, borrador=True)
    assert not autz.errores(ps), ps


def test_detecta_huecos(aut, cat):
    aut.contactos.emergencia = []
    aut.alcance.incluidos[0].host = '198.51.100.1'
    aut.datos.contrato_transmision = False
    aut.tecnicas.permitidas.append('inexistente.tecnica')
    campos = {p.campo for p in autz.errores(autz.validar(aut, cat, ahora=AHORA, borrador=True))}
    assert {
        'contactos.emergencia',
        'alcance.incluidos',
        'datos.contrato_transmision',
        'tecnicas.permitidas',
    } <= campos


def test_vencida_y_sin_firma(aut, cat):
    tarde = datetime(2027, 2, 1, tzinfo=UTC)
    campos = {p.campo for p in autz.errores(autz.validar(aut, cat, ahora=tarde))}
    assert 'calendario.hasta' in campos and 'documento_firmado' in campos


def test_pendientes_del_esqueleto(cat, llave):
    import yaml

    from salvoconducto import llaves
    from salvoconducto.models import Autorizacion

    a = Autorizacion.model_validate(
        yaml.safe_load(autz.esqueleto('AUT-20270110-000000', llaves.publica_b64(llave)))
    )
    errs = autz.errores(autz.validar(a, cat, ahora=AHORA, borrador=True))
    assert any(p.mensaje == 'campo sin completar' for p in errs)


def test_hash_ignora_documento_firmado(aut):
    from salvoconducto.models import DocumentoFirmado

    h = autz.hash_canonico(aut)
    aut.documento_firmado = DocumentoFirmado(archivo='x.pdf', sha256='0' * 64, tipo_firma='digital')
    assert autz.hash_canonico(aut) == h
