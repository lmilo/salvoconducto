from datetime import timedelta

from conftest import AHORA, _t, es_publica_prueba, resolver_falso

from salvoconducto import autorizacion as autz
from salvoconducto import guardian
from salvoconducto.control import EstadoControl


def _plan(aut, cat, llave, tabla=None, **kw):
    p = guardian.construir_plan(
        aut, cat, resolver=resolver_falso(tabla), es_publica=es_publica_prueba, ahora=AHORA, **kw
    )
    return guardian.firmar_plan(p, llave)


def _control(
    aut, hosts=('app.cliente.test', 'tienda.cliente.test', 'cdn.cliente.test'), cuando=AHORA
):
    return EstadoControl(
        auth_id=aut.id,
        hash=autz.hash_canonico(aut),
        nonce='n',
        verificaciones={h: 'dns:cliente.test' for h in hosts},
        verificado_en=cuando,
    )


def _decidir(plan, aut, cat, host, tecnica, control=None, ahora=AHORA, **kw):
    return guardian.decidir(
        plan, aut, cat, control or _control(aut), host, tecnica, ahora=ahora, **kw
    )


def test_permite_lo_que_esta_en_el_plan(aut, cat, llave):
    p = _plan(aut, cat, llave)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', ruta='/api/x')
    assert d.permitido, d.motivo
    assert d.ip == '198.51.100.10'
    assert any('co-cp-269a' in a and 'app.cliente.test' in a for a in d.avisos_legales)


def test_cname_a_constructor_excluye_todo_lo_activo(aut, cat, llave):
    p = _plan(aut, cat, llave)
    o = p.objetivo('tienda.cliente.test')
    assert 'shopify' in o.proveedores
    assert o.compartida
    assert not [t for t in o.tecnicas if cat.tecnicas[t].nivel >= 2]
    d = _decidir(p, aut, cat, 'tienda.cliente.test', 'vuln.plantillas_no_intrusivas')
    assert not d.permitido and 'Shopify' in d.motivo


def test_ip_compartida_prohibe_puertos_y_limita_a_web(aut, cat, llave):
    p = _plan(aut, cat, llave)
    o = p.objetivo('cdn.cliente.test')
    assert o.compartida and o.puertos == [80, 443]
    assert 'descubrimiento.puertos' in o.excluidas
    assert 'vuln.plantillas_no_intrusivas' in o.tecnicas  # HTTP con Host sí se puede


def test_ip_dedicada_confirmada_levanta_la_marca_de_compartida(aut, cat, llave):
    aut.alcance.ip_dedicada = ['cdn.cliente.test']
    p = _plan(aut, cat, llave)
    assert not p.objetivo('cdn.cliente.test').compartida


def test_subdominio_no_listado(aut, cat, llave):
    p = _plan(aut, cat, llave)
    d = _decidir(p, aut, cat, 'admin.cliente.test', 'descubrimiento.rutas')
    assert not d.permitido and 'no está en el alcance' in d.motivo


def test_rebinding_ip_distinta_a_la_fijada(aut, cat, llave):
    p = _plan(aut, cat, llave)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', ip='127.0.0.1')
    assert not d.permitido and 'rebinding' in d.motivo


def test_host_que_resuelve_a_ip_privada_queda_fuera(aut, cat, llave):
    tabla = {
        'app.cliente.test': ([], ['198.51.100.10', '10.0.0.5']),
        'tienda.cliente.test': ([], ['198.51.100.20']),
        'cdn.cliente.test': ([], ['198.51.100.30']),
    }
    p = _plan(aut, cat, llave, tabla)
    assert p.objetivo('app.cliente.test') is None
    assert 'no global' in p.hosts_excluidos['app.cliente.test']


def test_autorizacion_vencida_a_mitad(aut, cat, llave):
    p = _plan(aut, cat, llave)
    tarde = p.hasta + timedelta(seconds=1)
    d = _decidir(
        p,
        aut,
        cat,
        'app.cliente.test',
        'descubrimiento.rutas',
        control=_control(aut, cuando=tarde),
        ahora=tarde,
    )
    assert not d.permitido and 'venció' in d.motivo


def test_fuera_del_horario(aut, cat, llave):
    p = _plan(aut, cat, llave)
    noche = AHORA.replace(hour=4)  # 23:00 del lunes en Bogotá
    d = _decidir(
        p,
        aut,
        cat,
        'app.cliente.test',
        'descubrimiento.rutas',
        control=_control(aut, cuando=noche),
        ahora=noche,
    )
    assert not d.permitido and 'horario' in d.motivo


def test_control_viejo_o_ausente(aut, cat, llave):
    p = _plan(aut, cat, llave)
    viejo = _control(aut, cuando=AHORA - timedelta(hours=1))
    assert not _decidir(
        p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', control=viejo
    ).permitido
    d = guardian.decidir(p, aut, cat, None, 'app.cliente.test', 'descubrimiento.rutas', ahora=AHORA)
    assert not d.permitido and 'prueba técnica' in d.motivo


def test_control_que_no_cubre_el_host(aut, cat, llave):
    p = _plan(aut, cat, llave)
    c = _control(aut, hosts=('cdn.cliente.test',))
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', control=c)
    assert not d.permitido and 'no cubre' in d.motivo


def test_tecnica_apagada_no_entra_por_comodin(aut, cat, llave):
    aut.tecnicas.permitidas = ['*']
    p = _plan(aut, cat, llave)
    assert 'dos.estres' not in p.objetivo('app.cliente.test').tecnicas
    assert 'red.interceptacion' not in p.objetivo('app.cliente.test').tecnicas


def test_tecnica_sin_ejecutor_se_rechaza_aunque_se_nombre(aut, cat, llave):
    cat.tecnicas['malware.payload'] = _t(
        'malware.payload', 5, 'A', 'alto', ejecutor=False, normas={'CO': ['co-cp-269c']}
    )
    aut.tecnicas.permitidas = ['malware.payload']
    aut.revision_abogado = True
    o = _plan(aut, cat, llave).objetivo('app.cliente.test')
    assert 'malware.payload' not in o.tecnicas
    assert 'no tiene ejecutor' in o.excluidas['malware.payload']
    # Segunda barrera: aunque se colara en el plan, decidir la rechaza.
    p = _plan(aut, cat, llave)
    p.objetivo('app.cliente.test').tecnicas.append('malware.payload')
    p = guardian.firmar_plan(p, llave)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'malware.payload')
    assert not d.permitido and 'no tiene ejecutor' in d.motivo


def test_tecnica_alta_exige_abogado_aunque_se_nombre(aut, cat, llave):
    aut.tecnicas.permitidas = ['red.interceptacion']
    p = _plan(aut, cat, llave)
    assert 'revision_abogado' in p.objetivo('app.cliente.test').excluidas['red.interceptacion']
    aut.revision_abogado = True
    p = _plan(aut, cat, llave)
    assert 'red.interceptacion' in p.objetivo('app.cliente.test').tecnicas


def test_proveedor_prohibe_dos_aunque_el_cliente_lo_autorice(aut, cat, llave):
    aut.tecnicas.permitidas = ['dos.estres']
    aut.revision_abogado = True
    p = _plan(aut, cat, llave)
    assert 'prohíbe' in p.objetivo('cdn.cliente.test').excluidas['dos.estres']


def test_proveedor_con_aprobacion(aut, cat, llave):
    t = {
        'app.cliente.test': (['x.fastly.example'], ['198.51.100.10']),
        'tienda.cliente.test': ([], ['198.51.100.20']),
        'cdn.cliente.test': ([], ['198.51.100.30']),
    }
    p = _plan(aut, cat, llave, t)
    assert 'aprobación' in p.objetivo('app.cliente.test').excluidas['descubrimiento.rutas']
    from salvoconducto.models import AprobacionProveedor

    aut.aprobaciones_proveedor = [
        AprobacionProveedor(proveedor='fastly-like', referencia='TICKET-1')
    ]
    p = _plan(aut, cat, llave, t)
    assert 'descubrimiento.rutas' in p.objetivo('app.cliente.test').tecnicas


def test_ruta_excluida_y_puerto_fuera(aut, cat, llave):
    p = _plan(aut, cat, llave)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', ruta='/admin/usuarios')
    assert not d.permitido and 'excluida' in d.motivo
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas', puerto=22)
    assert not d.permitido and 'puerto' in d.motivo


def test_autorizacion_alterada_invalida_plan(aut, cat, llave):
    p = _plan(aut, cat, llave)
    aut.alcance.incluidos[0].puertos.append(22)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas')
    assert not d.permitido and 'cambió' in d.motivo


def test_plan_alterado_pierde_la_firma(aut, cat, llave):
    p = _plan(aut, cat, llave)
    p.objetivos[0].puertos.append(22)
    d = _decidir(p, aut, cat, 'app.cliente.test', 'descubrimiento.rutas')
    assert not d.permitido and 'alterado' in d.motivo


def test_laboratorio_solo_con_contenedor_verificado(aut, cat, llave):
    aut.alcance.incluidos[0].entorno = 'laboratorio'
    p = _plan(aut, cat, llave)
    assert 'laboratorio' in p.hosts_excluidos['app.cliente.test']
    p = _plan(aut, cat, llave, laboratorio={'app.cliente.test': ['172.30.0.5']})
    assert p.objetivo('app.cliente.test').ips == ['172.30.0.5']


def test_host_normalizado_no_se_cuela(aut, cat, llave):
    p = _plan(aut, cat, llave)
    for raro in (
        'APP.cliente.test.',
        'app.cliente.test:443',
        'https://app.cliente.test',
        'app.cliente.test/x',
    ):
        d = _decidir(p, aut, cat, raro, 'descubrimiento.rutas')
        assert d.permitido == (raro == 'APP.cliente.test.'), raro


def test_sets_nft_excluyen_compartidas_del_directo_y_respetan_la_franja(aut, cat, llave):
    from salvoconducto import compuerta as cmp

    aut.tecnicas.permitidas = ['descubrimiento.puertos', 'descubrimiento.rutas']
    p = _plan(aut, cat, llave)
    sets = cmp.sets_nft(p, AHORA)
    assert 'directo4 { 198.51.100.10 . 443' in sets  # app: no compartida, con puertos
    assert 'directo4 { 203.0.113.5' not in sets  # cdn: IP compartida, solo por el proxy
    assert 'alcance4 { 203.0.113.5 . 443' in sets
    assert 'tienda' not in sets and '198.51.100.20' not in sets  # Shopify: nada activo
    noche = AHORA.replace(hour=4)
    assert 'add element' not in cmp.sets_nft(p, noche)
    assert cmp.config(p, noche)['abierta'] is False
