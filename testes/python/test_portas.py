import pytest

from secops import portas
from secops.portas import Porta, comparar, interpretar, separar_endereco

FAIXA = (32768, 60999)


def processo(pid):
    return {1: ("/usr/sbin/sshd", "root", "sshd.service"), 2: ("/usr/bin/python3.13", "ana", "")}.get(pid, ("", "?", ""))


def ler(texto):
    return interpretar(texto, FAIXA, processo)


@pytest.mark.parametrize("texto,esperado", [
    ("0.0.0.0:22", ("0.0.0.0", 22)), ("[::]:22", ("::", 22)), ("*:80", ("*", 80)),
    ("127.0.0.53%lo:53", ("127.0.0.53%lo", 53)), ("[fe80::1]%eth0:546", ("fe80::1]%eth0", 546)),
])
def test_separar_endereco(texto, esperado):
    assert separar_endereco(texto) == esperado


@pytest.mark.parametrize("endereco,alcance", [
    ("127.0.0.1", "local"), ("127.0.0.53%lo", "local"), ("::1", "local"), ("::ffff:127.0.0.1", "local"),
    ("0.0.0.0", "rede"), ("::", "rede"), ("*", "rede"), ("192.168.0.2", "rede"), ("fe80::1]%eth0", "rede"),
])
def test_alcance(endereco, alcance):
    assert portas.alcance_de(endereco) == alcance


def test_ipv4_e_ipv6_do_mesmo_programa_sao_uma_porta():
    lidas = ler('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
                'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n')
    assert [(p.numero, p.programa, p.usuario, p.alcance) for p in lidas] == [(22, "sshd", "root", "rede")]


def test_linhas_estranhas_nao_derrubam():
    assert ler("lixo\n\ntcp LISTEN 0 128 semporta 0.0.0.0:*\n") == []


def test_porta_sem_dono_e_do_kernel():
    assert ler("udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n")[0].programa == "(kernel)"


def test_porta_temporaria_e_lembrada_so_pelo_programa():
    a, b = Porta(40000, "udp", "rede", "x", "/x", temporaria=True), Porta(50000, "udp", "rede", "x", "/x", temporaria=True)
    assert a.id == b.id


def test_atualizar_o_programa_nao_o_torna_outro():
    a = Porta(80, "tcp", "rede", "code", "/opt/code-1.2.3/bin/code")
    b = Porta(80, "tcp", "rede", "code", "/opt/code-1.2.4/bin/code")
    assert a.id == b.id
    assert Porta(80, "tcp", "rede", "python3.13", "/usr/bin/python3.13").id != a.id


def test_primeira_vez_tem_um_aviso_so():
    lista = [Porta(n, "tcp", "rede", "x", "/x") for n in range(1, 9)] + [Porta(631, "tcp", "local", "cupsd", "/c")]
    avisos = comparar(lista, {}, True, "t")
    assert len(avisos) == 1 and "8 portas" in avisos[0][1]


def test_porta_nova_avisa_uma_vez_e_a_local_nunca():
    estado = {}
    nova, local = Porta(80, "tcp", "rede", "x", "/x"), Porta(81, "tcp", "local", "y", "/y")
    assert len(comparar([nova, local], estado, False, "t")) == 1
    assert comparar([], estado, False, "t") == []
    assert comparar([nova, local], estado, False, "t") == []


def test_outro_programa_na_mesma_porta_avisa_com_urgencia():
    estado = {}
    comparar([Porta(80, "tcp", "rede", "x", "/x")], estado, False, "t")
    titulo, texto, urgencia = comparar([Porta(80, "tcp", "rede", "y", "/y")], estado, False, "t")[0]
    assert urgencia == "critical" and "/x" in texto and "/y" in texto


def test_muitas_portas_de_uma_vez_viram_um_aviso():
    assert len(comparar([Porta(n, "tcp", "rede", "x", "/x") for n in range(1, 10)], {}, False, "t")) == 1


def test_marcar_todas_muda_so_as_novas(isolado, emitidos):
    lista = [Porta(80, "tcp", "rede", "x", "/x"), Porta(81, "tcp", "local", "y", "/y")]
    estado = {}
    comparar(lista, estado, True, "t")
    portas.gravar_json(portas.ARQ_ESTADO, estado)
    portas.publicar(lista, estado)
    portas.marcar(None, "conhecida")
    assert [p["situacao"] for p in portas.ler_json(portas.ARQ_ATUAL, None)["portas"]] == ["conhecida", "local"]
    portas.marcar({lista[0].id}, "nova")
    assert portas.ler_json(portas.ARQ_ESTADO, {})[lista[0].id]["situacao"] == "nova"


def test_ciclo_completo_do_coletor(isolado, emitidos, monkeypatch):
    saida = 'tcp LISTEN 0 5 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=2,fd=3))\n'
    resposta = type("R", (), {"returncode": 0, "stdout": saida, "stderr": ""})
    monkeypatch.setattr(portas, "rodar", lambda *a, **k: resposta)
    portas.coletar()
    portas.coletar()
    assert len(emitidos) == 1
    assert portas.ler_json(portas.ARQ_ATUAL, None)["portas"][0]["numero"] == 8080
