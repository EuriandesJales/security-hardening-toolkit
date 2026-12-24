"""A tela de verdade, sem terminal, com dados fictícios."""
import asyncio
import json
from dataclasses import asdict

import pytest

from secops import quarentena, tela, vpn
from secops.comum import estado_do_usuario
from secops.portas import Porta


@pytest.fixture
def app(isolado, monkeypatch):
    run = isolado / "run"
    monkeypatch.setattr(tela, "RUN", run)
    monkeypatch.setattr(vpn, "latencia", lambda host: {"a": 95, "b": 88}.get(host))
    lista = [(Porta(22, "tcp", "rede", "sshd", "/usr/sbin/sshd", 1, "root", "sshd.service"), "conhecida"),
             (Porta(8080, "tcp", "rede", "python3", "/usr/bin/python3", 2, "ana"), "nova"),
             (Porta(631, "tcp", "local", "cupsd", "/usr/sbin/cupsd", 3, "root"), "local")]
    (run / "portas.json").write_text(json.dumps(
        {"portas": [{**asdict(p), "id": p.id, "situacao": s} for p, s in lista]}))
    (run / "estado.json").write_text(json.dumps(
        {"regras": {"22/tcp": "limit"}, "firewall": True, "dns": True, "protecao": "", "base_dias": None,
         "fail2ban": False, "ssh": True, "avisos": True}))
    vpn.INDICE.write_text(json.dumps([{"nome": n, "tipo": "WireGuard", "host": h, "porta": 1, "pais": n[:2]}
                                      for n, h in (("CA-1", "a"), ("US-1", "b"))]))
    aplicativo = tela.Secops()
    aplicativo.pedidos = []
    monkeypatch.setattr(aplicativo, "administrar", lambda *a, entrada=None: aplicativo.pedidos.append((*a, entrada)) or True)
    return aplicativo


def usar(app, roteiro):
    async def rodar():
        async with app.run_test(size=(120, 30), notifications=True) as piloto:
            await piloto.pause(0.3)
            await roteiro(piloto)
    asyncio.run(rodar())


async def ir(piloto, aba):
    piloto.app.query_one(tela.TabbedContent).active = aba
    await piloto.pause(0.3)


async def teclar(piloto, *teclas):
    for t in teclas:
        await piloto.press(t)
        await piloto.pause()


def test_todas_as_abas_abrem_e_o_foco_fica_na_tabela(app):
    async def roteiro(p):
        vistas = []
        for _ in range(6):
            vistas.append(app.aba.id)
            assert app.focused is app.aba.tabela
            await teclar(p, "]")
            await p.pause(0.2)
        assert vistas == ["portas", "scans", "quarentena", "vpn", "avisos", "estado"]
    usar(app, roteiro)


def test_abas_sem_nenhum_dado_nao_quebram(app, isolado):
    for arquivo in (isolado / "run").glob("*.json"):
        arquivo.unlink()
    vpn.INDICE.unlink()
    async def roteiro(p):
        for aba in ("portas", "scans", "quarentena", "vpn", "avisos", "estado"):
            await ir(p, aba)
            await teclar(p, "d", "escape", "x", "b", "enter", "i", "escape")
        assert app.pedidos == []
    usar(app, roteiro)


def test_bloquear_so_depois_de_confirmar(app):
    async def roteiro(p):
        await teclar(p, "down", "b", "enter")           # o foco começa no "Não"
        assert app.pedidos == []
        await teclar(p, "b", "tab", "enter")
        assert app.pedidos == [("porta-bloquear", "8080/tcp", None)]
    usar(app, roteiro)


def test_porta_local_nao_vira_conhecida(app):
    async def roteiro(p):
        await teclar(p, "down", "down", "c")
        assert app.pedidos == []
        await teclar(p, "up", "c")
        assert app.pedidos[0][0] == "porta-conhecer"
    usar(app, roteiro)


def test_vpn_mais_rapido(app):
    async def roteiro(p):
        await ir(p, "vpn")
        await p.pause(0.5)
        await teclar(p, "f")
        assert app.pedidos == [("vpn-conectar", "US-1", None)]
    usar(app, roteiro)


def test_importar_vpn_manda_o_conteudo_e_nao_o_caminho(app, casa):
    (casa / "Downloads").mkdir()
    (casa / "Downloads/wg-US-2.conf").write_text("conteudo")
    async def roteiro(p):
        await ir(p, "vpn")
        await teclar(p, "i", "enter", "enter")
        assert app.pedidos == [("vpn-importar", "wg-US-2", "conteudo")]
    usar(app, roteiro)


def test_quarentena_antiga_e_oferecida_e_trazida(app, casa):
    antiga = casa / ".quarantine/clamav"
    antiga.mkdir(parents=True)
    (antiga / "velho.exe").write_text("x")
    async def roteiro(p):
        await ir(p, "quarentena")
        assert app.aba.tabela.row_count == 0
        await teclar(p, "o", "enter")
        assert (antiga / "velho.exe").exists()          # respondeu "Não"
        await teclar(p, "o", "tab", "enter")
        assert app.aba.tabela.row_count == 1
        assert not (antiga / "velho.exe").exists()
    usar(app, roteiro)


def test_quarentena_isola_o_achado_e_apaga_com_confirmacao(app, casa):
    arquivo = casa / "x.exe"
    arquivo.write_text("x")
    quarentena.guardar_achado(arquivo, "Eicar")
    async def roteiro(p):
        await ir(p, "quarentena")
        await teclar(p, "i", "tab", "enter")
        assert not arquivo.exists() and len(quarentena.listar()) == 1
        await teclar(p, "x", "tab", "enter")
        assert quarentena.listar() == []
    usar(app, roteiro)


def test_texto_com_colchetes_nao_e_interpretado(app):
    (estado_do_usuario() / "avisos.jsonl").write_text(json.dumps(
        {"quando": "2026-12-24T10:00:00", "titulo": "[red]x[/]", "texto": "a [/b] [bold", "urgencia": "normal"}) + "\n")
    quarentena.guardar_achado("/pen/[/red]mau [x.exe", "Ví[/]rus")
    async def roteiro(p):
        await ir(p, "avisos")
        await teclar(p, "d", "escape")
        await ir(p, "quarentena")
        await teclar(p, "i", "escape")
        assert app.aba.tabela.row_count == 1
    usar(app, roteiro)


def test_mensagem_com_colchetes_no_nome_do_arquivo_nao_quebra(app, casa):
    arquivo = casa / "a[" / "red] x"            # no caminho completo, forma "[/red]"
    arquivo.parent.mkdir()
    arquivo.write_text("x")
    quarentena.isolar(arquivo)
    arquivo.write_text("outro")                 # restaurar vai recusar e citar o nome
    async def roteiro(p):
        await ir(p, "quarentena")
        await teclar(p, "v", "tab", "enter")
        await p.pause(0.3)
        assert len(quarentena.listar()) == 1 and arquivo.read_text() == "outro"
    usar(app, roteiro)


@pytest.mark.parametrize("tecla, acao", [("b", "porta-bloquear"), ("p", "porta-padrao")])
def test_tirar_a_liberacao_do_ssh_pede_duas_confirmacoes(app, tecla, acao):
    async def roteiro(p):
        await teclar(p, tecla, "tab", "enter")
        assert app.pedidos == []
        await teclar(p, "tab", "enter")
        assert app.pedidos == [(acao, "22/tcp", "--mesmo-sendo-ssh", None)]
    usar(app, roteiro)


def test_a_resposta_do_administrador_aparece_na_tela(app, monkeypatch, tmp_path):
    """Avisos como 'o firewall está desligado' não podem sumir junto com o terminal."""
    from contextlib import nullcontext
    sudo = tmp_path / "sudo"
    sudo.write_text("#!/bin/sh\nshift\necho \"recebi $* e $(cat)\"\n")
    sudo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    mensagens = []
    monkeypatch.setattr(app, "suspend", nullcontext)
    monkeypatch.setattr(app, "notify", lambda texto, **_: mensagens.append(texto))
    assert tela.Secops.administrar(app, "vpn-importar", "US-1", entrada="perfil") is True
    assert mensagens == ["recebi vpn-importar US-1 e perfil"]
