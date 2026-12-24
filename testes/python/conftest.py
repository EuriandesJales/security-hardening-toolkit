"""Cada teste ganha uma pasta pessoal e pastas do sistema só dele: nada toca o computador."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.dont_write_bytecode = True

from secops import comum, portas, scans, vpn  # noqa: E402


@pytest.fixture(autouse=True)
def isolado(tmp_path, monkeypatch):
    casa, run, var, etc = (tmp_path / n for n in ("casa", "run", "var", "etc"))
    for pasta in (casa, run, var / "scans", etc / "vpn"):
        pasta.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(casa))
    for modulo, nome, valor in (
        (comum, "RUN", run), (comum, "VAR", var), (comum, "ETC", etc), (scans, "VAR", var),
        (portas, "ARQ_ESTADO", var / "portas.json"), (portas, "ARQ_TRAVA", var / "portas.lock"),
        (portas, "ARQ_ATUAL", run / "portas.json"),
        (vpn, "PERFIS", etc / "vpn"), (vpn, "INDICE", var / "vpn.json"), (vpn, "ESTADO", run / "vpn.json"),
        (vpn, "ULTIMA", var / "vpn-ultima"), (vpn, "CREDENCIAL", etc / "vpn/openvpn.credencial"),
        (vpn, "TEMPORARIA", run / "vpn"), (vpn, "DNS_VPN", run / "resolved/90-secops-vpn.conf"),
    ):
        monkeypatch.setattr(modulo, nome, valor)
    # Gravar "para o usuário" troca o dono do arquivo, o que só o root consegue.
    def gravar(caminho, dados):
        comum.gravar_json(caminho, dados)
    for modulo in (comum, portas, scans, vpn):
        monkeypatch.setattr(modulo, "gravar_para_usuario", gravar)
    return tmp_path


@pytest.fixture
def casa(isolado):
    return isolado / "casa"


@pytest.fixture
def emitidos(monkeypatch):
    """Avisos que iriam para o journal."""
    lista = []
    for modulo in (portas, scans, vpn):
        monkeypatch.setattr(modulo, "emitir", lambda *a: lista.append(a))
    return lista
