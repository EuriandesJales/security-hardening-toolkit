import pytest

from secops import coletor


@pytest.mark.parametrize("dns, status, esperado", [
    ("Global: 9.9.9.9#dns.quad9.net\nLink 2 (eth0): 10.0.0.1\n", "", True),
    # O Arch traz o Quad9 de fábrica como reserva, para quando não há nenhum outro DNS.
    ("Global:\nLink 2 (eth0): 10.0.0.1\n", "Fallback DNS Servers: 9.9.9.9#dns.quad9.net", False),
])
def test_quad9_so_conta_quando_foi_escolhido(monkeypatch, dns, status, esperado):
    respostas = {("resolvectl", "dns"): dns, ("resolvectl", "status"): status}
    monkeypatch.setattr(coletor, "rodar", lambda c, **_: type("R", (), {
        "returncode": 0, "stdout": respostas.get(tuple(c[:2]), ""), "stderr": ""}))
    assert coletor.estado_geral()["dns"] is esperado
