import base64
import stat

import pytest

from secops import vpn
from secops.comum import ler_json

K = base64.b64encode(b"x" * 32).decode()
WG = f"""[Interface]
# Chave de US-FREE#1
PrivateKey = {K}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
PublicKey = {K}
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
"""
OVPN = "client\ndev tun\nproto udp\nremote us.example.net 1194\ncipher AES-256-GCM\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n</ca>\n"


@pytest.mark.parametrize("linha", ["PostUp = touch /tmp/x", "PreUp=id", "PostDown = id", "PreDown = id", "SaveConfig = true",
                                   "Table = off", "postup = id"])
def test_wireguard_descarta_o_que_executa_ou_desvia(linha):
    final = vpn.montar_wireguard(vpn.ler_wireguard(WG.replace("[Interface]", f"[Interface]\n{linha}")))
    assert linha.split("=")[0].strip().lower() not in final.lower()


def test_wireguard_leva_todo_o_trafego_e_o_ipv6():
    final = vpn.montar_wireguard(vpn.ler_wireguard(WG.replace("0.0.0.0/0", "10.0.0.0/8")))
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in final and "fd5e:c095::2/128" in final
    assert "::" not in vpn.montar_wireguard(vpn.ler_wireguard(WG), ipv6=False)


@pytest.mark.parametrize("antes,depois", [
    ("1.2.3.4:51820", "1.2.3.4;id:51820"), ("1.2.3.4:51820", "1.2.3.4:99999"), ("1.2.3.4:51820", "$(id):1"),
    (f"PublicKey = {K}", "PublicKey = abc"), (f"PrivateKey = {K}", ""), ("10.2.0.2/32", "qualquer"),
    ("[Peer]", "[Outra]"), ("[Peer]", "[Peer]\n[Peer]"),
])
def test_wireguard_invalido_e_recusado(antes, depois):
    with pytest.raises(vpn.ErroVPN):
        vpn.ler_wireguard(WG.replace(antes, depois))


@pytest.mark.parametrize("linha", [
    "up /tmp/x", "down /tmp/x", "--up /tmp/x", "script-security 3", "plugin /tmp/x.so", "route-up id", "tls-verify id",
    "ipchange id", "client-connect id", "learn-address id", "auth-user-pass-verify id via-file", "management 0.0.0.0 1",
    "log /etc/passwd", "writepid /etc/passwd", "config /etc/shadow", "ca /etc/shadow", "iproute /tmp/x", "setenv X y",
    "tls-crypt-v2-verify id", "status /etc/passwd", "cd /tmp", "chroot /tmp", "user root", "engine /tmp/x", "providers /tmp/x",
    "pkcs11-providers /tmp/x", "tmp-dir /tmp", "http-proxy x 1", "dev-node /dev/x", "UP /tmp/x", "\tup /tmp/x",
])
def test_openvpn_descarta_o_que_executa_grava_ou_le_arquivos(linha):
    limpo = vpn.ler_openvpn(OVPN + linha + "\n")[0]
    assert limpo == vpn.ler_openvpn(OVPN)[0]


def test_openvpn_mantem_o_necessario_e_protege_o_ipv6():
    limpo, host, porta, protocolo = vpn.ler_openvpn(OVPN)
    assert (host, porta, protocolo) == ("us.example.net", 1194, "udp")
    for linha in ("client", "remote us.example.net 1194", "<ca>", "</ca>", "block-ipv6", "script-security 1", "dev secops1",
                  f"auth-user-pass {vpn.CREDENCIAL}"):
        assert linha in limpo.splitlines()


@pytest.mark.parametrize("texto", ["", "oi", "client\n", OVPN + "<connection>\nremote x 1\n</connection>\n",
                                   OVPN + "<key>\nsem fim\n", OVPN.replace("us.example.net", "-x;id")])
def test_openvpn_invalido_e_recusado(texto):
    with pytest.raises(vpn.ErroVPN):
        vpn.ler_openvpn(texto)


@pytest.mark.parametrize("nome", ["", "../x", "a/b", "-x", ".x", "a b", "x" * 65, "a\n", "$(id)"])
def test_nome_de_perfil_invalido(nome):
    for acao in (vpn.validar_nome, vpn.remover, vpn.conectar, lambda n: vpn.importar(n, WG)):
        with pytest.raises(vpn.ErroVPN):
            acao(nome)


def test_importar_guarda_a_chave_so_para_o_root_e_o_indice_sem_ela():
    vpn.importar("US-1", WG)
    vpn.importar("CA-1", OVPN)
    arquivo = vpn.PERFIS / "US-1.conf"
    assert stat.S_IMODE(arquivo.stat().st_mode) == 0o600
    assert vpn.ler_wireguard(arquivo.read_text())["dns"] == ["10.2.0.1"]
    assert K not in vpn.INDICE.read_text()
    assert [(p["nome"], p["tipo"], p["pais"]) for p in ler_json(vpn.INDICE, [])] == \
        [("CA-1", "OpenVPN", "CA"), ("US-1", "WireGuard", "US")]


def test_importar_de_novo_com_outro_tipo_substitui():
    vpn.importar("US-1", WG)
    vpn.importar("US-1", OVPN)
    assert [p.name for p in vpn.PERFIS.iterdir()] == ["US-1.ovpn"]


@pytest.mark.parametrize("nome,pais", [("wg-US-FREE-12", "US"), ("CA-1", "CA"), ("us-free-3.protonvpn.udp", "US"),
                                       ("jp-free#4", "JP"), ("teste", "")])
def test_pais_pelo_nome(nome, pais):
    assert vpn.pais_do_nome(nome) == pais


def test_ordem_mais_rapido_primeiro_sem_resposta_depois_e_brasil_no_fim():
    perfis = [{"nome": n, "pais": p, "ms": ms} for n, p, ms in
              (("br", "BR", 5), ("x", "CH", None), ("ca", "CA", 95), ("us", "US", 88))]
    assert [p["nome"] for p in vpn.ordenar(perfis)] == ["us", "ca", "x", "br"]


def test_credencial_com_quebra_de_linha_e_recusada():
    with pytest.raises(vpn.ErroVPN):
        vpn.guardar_credencial("a\nb", "c")
    vpn.guardar_credencial("ana", "senha")
    assert vpn.CREDENCIAL.read_text() == "ana\nsenha\n"
    assert stat.S_IMODE(vpn.CREDENCIAL.stat().st_mode) == 0o600


# ---- vigia: a VPN morreu?

@pytest.fixture
def ligada(monkeypatch, emitidos):
    """VPN WireGuard ligada; devolve (sinal, derrubadas) para o teste controlar."""
    sinal, derrubadas = {"idade": 10}, []
    monkeypatch.setattr(vpn, "_ultimo_sinal", lambda: sinal["idade"])
    monkeypatch.setattr(vpn, "_derrubar", lambda: derrubadas.append(1))
    monkeypatch.setattr(vpn, "INTERFACE", "lo")          # uma interface que sempre existe
    monkeypatch.setattr(vpn, "_falhas", 0)
    vpn._publicar("ligada", nome="US-1", host="1.2.3.4", tipo="WireGuard")
    return sinal, derrubadas


def test_vpn_viva_nao_e_derrubada(ligada, emitidos):
    for _ in range(5):
        vpn.vigiar()
    assert ligada[1] == [] and emitidos == []


def test_vpn_morta_e_desfeita_e_avisa_uma_vez(ligada, emitidos):
    ligada[0]["idade"] = 999
    for _ in range(6):
        vpn.vigiar()
    assert ligada[1] == [1]
    assert len(emitidos) == 1 and "caiu" in emitidos[0][0]
    assert ler_json(vpn.ESTADO, {})["situacao"] == "caiu"


def test_falha_passageira_depois_de_suspender_nao_derruba(ligada, emitidos):
    ligada[0]["idade"] = 999
    vpn.vigiar()
    vpn.vigiar()
    ligada[0]["idade"] = 1
    vpn.vigiar()
    ligada[0]["idade"] = 999
    vpn.vigiar()
    assert ligada[1] == [] and emitidos == []


def test_interface_sumiu_avisa_na_hora(ligada, emitidos, monkeypatch):
    monkeypatch.setattr(vpn, "INTERFACE", "nao-existe0")
    vpn.vigiar()
    assert len(emitidos) == 1


def test_conexao_que_falha_desfaz_tudo(monkeypatch):
    derrubadas = []
    vpn.importar("US-1", WG)
    monkeypatch.setattr(vpn, "_derrubar", lambda: derrubadas.append(1))
    def falhar(_):
        raise vpn.ErroVPN("sem resposta")
    monkeypatch.setattr(vpn, "_ligar_wireguard", falhar)
    with pytest.raises(vpn.ErroVPN):
        vpn.conectar("US-1")
    assert len(derrubadas) == 2 and ler_json(vpn.ESTADO, {})["situacao"] == "desligada"
    with pytest.raises(vpn.ErroVPN):
        vpn.conectar_ultima()


# ---- arquivos .ovpn feitos para enganar o filtro

@pytest.mark.parametrize("ataque", [
    # O OpenVPN lê linhas em pedaços de 255 caracteres: o "</ca>" escondido fecharia o bloco só para ele.
    "<ca>\n" + "A" * 255 + "</ca>\nplugin /usr/lib/openvpn/x.so id\n</ca>\n",
    "<ca>\n-----BEGIN CERTIFICATE-----\n" + "A" * 255 + "</ca>\nplugin /x.so\n-----END CERTIFICATE-----\n</ca>\n",
    "<ca>\n-----BEGIN CERTIFICATE-----\n" + "A" * 300 + "\n-----END CERTIFICATE-----\n</ca>\n",
    "verify-x509-name " + "a" * 238 + "plugin /x.so\n",
    "<ca>\nABC\n</ca>\n",
])
def test_openvpn_nao_aceita_linha_longa_nem_bloco_que_nao_seja_chave(ataque):
    with pytest.raises(vpn.ErroVPN):
        vpn.ler_openvpn(OVPN + ataque)


def test_openvpn_descarta_o_texto_em_volta_do_certificado():
    bloco = "<cert>\nCertificate:\n    Issuer: CN=x\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n</cert>\n"
    limpo = vpn.ler_openvpn(OVPN + bloco)[0]
    assert "Issuer" not in limpo and limpo.count("QUJD") == 2
    chave = "<tls-crypt>\n#\n# 2048 bit\n#\n-----BEGIN OpenVPN Static key V1-----\n" + "0a" * 16 + "\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n"
    assert "0a" * 16 in vpn.ler_openvpn(OVPN + chave)[0]


# ---- a queda do OpenVPN também tem de ser percebida, e nunca prender a internet

def test_openvpn_sai_quando_o_servidor_some():
    limpo = vpn.ler_openvpn(OVPN + "persist-tun\nping-restart 60\nkeepalive 10 60\nping-exit 9999\n")[0].splitlines()
    assert "ping-exit 120" in limpo and "ping 15" in limpo
    assert 'pull-filter ignore "ping-restart"' in limpo and 'pull-filter ignore "ping-exit"' in limpo
    assert not {"persist-tun", "ping-restart 60", "keepalive 10 60", "ping-exit 9999"} & set(limpo)


def test_openvpn_preso_reconectando_conta_como_queda(emitidos, monkeypatch):
    monkeypatch.setattr(vpn, "_derrubar", lambda: None)
    monkeypatch.setattr(vpn, "_falhas", 0)
    monkeypatch.setattr(vpn, "INTERFACE_OPENVPN", "nao-existe1")
    monkeypatch.setattr(vpn, "rodar", lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""}))
    vpn._publicar("ligada", nome="US-1", host="1.2.3.4", tipo="OpenVPN")
    vpn.vigiar()
    assert emitidos == []          # pode ser só uma reconexão
    vpn.vigiar()
    vpn.vigiar()
    assert len(emitidos) == 1 and "caiu" in emitidos[0][0]


def test_openvpn_registra_o_dns_enviado_pelo_servidor():
    """Sem 'verb 3', o log não traz o DNS da VPN, e as consultas ficariam fora do túnel."""
    assert "verb 3" in vpn.ler_openvpn(OVPN + "verb 0\n")[0].splitlines()
