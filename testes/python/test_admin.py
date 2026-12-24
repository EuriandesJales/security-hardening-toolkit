import pytest

from secops import admin


@pytest.fixture
def comandos(monkeypatch, tmp_path):
    """Registra os comandos em vez de rodar. O SSH está na porta 2222."""
    feitos = []
    def rodar(comando, **_):
        saida = "port 2222\n" if comando[0] == "sshd" else ""
        if comando[0] in ("ufw", "systemctl") and "show" not in comando:
            feitos.append(" ".join(comando))
        return type("R", (), {"returncode": 0, "stdout": saida, "stderr": ""})
    monkeypatch.setattr(admin, "rodar", rodar)
    monkeypatch.setattr(admin.os, "geteuid", lambda: 0)
    monkeypatch.setattr(admin.time, "sleep", lambda _: None)
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    return feitos


@pytest.mark.parametrize("argumentos", [
    [], ["inventada"], ["porta-abrir"], ["porta-abrir", "80"], ["porta-abrir", "0/tcp"], ["porta-abrir", "99999/tcp"],
    ["porta-abrir", "80/tcp; id"], ["porta-abrir", "80/tcp\n"], ["porta-abrir", "--force"], ["porta-abrir", "80/tcp", "81/tcp"],
    ["scan-rodar", "../x"], ["scan-agendar", "casa", "seg", "25:00"], ["scan-agendar", "casa", "x", "12:00"],
    ["scan-agendar", "casa", "seg", "12:00\nExecStart=id"], ["vpn-ao-ligar", "talvez"], ["vpn-conectar", "../../x"],
])
def test_valor_invalido_nao_executa_nada(comandos, argumentos):
    with pytest.raises(SystemExit) as saida:
        admin.principal(argumentos)
    assert saida.value.code and comandos == []


def test_sem_root_nada_acontece(comandos, monkeypatch):
    monkeypatch.setattr(admin.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit):
        admin.principal(["porta-abrir", "80/tcp"])
    assert comandos == []


def test_abrir_tira_o_bloqueio_antes(comandos):
    admin.principal(["porta-abrir", "80/tcp"])
    assert comandos.index("ufw --force delete deny 80/tcp") < comandos.index("ufw allow 80/tcp comment secops")


def test_abrir_o_ssh_mantem_o_limite_de_tentativas(comandos):
    admin.principal(["porta-abrir", "2222/tcp"])
    assert "ufw limit 2222/tcp comment secops" in comandos


def test_bloquear_vem_antes_das_outras_regras(comandos):
    admin.principal(["porta-bloquear", "80/udp"])
    assert "ufw prepend deny 80/udp comment secops" in comandos


def test_bloquear_o_ssh_exige_confirmacao_e_nao_tira_a_regra_dele(comandos):
    with pytest.raises(SystemExit) as saida:
        admin.principal(["porta-bloquear", "2222/tcp"])
    assert saida.value.code == 3 and comandos == []
    admin.principal(["porta-bloquear", "2222/tcp", "--mesmo-sendo-ssh"])
    assert "ufw prepend deny 2222/tcp comment secops" in comandos


def test_porta_da_conexao_ssh_atual_tambem_conta(comandos, monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "1.1.1.1 5 2.2.2.2 2200")
    with pytest.raises(SystemExit):
        admin.principal(["porta-bloquear", "2200/tcp"])
    assert comandos == []


@pytest.mark.parametrize("sshd, ss", [
    ("Port 2222\nAddressFamily any\n", ""),                                             # OpenSSH novo
    ("", 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'),          # sshd -T sem resposta
])
def test_porta_do_ssh_e_reconhecida_em_qualquer_versao(comandos, monkeypatch, sshd, ss):
    original = admin.rodar
    def rodar(comando, **opcoes):
        if comando[0] in ("sshd", "ss"):
            return type("R", (), {"returncode": 0, "stdout": {"sshd": sshd, "ss": ss}[comando[0]], "stderr": ""})
        return original(comando, **opcoes)
    monkeypatch.setattr(admin, "rodar", rodar)
    with pytest.raises(SystemExit) as saida:
        admin.principal(["porta-bloquear", "2222/tcp"])
    assert saida.value.code == 3 and comandos == []


@pytest.mark.parametrize("vazio", [False, True])
def test_bloquear_funciona_no_ufw_antigo_do_fedora(comandos, monkeypatch, vazio):
    """O 0.35 não tem 'prepend', e 'insert 1' falha quando ainda não há regras."""
    original = admin.rodar
    def rodar(comando, **opcoes):
        resposta = original(comando, **opcoes)
        if comando[:2] == ["ufw", "prepend"] or (vazio and comando[:2] == ["ufw", "insert"]):
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": "ERROR"})
        return resposta
    monkeypatch.setattr(admin, "rodar", rodar)
    admin.principal(["porta-bloquear", "80/tcp"])
    assert ("ufw deny 80/tcp comment secops" if vazio else "ufw insert 1 deny 80/tcp comment secops") in comandos


def test_regra_padrao_no_ssh_tambem_exige_confirmacao(comandos):
    with pytest.raises(SystemExit) as saida:
        admin.principal(["porta-padrao", "2222/tcp"])
    assert saida.value.code == 3 and comandos == []
    admin.principal(["porta-padrao", "2222/tcp", "--mesmo-sendo-ssh"])
    assert "ufw --force delete limit 2222/tcp" in comandos


@pytest.fixture
def ufw(comandos, monkeypatch):
    """Respostas do ufw para as conferências depois da ação."""
    respostas = {"status": "Status: active\n", "added": ""}
    original = admin.rodar
    def rodar(comando, **opcoes):
        if comando[:2] == ["ufw", "status"]:
            return type("R", (), {"returncode": 0, "stdout": respostas["status"], "stderr": ""})
        if comando[:3] == ["ufw", "show", "added"]:
            return type("R", (), {"returncode": 0, "stdout": respostas["added"], "stderr": ""})
        return original(comando, **opcoes)
    monkeypatch.setattr(admin, "rodar", rodar)
    return respostas


def test_nao_promete_bloqueio_com_o_firewall_desligado(ufw, capsys):
    admin.principal(["porta-bloquear", "80/tcp"])
    assert "desligado" not in capsys.readouterr().out
    ufw["status"] = "Status: inactive\n"
    admin.principal(["porta-bloquear", "80/tcp"])
    assert "firewall está desligado" in capsys.readouterr().out


def test_regra_padrao_conta_as_regras_que_sobraram(ufw, capsys):
    ufw["added"] = "Added user rules:\nufw allow 8080\nufw allow 80801/tcp\n"
    admin.principal(["porta-padrao", "8080/tcp"])
    saida = capsys.readouterr().out
    assert "ufw allow 8080\n" in saida and "80801" not in saida


def test_porta_do_docker_passa_por_fora_do_firewall(ufw, capsys):
    from secops import portas
    portas.gravar_para_usuario(portas.ARQ_ATUAL, {"portas": [{"numero": 80, "tipo": "tcp", "programa": "docker-proxy"}]})
    admin.principal(["porta-bloquear", "80/tcp"])
    assert "Docker" in capsys.readouterr().out
