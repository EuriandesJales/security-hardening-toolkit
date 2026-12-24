import pytest

from secops import quarentena, scans


def test_clamscan_nome_com_dois_pontos():
    assert scans.interpretar_clamscan("/a/b: c.txt: Eicar FOUND\n/x: OK\n") == [("/a/b: c.txt", "Eicar")]


def test_rpm_e_dpkg_ignoram_configuracao_data_e_cache():
    saida = ("S.5....T.  c /etc/x\nS.5....T.    /usr/bin/ls\n??5??????   /usr/bin/cat\n.......T.    /usr/bin/y\n"
             ".M.......    /usr/bin/z\nS.5....T.    /usr/lib/__pycache__/a.pyc\nS.5....T.    /var/x\n")
    assert scans.interpretar_rpm_dpkg(saida) == ["/usr/bin/ls", "/usr/bin/cat", "/usr/bin/z"]


def test_programa_do_sistema_apagado_tambem_conta():
    assert scans.interpretar_rpm_dpkg("missing      /usr/bin/ls\nmissing   c /etc/x\n") == ["/usr/bin/ls"]


def test_pacman_so_conteudo():
    saida = ("warning: foo: /usr/bin/a (SHA256 checksum mismatch)\nwarning: foo: /usr/bin/b (Modification time mismatch)\n"
             "backup file: foo: /etc/c (SHA256 checksum mismatch)\n")
    assert scans.interpretar_pacman(saida) == ["/usr/bin/a"]


@pytest.fixture
def pasta(casa, monkeypatch):
    """Pasta Downloads com dois arquivos e um antivírus de mentira."""
    downloads = casa / "Downloads"
    downloads.mkdir()
    for nome in ("mau.exe", "bom.txt"):
        (downloads / nome).write_text(nome)
    resposta = {"rc": 0, "saida": "", "erro": ""}
    def rodar(comando, **_):
        if "clamscan" in comando:
            return type("R", (), {"returncode": resposta["rc"], "stdout": resposta["saida"], "stderr": resposta["erro"]})
        return type("R", (), {"returncode": 127, "stdout": "", "stderr": ""})
    monkeypatch.setattr(scans, "rodar", rodar)
    monkeypatch.setattr(scans.shutil, "which", lambda _: "/usr/bin/x")
    return downloads, resposta


def test_virus_em_downloads_e_isolado_e_avisa(pasta, emitidos):
    downloads, resposta = pasta
    resposta.update(rc=1, saida=f"{downloads}/mau.exe: Eicar FOUND\n")
    scans.executar("downloads")
    assert scans.resultado("downloads")["situacao"] == "achou"
    assert not (downloads / "mau.exe").exists() and (downloads / "bom.txt").exists()
    assert len(emitidos) == 1


def test_correio_suspeito_fica_no_lugar_e_espera_a_pessoa(pasta, casa, emitidos):
    correio = casa / ".thunderbird/a/Inbox"
    correio.parent.mkdir(parents=True)
    correio.write_text("cartas")
    pasta[1].update(rc=1, saida=f"{correio}: Phish FOUND\n")
    scans.executar("casa")
    assert correio.exists() and quarentena.achados()[0]["caminho"] == str(correio)


def test_sem_lista_de_virus_e_incompleto_e_nunca_limpo(pasta, emitidos):
    pasta[1].update(rc=2, erro="LibClamAV Error: cli_loaddbdir: No supported database files found in /var/lib/clamav")
    scans.executar("downloads")
    assert scans.resultado("downloads")["situacao"] == "incompleto"


def test_antivirus_interrompido_e_incompleto(pasta):
    pasta[1].update(rc=-9)
    scans.executar("downloads")
    assert scans.resultado("downloads")["situacao"] == "incompleto"


def test_servico_parado_no_meio_nao_fica_preso_em_rodando(pasta, monkeypatch):
    def parar():
        raise SystemExit(143)
    monkeypatch.setattr(scans, "downloads", parar)
    with pytest.raises(SystemExit):
        scans.executar("downloads")
    assert scans.resultado("downloads")["situacao"] == "incompleto"


def test_aviso_so_do_que_e_novo(isolado, emitidos):
    scans._so_novos("x", ["a"], "t")
    scans._so_novos("x", ["a"], "t")
    assert len(emitidos) == 1
    scans._so_novos("x", ["a", "b"], "t")
    assert len(emitidos) == 2


def test_suid_primeira_vez_registra_calado(isolado, emitidos, monkeypatch):
    lista = {"saida": "/usr/bin/sudo\n"}
    monkeypatch.setattr(scans, "rodar", lambda *a, **k: type("R", (), {"stdout": lista["saida"], "returncode": 1}))
    assert scans.suid()[0] == "limpo" and emitidos == []
    lista["saida"] += "/usr/bin/novo\n"
    assert scans.suid()[0] == "achou" and "/usr/bin/novo" in emitidos[0][1]


def test_suid_sem_resposta_e_incompleto(isolado, monkeypatch):
    monkeypatch.setattr(scans, "rodar", lambda *a, **k: type("R", (), {"stdout": "", "returncode": 127}))
    with pytest.raises(scans.Incompleto):
        scans.suid()


def test_scan_de_root_nao_roda_como_pessoa():
    with pytest.raises(SystemExit):
        scans.executar("suid")
    with pytest.raises(SystemExit):
        scans.executar("inventado")


# ---- nunca dizer "limpo" sem ter certeza

def test_arquivo_ilegivel_deixa_o_scan_incompleto(pasta):
    pasta[1].update(rc=2, erro="x: Permission denied")
    scans.executar("downloads")
    assert scans.resultado("downloads")["situacao"] == "incompleto"


@pytest.mark.parametrize("familia, nome", [("debian", "integridade"), ("fedora", "integridade"), ("arch", "integridade"),
                                           ("fedora", "chkrootkit")])
def test_verificador_que_falhou_e_incompleto(isolado, monkeypatch, familia, nome):
    monkeypatch.setattr(scans, "config", lambda: {"familia": familia})
    monkeypatch.setattr(scans.os, "geteuid", lambda: 0)
    monkeypatch.setattr(scans.shutil, "which", lambda _: "/usr/bin/x")
    monkeypatch.setattr(scans, "rodar", lambda *a, **k: type("R", (), {"returncode": 1, "stdout": "", "stderr": "db locked"}))
    scans.executar(nome)
    assert scans.resultado(nome)["situacao"] == "incompleto"


@pytest.mark.parametrize("familia, programa", [("debian", "dpkg"), ("fedora", "rpm"), ("opensuse", "rpm"), ("arch", "pacman")])
def test_integridade_usa_o_gerenciador_da_familia(monkeypatch, emitidos, familia, programa):
    """O pacote dpkg pode estar instalado em qualquer distro."""
    usados = []
    monkeypatch.setattr(scans, "config", lambda: {"familia": familia})
    monkeypatch.setattr(scans.shutil, "which", lambda _: "/usr/bin/x")
    def rodar(comando, **_):
        usados.append(comando[0])
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})
    monkeypatch.setattr(scans, "rodar", rodar)
    scans.integridade()
    assert usados == [programa]


def test_o_que_a_pessoa_restaurou_nao_e_acusado_de_novo(pasta, emitidos):
    downloads, resposta = pasta
    resposta.update(rc=1, saida=f"{downloads}/mau.exe: Falso FOUND\n")
    scans.executar("downloads")
    quarentena.restaurar("mau.exe")
    scans.executar("downloads")
    assert (downloads / "mau.exe").exists() and len(emitidos) == 1
    (downloads / "mau.exe").write_text("agora é outro")     # mudou: volta a valer o antivírus
    scans.executar("downloads")
    assert not (downloads / "mau.exe").exists()


def test_o_que_a_pessoa_mandou_ignorar_nao_volta(pasta, casa, emitidos):
    carta = casa / ".thunderbird/a/Inbox"
    carta.parent.mkdir(parents=True)
    carta.write_text("cartas")
    pasta[1].update(rc=1, saida=f"{carta}: Phish FOUND\n")
    scans.executar("casa")
    quarentena.ignorar(str(carta))
    scans.executar("casa")
    assert quarentena.achados() == [] and len(emitidos) == 1
