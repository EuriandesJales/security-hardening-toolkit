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
