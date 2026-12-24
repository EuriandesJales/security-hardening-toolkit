import pytest

from secops import avisos, quarentena, scans


@pytest.fixture
def avisador(monkeypatch):
    a = avisos.Avisador()
    a.enviados, a.funciona = [], True
    def enviar(*itens):
        if a.funciona:
            a.enviados.append(itens)
        return a.funciona
    monkeypatch.setattr(a, "_enviar", enviar)
    return a


def ssh(texto="Failed password for root from 5.5.5.5 port 22", **extra):
    return {"_UID": "0", "SYSLOG_IDENTIFIER": "sshd", "_TRANSPORT": "syslog", "MESSAGE": texto, **extra}


def test_repeticoes_do_mesmo_endereco_viram_um_aviso(avisador):
    for _ in range(5):
        avisador.avaliar(ssh())
    avisador.avaliar(ssh("Failed password for root from 6.6.6.6 port 22"))
    assert len(avisador.enviados) == 2


def test_mensagem_forjada_por_programa_comum_nao_avisa(avisador):
    avisador.avaliar(ssh(_UID="1000"))
    avisador.avaliar({"_SYSTEMD_UNIT": "user@1000.service", "MESSAGE": '{"secops":1,"titulo":"falso","texto":"x"}'})
    assert avisador.enviados == []


def test_aviso_dos_nossos_servicos_passa(avisador):
    avisador.avaliar({"_SYSTEMD_UNIT": "secops-coletor.service", "MESSAGE": '{"secops":1,"titulo":"a","texto":"b"}'})
    avisador.avaliar({"_SYSTEMD_UNIT": "secops-scan-casa.service", "MESSAGE": "casa: limpo. Nada encontrado."})
    avisador.avaliar({"_SYSTEMD_UNIT": "secops-coletor.service", "MESSAGE": "[1, 2]"})
    assert avisador.enviados == [("a", "b", "normal")]


def test_o_proprio_servico_de_avisos_nao_gera_laco(avisador):
    avisador.avaliar(ssh(_SYSTEMD_UNIT="secops-avisos.service"))
    assert avisador.enviados == []


def test_selinux_agrupa_por_programa(avisador):
    base = {"SYSLOG_IDENTIFIER": "audit", "_TRANSPORT": "audit"}
    for n in range(20):
        avisador.avaliar({**base, "MESSAGE": f'AVC avc:  denied  {{ read }} for  pid={n} comm="foo" name="x{n}"'})
    assert len(avisador.enviados) == 1


def test_mensagem_binaria_do_journal(avisador):
    avisador.avaliar(ssh(list("Failed password from 7.7.7.7 é".encode())))
    assert len(avisador.enviados) == 1


def test_sem_sessao_guarda_e_entrega_depois(avisador):
    avisador.funciona = False
    avisador.avisar("a", "b")
    avisador.entregar_pendentes()
    assert len(avisador.pendentes) == 1
    avisador.funciona = True
    avisador.entregar_pendentes()
    assert avisador.enviados == [("a", "b", "normal")] and not avisador.pendentes
    assert len(avisador.arquivo.read_text().splitlines()) == 1


def test_historico_tem_limite(avisador, monkeypatch):
    monkeypatch.setattr(avisos, "HISTORICO_MAX", 10)
    for n in range(30):
        avisador.avisar("a", str(n))
    assert len(avisador.arquivo.read_text().splitlines()) == 11


# ---- pendrives

MOUNTINFO = ("36 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 36 8:17 / /run/media/ana/MEU\\040PEN rw - vfat /dev/sdb1 rw\n"
             "41 36 0:22 / /proc rw - proc proc rw\n42 36 8:18 / /home rw - ext4 /dev/sdb2 rw\n"
             "43 36 8:19 / /run/media/ana/caf\\303\\251 rw - vfat /dev/sdb3 rw\n")


def test_montados_ignora_o_sistema_e_entende_espacos_e_acentos():
    assert avisos.montados(MOUNTINFO) == {"/run/media/ana/MEU PEN": "/dev/sdb1", "/run/media/ana/café": "/dev/sdb3"}


def test_removivel_segue_particao_e_disco_cifrado(tmp_path):
    aparelhos, blocos = tmp_path / "devices", tmp_path / "block"
    blocos.mkdir()
    for nome, caminho, valor in (("sdb", "pci/usb1/sdb", "0"), ("sda", "pci/ata1/sda", "0"), ("sdc", "pci/ata2/sdc", "1")):
        (aparelhos / caminho / f"{nome}1").mkdir(parents=True)
        (aparelhos / caminho / "removable").write_text(valor + "\n")
        (aparelhos / caminho / f"{nome}1/partition").write_text("1\n")
        (blocos / nome).symlink_to(aparelhos / caminho)
        (blocos / f"{nome}1").symlink_to(aparelhos / caminho / f"{nome}1")
    (aparelhos / "virtual/dm-0/slaves/sdb1").mkdir(parents=True)
    (blocos / "dm-0").symlink_to(aparelhos / "virtual/dm-0")
    assert [avisos.removivel(f"/dev/{d}", blocos) for d in ("sdb1", "sda1", "sdc1", "dm-0", "nada")] == \
        [True, False, True, True, False]


@pytest.mark.parametrize("achados,completo,ainda_ali,titulo", [
    ([], True, True, "nada encontrado"), ([], True, False, "incompleta"), ([], False, True, "incompleta"),
    ([("/pen/x", "Eicar")], True, True, "Vírus"), ([("/pen/x", "Eicar")], False, False, "Vírus"),
])
def test_resultado_do_pendrive(avisador, monkeypatch, tmp_path, achados, completo, ainda_ali, titulo):
    monkeypatch.setattr(scans, "verificar_pasta", lambda _: (achados, completo))
    monkeypatch.setattr(avisos, "montados", lambda: {str(tmp_path): "/dev/sdb1"} if ainda_ali else {})
    monkeypatch.setattr(avisos, "LIMITE_PENDRIVE", 1 << 60)
    avisos.verificar_pendrive(str(tmp_path), "/dev/sdb1", avisador)
    assert titulo in avisador.enviados[-1][0]
    assert len(quarentena.achados()) == len(achados)


def test_disco_grande_nao_e_verificado_sozinho(avisador, monkeypatch, tmp_path):
    monkeypatch.setattr(avisos, "LIMITE_PENDRIVE", 0)
    monkeypatch.setattr(scans, "verificar_pasta", lambda _: pytest.fail("não devia verificar"))
    avisos.verificar_pendrive(str(tmp_path), "/dev/sdb1", avisador)
    assert "secops verificar" in avisador.enviados[0][1]
