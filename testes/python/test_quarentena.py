import hashlib
import os
import stat

import pytest

from secops import quarentena as q


def criar(caminho, texto="virus", modo=0o755):
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(texto)
    caminho.chmod(modo)
    return caminho


def test_isolar_tira_do_lugar_e_a_permissao_de_execucao(casa):
    arquivo = criar(casa / "Downloads/jogo.exe")
    guardado = q.isolar(arquivo, "Eicar")
    assert not arquivo.exists()
    assert guardado == casa / ".clamtk/viruses/jogo.exe"
    assert stat.S_IMODE(guardado.stat().st_mode) == 0o600
    item = q.listar()[0]
    assert (item["origem"], item["virus"], item["modo"]) == (str(arquivo), "Eicar", "755")


def test_o_clamtk_recebe_a_linha_no_formato_dele(casa):
    arquivo = criar(casa / "a.exe")
    q.isolar(arquivo)
    soma = hashlib.sha256(b"virus").hexdigest()
    assert (casa / ".clamtk/restore").read_text() == f"{soma}:{arquivo}:755\n"


def test_caminho_com_dois_pontos_nao_estraga_o_arquivo_do_clamtk_e_volta_ao_lugar(casa):
    arquivo = criar(casa / "12:30.exe")
    q.isolar(arquivo)
    assert not (casa / ".clamtk/restore").exists()
    assert q.restaurar("12:30.exe") == arquivo


def test_dois_arquivos_de_mesmo_nome_nao_se_sobrescrevem(casa):
    q.isolar(criar(casa / "a/x.exe", "um"))
    q.isolar(criar(casa / "b/x.exe", "dois"))
    assert {i["origem"] for i in q.listar()} == {str(casa / "a/x.exe"), str(casa / "b/x.exe")}


def test_restaurar_devolve_conteudo_e_modo_sem_setuid(casa):
    arquivo = criar(casa / "x", modo=0o4755)
    q.isolar(arquivo)
    q.restaurar("x")
    assert arquivo.read_text() == "virus"
    assert stat.S_IMODE(arquivo.stat().st_mode) == 0o755
    assert q.listar() == []
    assert (casa / ".clamtk/restore").read_text() == ""


def test_restaurar_nunca_sobrescreve(casa):
    arquivo = criar(casa / "x")
    q.isolar(arquivo)
    arquivo.write_text("outro")
    with pytest.raises(ValueError):
        q.restaurar("x")
    assert arquivo.read_text() == "outro"
    assert len(q.listar()) == 1


def test_apagar_um_de_dois_iguais_mantem_a_linha_do_outro(casa):
    q.isolar(criar(casa / "a/x"))
    q.isolar(criar(casa / "b/x"))
    q.apagar("x")
    assert len(q.listar()) == 1
    assert (casa / ".clamtk/restore").read_text() != ""
    q.apagar("x.1")
    assert (casa / ".clamtk/restore").read_text() == ""


def test_link_nao_e_isolado(casa):
    alvo = criar(casa / "importante")
    (casa / "link").symlink_to(alvo)
    with pytest.raises(ValueError):
        q.isolar(casa / "link")
    assert alvo.exists()


@pytest.mark.parametrize("nome", ["../../importante", "/etc/passwd", "nao-existe"])
def test_nome_de_fora_da_quarentena_e_recusado(casa, nome):
    criar(casa / "importante")
    for acao in (q.restaurar, q.apagar):
        with pytest.raises(ValueError):
            acao(nome)
    assert (casa / "importante").exists()


def test_arquivo_isolado_pelo_clamtk_tambem_aparece_e_volta(casa):
    guardado = criar(casa / ".clamtk/viruses/y", modo=0o600)
    (casa / ".clamtk/restore").write_text(f"{q.sha256(guardado)}:{casa}/docs/y:644\n")
    assert q.listar()[0]["origem"] == f"{casa}/docs/y"
    assert q.restaurar("y") == casa / "docs/y"


def test_so_isola_sozinho_na_pasta_pessoal_e_nunca_correio(casa):
    assert q.isola_sozinho(casa / "Downloads/x")
    assert not q.isola_sozinho(casa / ".thunderbird/abc/Mail/Inbox")
    assert not q.isola_sozinho("/usr/bin/x")
    (casa / "atalho").symlink_to("/usr/bin")
    assert not q.isola_sozinho(casa / "atalho/x")


def test_achado_some_da_lista_quando_e_isolado(casa):
    arquivo = criar(casa / "x")
    q.guardar_achado(arquivo, "Eicar")
    q.guardar_achado(arquivo, "Eicar")
    assert len(q.achados()) == 1
    q.isolar(arquivo)
    assert q.achados() == []


# ---- quarentena dos scripts antigos

def test_importar_antiga_traz_tudo_e_a_origem_fica_desconhecida(casa):
    criar(casa / ".quarantine/clamav/a.exe", "a")
    criar(casa / ".quarantine/b.exe", "b")
    assert q.quantos_antigos() == 2
    assert q.importar_antiga() == (2, [])
    itens = {i["nome"]: i for i in q.listar()}
    assert set(itens) == {"a.exe", "b.exe"}
    assert all(i["origem"] == "" for i in itens.values())
    assert all(stat.S_IMODE((casa / ".clamtk/viruses" / n).stat().st_mode) == 0o600 for n in itens)
    assert q.quantos_antigos() == 0


def test_importado_volta_para_a_pasta_pessoal_e_sem_poder_executar(casa):
    criar(casa / ".quarantine/clamav/a.exe", modo=0o755)
    q.importar_antiga()
    assert q.restaurar("a.exe") == casa / "a.exe"
    assert not os.access(casa / "a.exe", os.X_OK)


def test_importar_antiga_nao_mistura_nomes_iguais_nem_segue_links(casa):
    criar(casa / ".quarantine/a/x", "um")
    criar(casa / ".quarantine/b/x", "dois")
    alvo = criar(casa / "importante")
    (casa / ".quarantine/link").symlink_to(alvo)
    fora = criar(casa / "fora/z").parent
    (casa / ".quarantine/pasta").symlink_to(fora)
    certos, _ = q.importar_antiga()
    assert certos == 2
    assert alvo.exists() and (fora / "z").exists()


def test_sem_quarentena_antiga_nao_ha_nada_a_importar(casa):
    assert q.quantos_antigos() == 0
    assert q.importar_antiga() == (0, [])


@pytest.mark.parametrize("correio", [
    "Maildir/cur/1", ".maildir/new/1", "Correio/Maildir/cur/1", ".claws-mail/x", ".local/share/local-mail/inbox/cur/1",
    ".local/share/akonadi/file_db_data/1", ".local/share/kmail2/x", ".betterbird/a/Inbox", "Documentos/carta.eml", "backup.mbox",
])
def test_correio_de_qualquer_programa_nunca_e_isolado_sozinho(casa, correio):
    assert not q.isola_sozinho(casa / correio)


def test_soma_funciona_em_python_antigo(casa, monkeypatch):
    monkeypatch.delattr(hashlib, "file_digest", raising=False)     # só existe a partir do 3.11
    arquivo = criar(casa / "x", "virus" * 1000)
    assert q.sha256(arquivo) == hashlib.sha256(b"virus" * 1000).hexdigest()


def test_isolar_ao_mesmo_tempo_nao_perde_nenhum(casa):
    from concurrent.futures import ThreadPoolExecutor
    arquivos = [criar(casa / f"p{i}/igual.exe", f"virus{i}") for i in range(24)]
    with ThreadPoolExecutor(8) as varios:
        list(varios.map(q.isolar, arquivos))
    assert sorted(i["origem"] for i in q.listar()) == sorted(map(str, arquivos))
