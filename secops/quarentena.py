"""Quarentena na pasta do ClamTk (~/.clamtk/viruses), para os dois enxergarem os mesmos arquivos."""
import hashlib
import os
import shutil
import stat
from pathlib import Path

from .comum import agora, estado_do_usuario, gravar_json, ler_json, trava

# Uma caixa de e-mail inteira pode ser um arquivo só: isolar apagaria as mensagens da pessoa.
NUNCA_ISOLAR = (".thunderbird", ".mozilla-thunderbird", ".local/share/evolution", ".local/share/geary",
                ".var/app/org.mozilla.Thunderbird", ".var/app/org.gnome.Evolution", "snap/thunderbird", "Mail", ".mail",
                ".betterbird", ".claws-mail", ".sylpheed-2.0", ".mutt", ".local/share/local-mail", ".local/share/kmail2",
                ".local/share/akonadi", ".local/share/.local-mail.directory", ".var/app/org.kde.kmail2",
                ".var/app/eu.betterbird.Betterbird", ".var/app/org.claws_mail.Claws-Mail")


def _pasta():
    pasta = Path.home() / ".clamtk/viruses"
    pasta.mkdir(parents=True, exist_ok=True, mode=0o700)
    return pasta


def _arq_clamtk():
    return Path.home() / ".clamtk/restore"


def _arq_registro():
    return estado_do_usuario() / "quarentena.json"


def _trava(nome):
    """Duas verificações ao mesmo tempo não podem apagar a anotação uma da outra."""
    return trava(estado_do_usuario() / f"{nome}.lock")


def _arq_confiaveis():
    return estado_do_usuario() / "confiaveis.json"


def _arq_achados():
    return estado_do_usuario() / "achados.json"


def sha256(caminho):
    soma = hashlib.sha256()
    with open(caminho, "rb") as arquivo:
        while pedaco := arquivo.read(1 << 20):
            soma.update(pedaco)
    return soma.hexdigest()


def isola_sozinho(caminho):
    """Só isola sem perguntar o que está na pasta pessoal e não é correio."""
    try:
        relativo = Path(caminho).resolve().relative_to(Path.home().resolve())
    except ValueError:
        return False
    if relativo.suffix.lower() in (".eml", ".mbox", ".mbx") or {"Maildir", ".maildir"} & set(relativo.parts):
        return False
    return not any(relativo.is_relative_to(p) for p in NUNCA_ISOLAR)


# ---- arquivos que a pessoa restaurou ou mandou ignorar: vale para o conteúdo, não para o nome

def _confiar(soma):
    with _trava("confiaveis"):
        gravar_json(_arq_confiaveis(), sorted({*ler_json(_arq_confiaveis(), []), soma}))


def confiavel(caminho):
    confiaveis = ler_json(_arq_confiaveis(), [])
    try:
        return bool(confiaveis) and sha256(caminho) in confiaveis
    except OSError:
        return False


def isolar(caminho, virus=""):
    """Move para a quarentena, sem permissão de execução, e registra de onde veio."""
    with _trava("quarentena"):
        destino, soma, modo = _guardar(Path(caminho))
        origem = str(Path(caminho).absolute())
        _registrar(destino, origem, modo, virus)
        # O formato do ClamTk é soma:caminho:modo, então não comporta ':' no caminho.
        linhas = _linhas_clamtk()
        if not any(c in origem for c in ":\n") and soma not in {l.split(":")[0] for l in linhas}:
            _gravar_clamtk(linhas + [f"{soma}:{origem}:{modo}"])
    esquecer_achado(caminho)
    return destino


def _guardar(origem):
    """Move para a pasta da quarentena. Devolve (destino, soma, modo de antes)."""
    dados = os.lstat(origem)
    if not stat.S_ISREG(dados.st_mode):
        raise ValueError("Só arquivos comuns podem ser isolados.")
    soma, modo = sha256(origem), f"{stat.S_IMODE(dados.st_mode):03o}"
    destino, n = _pasta() / origem.name, 1
    while destino.exists():       # o ClamTk sobrescreveria um arquivo de mesmo nome
        destino = _pasta() / f"{origem.name}.{n}"
        n += 1
    shutil.move(origem, destino)
    destino.chmod(0o600)
    return destino, soma, modo


def _registrar(destino, origem, modo, virus):
    registro = ler_json(_arq_registro(), {})
    registro[destino.name] = {"origem": origem, "modo": modo, "virus": virus, "quando": agora()}
    gravar_json(_arq_registro(), registro)


# ---- quarentena dos scripts antigos

def _antigos():
    """Arquivos em ~/.quarantine, sem seguir links."""
    return [Path(pasta) / nome for pasta, _, nomes in os.walk(Path.home() / ".quarantine") for nome in sorted(nomes)
            if stat.S_ISREG(os.lstat(Path(pasta) / nome).st_mode)]


def quantos_antigos():
    return len(_antigos())


def importar_antiga():
    """Traz os arquivos de ~/.quarantine. Os scripts antigos não anotavam de onde cada um veio.

    Devolve (quantos vieram, nomes dos que falharam).
    """
    certos, falhas = 0, []
    for arquivo in _antigos():
        try:
            with _trava("quarentena"):
                destino, _, _ = _guardar(arquivo)
                _registrar(destino, "", "644", "")
        except (OSError, ValueError):
            falhas.append(arquivo.name)
            continue
        certos += 1
    return certos, falhas


def _linhas_clamtk():
    try:
        return [l for l in _arq_clamtk().read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    except OSError:
        return []


def _gravar_clamtk(linhas):
    tmp = _arq_clamtk().with_suffix(".sht")
    tmp.write_text("".join(l + "\n" for l in linhas), encoding="utf-8")
    tmp.replace(_arq_clamtk())


def listar():
    registro, clamtk = ler_json(_arq_registro(), {}), {}
    for linha in _linhas_clamtk():
        partes = linha.split(":")
        if len(partes) == 3:
            clamtk[partes[0]] = partes[1:]
    itens = []
    for arquivo in sorted(_pasta().iterdir()):
        if not arquivo.is_file() or arquivo.is_symlink():
            continue
        dados = registro.get(arquivo.name)
        if dados is None:         # isolado pelo próprio ClamTk
            origem, modo = clamtk.get(sha256(arquivo), ("", "644"))
            dados = {"origem": origem, "modo": modo, "virus": "", "quando": ""}
        itens.append({"nome": arquivo.name, **dados})
    return itens


def _esquecer(nome, soma):
    registro = ler_json(_arq_registro(), {})
    registro.pop(nome, None)
    gravar_json(_arq_registro(), registro)
    if soma and not any(sha256(a) == soma for a in _pasta().iterdir() if a.is_file()):
        _gravar_clamtk([l for l in _linhas_clamtk() if not l.startswith(soma + ":")])


def _achar(nome):
    for item in listar():
        if item["nome"] == nome:
            return _pasta() / nome, item
    raise ValueError("Esse arquivo não está mais na quarentena.")


def restaurar(nome):
    """Devolve ao lugar de origem. Nunca sobrescreve um arquivo que já exista lá."""
    with _trava("quarentena"):
        arquivo, item = _achar(nome)
        destino = Path(item["origem"]) if item["origem"] else Path.home() / nome
        if destino.exists() or destino.is_symlink():
            raise ValueError(f"Já existe um arquivo em {destino}. Mova-o antes de restaurar.")
        destino.parent.mkdir(parents=True, exist_ok=True)
        soma = sha256(arquivo)
        # Antes de devolver: senão a próxima verificação o levaria embora de novo.
        _confiar(soma)
        shutil.move(arquivo, destino)
        # Nada de setuid ou setgid na volta.
        destino.chmod(int(item["modo"], 8) & 0o777)
        _esquecer(nome, soma)
    return destino


def apagar(nome):
    with _trava("quarentena"):
        arquivo, _ = _achar(nome)
        soma = sha256(arquivo)
        arquivo.unlink()
        _esquecer(nome, soma)


# ---- achados que esperam uma decisão da pessoa (pendrive, correio)

def achados():
    return ler_json(_arq_achados(), [])


def guardar_achado(caminho, virus):
    with _trava("achados"):
        lista = [a for a in achados() if a["caminho"] != str(caminho)]
        lista.append({"caminho": str(caminho), "virus": virus, "quando": agora()})
        gravar_json(_arq_achados(), lista[-200:])


def esquecer_achado(caminho):
    with _trava("achados"):
        lista = achados()
        restantes = [a for a in lista if a["caminho"] != str(caminho)]
        if len(restantes) != len(lista):
            gravar_json(_arq_achados(), restantes)


def ignorar(caminho):
    """Tira da lista e não acusa mais este conteúdo."""
    try:
        _confiar(sha256(caminho))
    except OSError:
        pass                  # o pendrive já saiu: só some da lista
    esquecer_achado(caminho)
