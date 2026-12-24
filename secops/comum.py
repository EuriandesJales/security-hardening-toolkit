"""Caminhos, configuração e gravação de arquivos usados por todas as peças."""
import fcntl
import json
import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

RUN = Path("/run/secops")
VAR = Path("/var/lib/secops")
ETC = Path("/etc/secops")
ADMIN = "/usr/local/sbin/secops-admin"

# Unidades nossas: só mensagens vindas delas são aceitas como avisos.
UNIDADE_COLETOR = "secops-coletor.service"
UNIDADE_AVISOS = "secops-avisos.service"
PREFIXO_SCAN = "secops-scan-"


def config():
    """Quem instalou: usuario, uid, gid e home."""
    return json.loads((ETC / "secops.json").read_text(encoding="utf-8"))


def estado_do_usuario():
    """Pasta da própria pessoa: histórico de avisos, quarentena e scans da pasta pessoal."""
    pasta = Path.home() / ".local/state/secops"
    pasta.mkdir(parents=True, exist_ok=True, mode=0o700)
    return pasta


def agora():
    return datetime.now().isoformat(timespec="seconds")


def ler_json(caminho, padrao):
    try:
        return json.loads(Path(caminho).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return padrao


def gravar_json(caminho, dados, uid=None, gid=None, modo=0o600):
    """Troca o arquivo de uma vez, para quem lê nunca ver um pela metade."""
    caminho = Path(caminho)
    fd, tmp = tempfile.mkstemp(dir=caminho.parent, prefix=".sht.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as arquivo:
            json.dump(dados, arquivo, ensure_ascii=False, indent=1)
            if uid is not None:
                os.fchown(arquivo.fileno(), uid, -1 if gid is None else gid)
            os.fchmod(arquivo.fileno(), modo)
        os.replace(tmp, caminho)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def gravar_para_usuario(caminho, dados):
    """Escrito pelo root, legível só por ele e por quem instalou."""
    cfg = config()
    gravar_json(caminho, dados, uid=cfg["uid"], gid=cfg["gid"], modo=0o400)


@contextmanager
def trava(caminho):
    """Impede que duas peças alterem o mesmo arquivo ao mesmo tempo."""
    with open(caminho, "w", encoding="utf-8") as arquivo:
        fcntl.flock(arquivo, fcntl.LOCK_EX)
        yield


def emitir(titulo, texto, urgencia="normal"):
    """Vai para o journal; o serviço de avisos transforma em notificação."""
    print(json.dumps({"secops": 1, "titulo": titulo, "texto": texto, "urgencia": urgencia},
                     ensure_ascii=False), flush=True)


def rodar(comando, **opcoes):
    """Roda um comando sem shell. Programa ausente vira código 127, não exceção."""
    opcoes.setdefault("capture_output", True)
    opcoes.setdefault("text", True)
    opcoes.setdefault("errors", "replace")
    opcoes.setdefault("env", {**os.environ, "LC_ALL": "C.UTF-8"})
    try:
        return subprocess.run(comando, check=False, **opcoes)
    except FileNotFoundError:
        return subprocess.CompletedProcess(comando, 127, "", f"{comando[0]}: programa ausente")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(comando, 124, "", f"{comando[0]}: demorou demais")


def novidades(caminho, itens):
    """Compara com o que já foi visto. Devolve (itens novos, é a primeira vez).

    O que some deixa de ser lembrado: se voltar, avisa de novo.
    """
    primeira = not Path(caminho).exists()
    vistos = set(ler_json(caminho, []))
    atuais = sorted(set(itens))
    gravar_json(caminho, atuais)
    return [i for i in atuais if i not in vistos], primeira


def sair(mensagem, codigo=1):
    print(mensagem, file=sys.stderr)
    raise SystemExit(codigo)
