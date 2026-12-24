"""Quais portas estão abertas, por qual programa, e o que é novidade."""
import ipaddress
import os
import pwd
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .comum import RUN, VAR, agora, emitir, gravar_json, gravar_para_usuario, ler_json, rodar, trava

ARQ_ESTADO = VAR / "portas.json"
ARQ_TRAVA = VAR / "portas.lock"
ARQ_ATUAL = RUN / "portas.json"


@dataclass
class Porta:
    numero: int
    tipo: str          # tcp ou udp
    alcance: str       # "rede" ou "local"
    programa: str
    exe: str = ""
    pid: int = 0
    usuario: str = "?"
    servico: str = ""
    temporaria: bool = False

    @property
    def id(self):
        """Programa + tipo + número + alcance. Nas portas temporárias, o número não conta."""
        numero = "*" if self.temporaria else self.numero
        return f"{_sem_versao(self.exe) or self.programa}|{self.tipo}|{numero}|{self.alcance}"


def _sem_versao(exe):
    """Uma atualização muda a pasta da versão, mas o programa é o mesmo."""
    exe = re.sub(r"/[^/]*\d+\.\d+[^/]*(?=/)", "/*", exe)
    return re.sub(r"^(/tmp/\.mount_[^/]*)[^/]{6}/", r"\1*/", exe)   # AppImage


def separar_endereco(texto):
    """'[::]:22' -> ('::', 22). Aceita '*' e '%interface'."""
    endereco, _, numero = texto.rpartition(":")
    return endereco.strip("[]"), int(numero)


def alcance_de(endereco):
    sem_interface, _, interface = endereco.partition("%")
    sem_interface = sem_interface.strip("[]")
    if interface.strip("]") == "lo":
        return "local"
    try:
        ip = ipaddress.ip_address(sem_interface)
    except ValueError:
        return "rede"          # '*' ou algo desconhecido: na dúvida, trate como exposta
    mapeado = getattr(ip, "ipv4_mapped", None)
    return "local" if (mapeado or ip).is_loopback else "rede"


def faixa_temporaria():
    try:
        inicio, fim = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(inicio), int(fim)
    except (OSError, ValueError):
        return 32768, 60999


def _processo(pid):
    """(caminho do programa, usuário, serviço) de um processo."""
    exe = usuario = servico = ""
    try:
        exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        pass
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        try:
            usuario = pwd.getpwuid(uid).pw_name
        except KeyError:
            usuario = str(uid)
        grupo = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
        unidades = re.findall(r"([^/\n]+\.service)", grupo)
        servico = unidades[-1] if unidades else ""
    except OSError:
        pass
    return exe, usuario or "?", servico


def interpretar(saida_ss, faixa, processo=_processo):
    """Transforma a saída de 'ss -H -tulpn' em portas, uma por identidade."""
    portas = {}
    for linha in saida_ss.splitlines():
        campos = linha.split(None, 6)
        if len(campos) < 6 or campos[0] not in ("tcp", "udp"):
            continue
        try:
            endereco, numero = separar_endereco(campos[4])
        except ValueError:
            continue
        resto = campos[6] if len(campos) > 6 else ""
        donos = re.findall(r'\("((?:[^"\\]|\\.)*)",pid=(\d+)', resto) or [("(kernel)", "0")]
        for nome, pid in donos:
            pid = int(pid)
            exe, usuario, servico = processo(pid) if pid else ("", "root", "")
            porta = Porta(numero, campos[0], alcance_de(endereco), nome, exe, pid, usuario, servico,
                          temporaria=faixa[0] <= numero <= faixa[1])
            portas.setdefault(porta.id, porta)
    return sorted(portas.values(), key=lambda p: (p.alcance != "rede", p.numero, p.tipo))


def comparar(portas, estado, primeira_vez, quando):
    """Atualiza o estado com o que apareceu e devolve os avisos (título, texto, urgência).

    Cada porta avisa uma vez. As que só este computador alcança nunca avisam.
    """
    novas = [p for p in portas if p.id not in estado]
    donos = {}
    for chave in estado:
        programa, tipo, numero, alcance = chave.rsplit("|", 3)
        if numero != "*":
            donos.setdefault((tipo, numero, alcance), programa)
    avisos, simples = [], []
    for p in novas:
        estado[p.id] = {"situacao": "nova" if p.alcance == "rede" else "local", "visto": quando}
        if p.alcance != "rede" or primeira_vez:
            continue
        anterior = donos.get((p.tipo, str(p.numero), p.alcance))
        if anterior and not p.temporaria:
            avisos.append((f"Outro programa assumiu a porta {p.numero}",
                           f"Antes: {anterior}. Agora: {p.exe or p.programa} ({p.usuario}).", "critical"))
        else:
            simples.append(p)
    if primeira_vez:
        total = sum(p.alcance == "rede" for p in portas)
        if total:
            avisos.append(("SecOps em funcionamento",
                           f"{total} portas para revisar. Abra o terminal e rode: secops", "normal"))
    elif len(simples) > 3:
        nomes = ", ".join(sorted({p.programa for p in simples}))
        avisos.append((f"{len(simples)} portas novas", f"{nomes}. Para revisar: secops", "normal"))
    else:
        for p in simples:
            numero = "temporária" if p.temporaria else p.numero
            avisos.append((f"Porta nova: {numero}/{p.tipo}",
                           f"{p.programa} ({p.usuario}) aceita conexões da rede. Para revisar: secops", "normal"))
    return avisos


def coletar():
    """Um ciclo do coletor: lê, compara, avisa e publica para a tela."""
    resposta = rodar(["ss", "-H", "-tulpn"], timeout=20)
    if resposta.returncode != 0:
        print(f"ss falhou: {resposta.stderr.strip()}", flush=True)
        return
    portas = interpretar(resposta.stdout, faixa_temporaria())
    with trava(ARQ_TRAVA):
        primeira = not ARQ_ESTADO.exists()
        estado = ler_json(ARQ_ESTADO, {})
        avisos = comparar(portas, estado, primeira, agora())
        gravar_json(ARQ_ESTADO, estado)
    publicar(portas, estado)
    for aviso in avisos:
        emitir(*aviso)


def publicar(portas, estado):
    lista = [{**asdict(p), "id": p.id, "situacao": estado[p.id]["situacao"]} for p in portas]
    gravar_para_usuario(ARQ_ATUAL, {"quando": agora(), "portas": lista})


def marcar(ids, situacao):
    """ids=None marca todas as que ainda são novas."""
    with trava(ARQ_TRAVA):
        estado = ler_json(ARQ_ESTADO, {})
        for chave, dados in estado.items():
            if (chave in ids) if ids is not None else dados["situacao"] == "nova":
                dados["situacao"] = situacao
        gravar_json(ARQ_ESTADO, estado)
    atual = ler_json(ARQ_ATUAL, None)
    if atual:
        for p in atual["portas"]:
            p["situacao"] = estado.get(p["id"], p)["situacao"]
        gravar_para_usuario(ARQ_ATUAL, atual)


def pacote_de(exe):
    """Qual pacote do sistema trouxe este programa, se algum."""
    if not exe:
        return ""
    for comando in (["dpkg-query", "-S", exe], ["rpm", "-qf", "--qf", "%{NAME}", exe], ["pacman", "-Qoq", exe]):
        resposta = rodar(comando, timeout=10)
        if resposta.returncode == 0 and resposta.stdout.strip():
            texto = resposta.stdout.strip().splitlines()[0]
            return texto.split(":")[0] if comando[0] == "dpkg-query" else texto
    return ""
