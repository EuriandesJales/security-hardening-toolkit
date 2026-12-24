"""Transforma eventos importantes em notificações, e verifica pendrives ao conectar.

Roda como a pessoa, com leitura do journal. Se ninguém estiver na sessão, guarda e entrega depois.
"""
import html
import json
import os
import queue
import re
import select
import signal
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

from . import quarentena, scans
from .comum import ETC, PREFIXO_SCAN, UNIDADE_AVISOS, UNIDADE_COLETOR, agora, estado_do_usuario, gravar_json, rodar

HISTORICO_MAX = 500
LIMITE_PENDRIVE = 64 * 1024 ** 3      # acima disto a verificação levaria horas

I = re.I
# nome, título, quem escreve, texto, urgência, silêncio em segundos para repetições
REGRAS = [
    ("sudo", "Senha errada no sudo", {"sudo"},
     re.compile(r"authentication failure|incorrect password attempt|NOT in sudoers|command not allowed", I), "critical", 600),
    ("su", "Senha errada no su", {"su", "su-l"},
     re.compile(r"authentication failure|FAILED SU|incorrect password", I), "critical", 600),
    ("ssh", "Tentativa de entrar por SSH", {"sshd", "sshd-session"},
     re.compile(r"Failed password|Invalid user|authentication failure|maximum authentication attempts", I), "critical", 1800),
    ("ssh-ok", "Alguém entrou por SSH", {"sshd", "sshd-session"}, re.compile(r"^Accepted \w+ for "), "normal", 600),
    ("apparmor", "AppArmor bloqueou um programa", {"kernel", "audit"}, re.compile(r'apparmor="DENIED"', I), "low", 21600),
    ("selinux", "SELinux bloqueou um programa", {"kernel", "audit"}, re.compile(r"avc:\s+denied", I), "low", 21600),
    ("fail2ban", "Endereço bloqueado pelo fail2ban", {"fail2ban-server", "fail2ban", "fail2ban.actions"},
     re.compile(r"\bBan\s", I), "normal", 600),
]


def campo(entrada, nome):
    valor = entrada.get(nome, "")
    if isinstance(valor, list):       # o journal manda textos fora do comum como lista de bytes
        try:
            valor = bytes(valor).decode("utf-8", "replace")
        except (TypeError, ValueError):
            valor = str(valor)
    return valor if isinstance(valor, str) else str(valor)


def assunto(regra, texto):
    """O que torna duas mensagens 'a mesma', para não repetir o aviso."""
    if regra in ("apparmor", "selinux"):
        achado = re.search(r'\bcomm="([^"]+)"', texto)
        return achado[1] if achado else ""
    if regra.startswith("ssh"):
        achado = re.search(r"\b(\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:]+)\b", texto, I)
        return achado[1] if achado else ""
    return re.sub(r"\d+", "#", texto)[:80]


class Avisador:
    def __init__(self):
        self.pendentes = deque(maxlen=50)
        self.ultimos = {}             # chave -> [quando avisou, repetições caladas]
        self.arquivo = estado_do_usuario() / "avisos.jsonl"
        self.trava = threading.Lock()

    def _enviar(self, titulo, texto, urgencia):
        barramento = f"/run/user/{os.getuid()}/bus"
        if not os.path.exists(barramento):
            return False
        ambiente = {**os.environ, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={barramento}",
                    "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"}
        resposta = rodar(["notify-send", "--app-name=SecOps", f"--urgency={urgencia}", "--icon=security-high",
                          "--", titulo, html.escape(texto)], env=ambiente, timeout=10)
        return resposta.returncode == 0

    def avisar(self, titulo, texto, urgencia="normal"):
        texto = texto if len(texto) <= 300 else texto[:299] + "…"
        with self.trava:
            linha = json.dumps({"quando": agora(), "titulo": titulo, "texto": texto, "urgencia": urgencia},
                               ensure_ascii=False)
            linhas = self.arquivo.read_text(encoding="utf-8").splitlines() if self.arquivo.exists() else []
            self.arquivo.write_text("\n".join(linhas[-HISTORICO_MAX:] + [linha]) + "\n", encoding="utf-8")
            entregue = self._enviar(titulo, texto, urgencia)
            if not entregue:
                self.pendentes.append((titulo, texto, urgencia))
            gravar_json(estado_do_usuario() / "notificacao.json", {"funciona": entregue, "quando": agora()})

    def entregar_pendentes(self):
        with self.trava:
            while self.pendentes and self._enviar(*self.pendentes[0]):
                self.pendentes.popleft()

    def avaliar(self, entrada):
        texto, unidade = campo(entrada, "MESSAGE"), campo(entrada, "_SYSTEMD_UNIT")
        if not texto or unidade == UNIDADE_AVISOS:
            return
        # _SYSTEMD_UNIT é preenchido pelo sistema: outro programa não consegue se passar por nós.
        if unidade == UNIDADE_COLETOR or unidade.startswith(PREFIXO_SCAN):
            try:
                dados = json.loads(texto)
                if dados.get("secops") == 1:
                    self.avisar(str(dados["titulo"]), str(dados["texto"]), dados.get("urgencia", "normal"))
            except (ValueError, KeyError, AttributeError):
                pass
            return
        quem = campo(entrada, "SYSLOG_IDENTIFIER") or campo(entrada, "_COMM")
        for nome, titulo, autores, padrao, urgencia, silencio in REGRAS:
            if quem not in autores or not padrao.search(texto):
                continue
            # Qualquer programa pode escrever "sudo" no journal; só o do sistema vale.
            if campo(entrada, "_TRANSPORT") not in ("kernel", "audit") and campo(entrada, "_UID") != "0" \
                    and nome not in ("sudo", "su"):
                return
            chave, instante = f"{nome}|{assunto(nome, texto)}", time.monotonic()
            anterior = self.ultimos.get(chave)
            if anterior and instante - anterior[0] < silencio:
                anterior[1] += 1
                return
            repetidas = anterior[1] if anterior else 0
            self.ultimos[chave] = [instante, 0]
            if len(self.ultimos) > 1000:
                self.ultimos = {k: v for k, v in self.ultimos.items() if instante - v[0] < 21600}
            self.avisar(titulo, texto + (f" (mais {repetidas} desde o último aviso)" if repetidas else ""), urgencia)
            return


# ------------------------------------------------------------- pendrives
def _sem_escape(texto):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), texto).encode("latin-1", "replace").decode("utf-8", "replace")


def removivel(dispositivo, blocos=Path("/sys/class/block")):
    """Segue partições e discos cifrados até o aparelho, e vê se ele é USB ou removível."""
    pasta = blocos / os.path.basename(os.path.realpath(dispositivo))
    if not pasta.exists():
        return False
    escravos = list((pasta / "slaves").glob("*")) if (pasta / "slaves").is_dir() else []
    if escravos:
        return any(removivel(e.name, blocos) for e in escravos)
    real = pasta.resolve()
    if "/usb" in str(real):
        return True
    disco = real.parent if (real / "partition").exists() else real
    try:
        return (disco / "removable").read_text().strip() == "1"
    except OSError:
        return False


def montados(texto=None):
    """{ponto de montagem: dispositivo} dos aparelhos removíveis."""
    texto = Path("/proc/self/mountinfo").read_text(encoding="utf-8") if texto is None else texto
    pontos = {}
    for linha in texto.splitlines():
        antes, _, depois = linha.partition(" - ")
        campos, resto = antes.split(), depois.split()
        if len(campos) < 5 or len(resto) < 2 or not resto[1].startswith("/dev/"):
            continue
        ponto = _sem_escape(campos[4])
        # Um sistema instalado num disco USB não é um pendrive.
        if ponto in ("/", "/home", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/opt", "/srv"):
            continue
        pontos[ponto] = _sem_escape(resto[1])
    return pontos


def verificar_pendrive(ponto, dispositivo, avisador):
    nome = os.path.basename(ponto) or ponto
    try:
        uso = os.statvfs(ponto)
        if (uso.f_blocks - uso.f_bfree) * uso.f_frsize > LIMITE_PENDRIVE:
            avisador.avisar(f"Disco conectado: {nome}",
                            f"Tem dados demais para verificar sozinho. Se quiser: secops verificar '{ponto}'")
            return
        avisador.avisar(f"Verificando {nome}…", "Espere o resultado antes de abrir os arquivos.", "low")
        achados, completo = scans.verificar_pasta(ponto)
    except (scans.Incompleto, OSError) as motivo:
        avisador.avisar(f"Verificação incompleta: {nome}", f"Não dá para dizer que está limpo. {motivo}", "critical")
        return
    for caminho, virus in achados:
        quarentena.guardar_achado(caminho, virus)
    ainda_ali = montados().get(ponto) == dispositivo
    if achados:
        avisador.avisar(f"Vírus em {nome}", f"{len(achados)} arquivo(s) suspeito(s). Não os abra. "
                        "Para decidir o que fazer: secops, aba Quarentena.", "critical")
    elif not ainda_ali or not completo:
        motivo = "Ele foi retirado antes do fim." if not ainda_ali else "Alguns arquivos não puderam ser lidos."
        avisador.avisar(f"Verificação incompleta: {nome}", f"{motivo} Não dá para dizer que está limpo.", "critical")
    else:
        avisador.avisar(f"{nome}: nada encontrado", "O antivírus não reconheceu nenhuma ameaça.")


def vigiar_pendrives(avisador, parar):
    conhecidos = montados()
    with open("/proc/self/mountinfo", encoding="utf-8") as arquivo:
        sinal = select.poll()
        sinal.register(arquivo, select.POLLPRI | select.POLLERR)
        while not parar.is_set():
            sinal.poll(5000)
            atuais = montados()
            for ponto, dispositivo in atuais.items():
                if conhecidos.get(ponto) != dispositivo and removivel(dispositivo):
                    threading.Thread(target=verificar_pendrive, args=(ponto, dispositivo, avisador), daemon=True).start()
            conhecidos = atuais


# --------------------------------------------------------------- serviço
def seguir_journal(fila, parar, processo):
    cursor = None
    while not parar.is_set():
        comando = ["journalctl", "-f", "-o", "json", "--no-pager"]
        comando += [f"--after-cursor={cursor}"] if cursor else ["-n", "0"]
        try:
            with subprocess.Popen(comando, stdout=subprocess.PIPE, text=True, errors="replace") as leitor:
                processo["atual"] = leitor
                for linha in leitor.stdout:
                    try:
                        entrada = json.loads(linha)
                    except ValueError:
                        continue
                    cursor = entrada.get("__CURSOR", cursor)
                    fila.put(entrada)
        except OSError as erro:
            print(f"journalctl não iniciou: {erro}", flush=True)
        parar.wait(2)


def principal():
    parar, processo, fila = threading.Event(), {}, queue.Queue()
    avisador = Avisador()

    def terminar(*_):
        parar.set()
        if processo.get("atual"):
            processo["atual"].terminate()

    signal.signal(signal.SIGTERM, terminar)
    signal.signal(signal.SIGINT, terminar)
    threading.Thread(target=seguir_journal, args=(fila, parar, processo), daemon=True).start()
    if (ETC / "usb").exists():
        threading.Thread(target=vigiar_pendrives, args=(avisador, parar), daemon=True).start()
    while not parar.is_set():
        try:
            avisador.avaliar(fila.get(timeout=5))
        except queue.Empty:
            pass
        if avisador.pendentes:
            avisador.entregar_pendentes()
