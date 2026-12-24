"""Verificações agendadas. Cada uma roda num serviço próprio do systemd."""
import os
import re
import shutil
import time
from pathlib import Path

from . import quarentena
from .comum import (VAR, agora, config, emitir, estado_do_usuario, gravar_json, gravar_para_usuario, ler_json, novidades,
                    rodar, sair)

# nome: (descrição, roda como root)
SCANS = {
    "downloads": ("Pasta Downloads", False),
    "casa": ("Pasta pessoal completa", False),
    "rkhunter": ("Rootkits (rkhunter)", True),
    "chkrootkit": ("Rootkits (chkrootkit)", True),
    "integridade": ("Arquivos dos pacotes", True),
    "suid": ("Programas com permissão especial", True),
}
# Pastas que só trariam lentidão ou achados repetidos.
IGNORAR_EM_CASA = (".clamtk", ".quarantine", ".cache", ".local/share/containers", ".local/share/flatpak/repo")


class Incompleto(Exception):
    """O scan não chegou ao fim. Nunca tratar como limpo."""


# ------------------------------------------------------------- antivírus
def pasta_downloads():
    resposta = rodar(["xdg-user-dir", "DOWNLOAD"])
    pasta = Path(resposta.stdout.strip()) if resposta.returncode == 0 and resposta.stdout.strip() else None
    if pasta is None or pasta == Path.home():
        pasta = Path.home() / "Downloads"
    return pasta


def interpretar_clamscan(saida):
    """Linhas 'CAMINHO: NOME FOUND' -> [(caminho, nome)]."""
    achados = []
    for linha in saida.splitlines():
        if linha.endswith(" FOUND"):
            caminho, _, nome = linha.removesuffix(" FOUND").rpartition(": ")
            if caminho:
                achados.append((caminho, nome))
    return achados


def verificar_pasta(pasta, ignorar=()):
    """Devolve (achados, completo)."""
    if shutil.which("clamscan") is None:
        raise Incompleto("O ClamAV não está instalado.")
    comando = ["nice", "-n", "19", "clamscan", "--recursive", "--infected", "--no-summary", "--stdout",
               "--max-filesize=200M", "--max-scansize=400M"]
    comando += [f"--exclude-dir=^{re.escape(str(Path(pasta) / p))}(/|$)" for p in ignorar]
    resposta = rodar(comando + ["--", str(pasta)])
    if resposta.returncode not in (0, 1, 2):
        raise Incompleto("O antivírus foi interrompido.")
    # Código 2 inclui "não consegui ler um arquivo": o que foi achado vale, mas não dá para dizer "limpo".
    achados = interpretar_clamscan(resposta.stdout)
    if resposta.returncode == 2 and not achados and "database" in resposta.stderr.lower():
        raise Incompleto("O antivírus ainda não baixou a lista de vírus. Tente mais tarde.")
    return [a for a in achados if not quarentena.confiavel(a[0])], resposta.returncode != 2


def _antivirus(pasta, ignorar=()):
    if not Path(pasta).is_dir():
        raise Incompleto(f"A pasta {pasta} não existe.")
    achados, completo = verificar_pasta(pasta, ignorar)
    isolados, itens = 0, []
    for caminho, virus in achados:
        if quarentena.isola_sozinho(caminho):
            try:
                quarentena.isolar(caminho, virus)
                isolados += 1
                itens.append(f"{caminho}: {virus} (isolado)")
                continue
            except (OSError, ValueError):
                pass
        quarentena.guardar_achado(caminho, virus)
        itens.append(f"{caminho}: {virus} (decida na tela)")
    if itens:
        texto = f"{len(itens)} arquivo(s) suspeito(s), {isolados} isolado(s). Para ver: secops"
        emitir("Antivírus encontrou algo", texto, "critical")
        return "achou", texto, itens
    if not completo:
        raise Incompleto("Nada encontrado, mas alguns arquivos não puderam ser lidos.")
    return "limpo", "Nada encontrado.", []


def downloads():
    return _antivirus(pasta_downloads())


def casa():
    return _antivirus(Path.home(), IGNORAR_EM_CASA)


# --------------------------------------------------------------- sistema
def _so_novos(nome, itens, titulo, urgencia="critical"):
    """Avisa apenas do que ainda não tinha aparecido."""
    novos, _ = novidades(VAR / f"vistos-{nome}.json", itens)
    if not itens:
        return "limpo", "Nada encontrado.", []
    if novos:
        emitir(titulo, f"{len(novos)} item(ns) novo(s). Para ver: secops", urgencia)
    return "achou", f"{len(itens)} item(ns), {len(novos)} novo(s).", itens


def _motivo(resposta, programa):
    return (resposta.stderr or resposta.stdout).strip()[-300:] or f"O {programa} falhou."


def _conferir(comando):
    """Estes programas também saem com erro quando acham algo; sem achar nada, foi falha mesmo."""
    resposta = rodar(comando)
    if resposta.returncode != 0 and not resposta.stdout.strip():
        raise Incompleto(_motivo(resposta, comando[0]))
    return resposta


def rkhunter():
    if shutil.which("rkhunter") is None:
        raise Incompleto("O rkhunter não está instalado.")
    resposta = rodar(["rkhunter", "--check", "--skip-keypress", "--report-warnings-only", "--nocolors"])
    itens = [l.strip() for l in resposta.stdout.splitlines() if l.strip().startswith("Warning:")]
    if resposta.returncode != 0 and not itens:
        raise Incompleto((resposta.stdout + resposta.stderr).strip()[-300:] or "O rkhunter falhou.")
    return _so_novos("rkhunter", itens, "rkhunter: confira estes avisos", "normal")


def chkrootkit():
    if shutil.which("chkrootkit") is None:
        raise Incompleto("O chkrootkit não está instalado.")
    resposta = _conferir(["chkrootkit", "-q"])
    # O número do processo muda a cada vez; sem isto, todo aviso pareceria novo.
    itens = [re.sub(r"\d+", "#", l.strip()) for l in resposta.stdout.splitlines()
             if re.search(r"INFECTED|warning|suspicious|possible|sniffer", l, re.I)]
    return _so_novos("chkrootkit", itens, "chkrootkit: confira estes avisos", "normal")


def interpretar_rpm_dpkg(saida):
    """'S.5....T.  c /etc/x' -> caminho, só se o conteúdo ou a permissão mudou, ou o arquivo sumiu, e não é configuração."""
    itens = []
    for linha in saida.splitlines():
        # Manuais e traduções costumam ser retirados de propósito, para poupar espaço.
        sumiu = re.match(r"^missing\s+(/(?!etc/|var/|usr/share/(?:doc|man|info|locale|help)/).*)$", linha)
        if sumiu:
            itens.append(sumiu[1])
            continue
        achado = re.match(r"^([.S?][.M?][.5?]\S*)\s+(?:([a-z])\s+)?(/.*)$", linha)
        if not achado:
            continue
        marcas, atributo, caminho = achado.groups()
        if atributo or caminho.startswith(("/etc/", "/var/")) or "__pycache__" in caminho:
            continue
        if re.search(r"[S5M]", marcas):
            itens.append(caminho)
    return itens


def interpretar_pacman(saida):
    itens = []
    for linha in saida.splitlines():
        achado = re.match(r"^warning: [^:]+: (/.+) \((.*mismatch.*)\)$", linha)
        if achado and "Modification time" not in achado[2] and not achado[1].startswith(("/etc/", "/var/")):
            itens.append(achado[1])
    return itens


def integridade():
    # Pela família, e não pelo programa: o dpkg pode estar instalado em qualquer distro, sem nada dentro.
    familia = config()["familia"]
    if familia == "arch":
        resposta = rodar(["pacman", "-Qkk"])
        if resposta.returncode != 0 and "total files" not in resposta.stdout:
            raise Incompleto(_motivo(resposta, "pacman"))
        itens = interpretar_pacman(resposta.stdout + resposta.stderr)
    else:
        comando = ["dpkg", "--verify"] if familia == "debian" else ["rpm", "-Va", "--nomtime"]
        itens = interpretar_rpm_dpkg(_conferir(comando).stdout)
    return _so_novos("integridade", sorted(set(itens)), "Programas do sistema foram alterados")


def suid():
    """Programas que rodam com poder de administrador. Um novo merece atenção."""
    raizes = [p for p in ("/", "/usr/local", "/opt", "/var", "/srv", "/tmp") if Path(p).is_dir()]
    podar = []
    for pasta in ("/proc", "/sys", "/home", "/.snapshots", "/var/lib/containers", "/var/lib/docker",
                  "/var/lib/flatpak", "/var/lib/snapd", "/var/lib/machines"):
        podar += ["-path", pasta, "-o"]
    resposta = rodar(["find", *raizes, "-xdev", "(", *podar[:-1], ")", "-prune", "-o",
                      "-type", "f", "-perm", "/6000", "-print"])
    itens = sorted(set(resposta.stdout.splitlines()))
    if not itens:
        raise Incompleto("Não consegui listar os programas.")
    novos, primeira = novidades(VAR / "vistos-suid.json", itens)
    if primeira:
        return "limpo", f"{len(itens)} programas registrados como ponto de partida.", []
    if novos:
        emitir("Programa novo com poder de administrador", ", ".join(novos[:3]) + ". Para ver: secops", "critical")
        return "achou", f"{len(novos)} novo(s).", novos
    return "limpo", f"Nenhum novo entre {len(itens)}.", []


# ------------------------------------------------------------- execução
def arquivo_resultado(nome):
    if SCANS[nome][1]:
        return VAR / "scans" / f"{nome}.json"
    pasta = estado_do_usuario() / "scans"
    pasta.mkdir(exist_ok=True, mode=0o700)
    return pasta / f"{nome}.json"


def resultado(nome):
    return ler_json(arquivo_resultado(nome), None)


def executar(nome):
    if nome not in SCANS:
        sair(f"Scan desconhecido: {nome}", 2)
    como_root = SCANS[nome][1]
    if como_root != (os.geteuid() == 0):
        sair("Este scan roda pelo serviço dele: use a tela do secops.", 2)
    gravar = gravar_para_usuario if como_root else gravar_json
    inicio, relogio = agora(), time.monotonic()
    gravar(arquivo_resultado(nome), {"situacao": "rodando", "inicio": inicio, "resumo": "Em andamento", "itens": []})
    try:
        situacao, resumo, itens = globals()[nome]()
    except Incompleto as motivo:
        situacao, resumo, itens = "incompleto", str(motivo), []
    except BaseException:
        gravar(arquivo_resultado(nome), {"situacao": "incompleto", "inicio": inicio, "fim": agora(),
                                         "resumo": "Interrompido antes do fim.", "itens": []})
        raise
    gravar(arquivo_resultado(nome), {"situacao": situacao, "inicio": inicio, "fim": agora(),
                                     "segundos": round(time.monotonic() - relogio), "resumo": resumo,
                                     "itens": itens[:500]})
    print(f"{nome}: {situacao}. {resumo}", flush=True)
