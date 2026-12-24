"""secops-admin: as únicas ações que a tela pode pedir como administrador. Cada valor é conferido."""
import os
import re
import sys
import time
from pathlib import Path

from . import portas, vpn
from .comum import ler_json, rodar, sair
from .scans import SCANS

DIAS = {"diario": "", "seg": "Mon ", "ter": "Tue ", "qua": "Wed ", "qui": "Thu ", "sex": "Fri ", "sab": "Sat ", "dom": "Sun "}


def _porta(texto):
    achado = re.fullmatch(r"(\d{1,5})/(tcp|udp)", texto)
    if not achado or not 0 < int(achado[1]) < 65536:
        sair("Porta inválida. Exemplo: 8080/tcp", 2)
    return texto


def _scan(nome):
    if nome not in SCANS:
        sair(f"Scan desconhecido. Existem: {', '.join(SCANS)}", 2)
    return nome


def _comando(*comando):
    resposta = rodar(list(comando))
    if resposta.returncode != 0:
        sair((resposta.stderr or resposta.stdout).strip() or f"{comando[0]} falhou.")
    return resposta.stdout


def portas_do_ssh():
    # O OpenSSH novo escreve "Port"; o antigo, "port".
    numeros = set(re.findall(r"^port (\d+)$", rodar(["sshd", "-T"]).stdout, re.M | re.I))
    if not numeros:
        numeros = set(re.findall(r":(\d+)\s+\S+\s+users:\(\(\"sshd", rodar(["ss", "-Hltnp"]).stdout))
    for unidade in ("ssh.socket", "sshd.socket"):
        numeros |= set(re.findall(r":(\d+) \(Stream\)", rodar(["systemctl", "show", unidade, "--property=Listen"]).stdout))
    if os.environ.get("SSH_CONNECTION"):
        numeros.add(os.environ["SSH_CONNECTION"].split()[-1])
    return numeros


def _tirar_regras(alvo):
    """Apaga as regras simples desta porta; falha se não houver, e tudo bem."""
    for tipo in ("allow", "limit", "deny", "reject"):
        while rodar(["ufw", "--force", "delete", tipo, alvo]).stdout.count("deleted"):
            pass


def porta_abrir(alvo):
    _tirar_regras(_porta(alvo))
    # O SSH aberto sem limite convida a tentativas de senha.
    tipo = "limit" if alvo.endswith("/tcp") and alvo.split("/")[0] in portas_do_ssh() else "allow"
    _comando("ufw", tipo, alvo, "comment", "secops")
    print(f"Porta {alvo} aberta para a rede.")
    _ressalvas(alvo)


def _confirmar_ssh(alvo, confirmacao):
    if _porta(alvo).endswith("/tcp") and alvo.split("/")[0] in portas_do_ssh() and confirmacao != "--mesmo-sendo-ssh":
        sair("Esta é a porta do SSH: isso pode impedir seu acesso remoto. Para confirmar, acrescente --mesmo-sendo-ssh", 3)


def _ressalvas(alvo):
    """O que faz a regra não valer, ou valer só em parte."""
    numero, tipo = alvo.split("/")
    if "Status: active" not in rodar(["ufw", "status"]).stdout:
        print("Atenção: o firewall está desligado. As regras só valem quando ele ligar: sudo ufw enable")
    if any(p["programa"] == "docker-proxy" and (str(p["numero"]), p["tipo"]) == (numero, tipo)
           for p in ler_json(portas.ARQ_ATUAL, {"portas": []})["portas"]):
        print("Atenção: esta porta é do Docker, que passa por fora do firewall. Para fechá-la, publique em 127.0.0.1.")


def porta_bloquear(alvo, confirmacao=""):
    _confirmar_ssh(alvo, confirmacao)
    _tirar_regras(_porta(alvo))
    # O UFW 0.35, do Fedora, não tem "prepend"; e "insert 1" falha quando ainda não há regras.
    regra = ["deny", alvo, "comment", "secops"]
    if all(rodar(["ufw", *posicao, *regra]).returncode != 0 for posicao in (["prepend"], ["insert", "1"])):
        _comando("ufw", *regra)
    print(f"Porta {alvo} bloqueada para a rede. O programa continua aberto neste computador.")
    _ressalvas(alvo)


def porta_padrao(alvo, confirmacao=""):
    _confirmar_ssh(alvo, confirmacao)
    _tirar_regras(_porta(alvo))
    numero = alvo.split("/")[0]
    outras = [l for l in rodar(["ufw", "show", "added"]).stdout.splitlines()
              if l.startswith("ufw ") and re.search(rf"[ ,]{numero}(?![\d:])", l.split(" comment ")[0])]
    if outras:
        print(f"Ainda há regras suas para a porta {numero}, que não apaguei:\n" + "\n".join(outras))
    else:
        print(f"Regras da porta {alvo} removidas: vale o padrão, que é bloquear o que vem de fora.")
    _ressalvas(alvo)


def porta_conhecer(alvo):
    portas.marcar(None if alvo == "--todas" else {alvo}, "conhecida")


def porta_esquecer(alvo):
    portas.marcar({alvo}, "nova")


def scan_rodar(nome):
    _comando("systemctl", "start", "--no-block", f"secops-scan-{_scan(nome)}.service")
    print("Verificação iniciada.")


def scan_agendar(nome, dia, hora):
    if dia not in DIAS or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", hora):
        sair("Exemplos: diario 12:00, seg 09:30", 2)
    unidade = f"secops-scan-{_scan(nome)}.timer"
    # Fica num arquivo à parte: instalar de novo não apaga a escolha da pessoa.
    pasta = Path(f"/etc/systemd/system/{unidade}.d")
    pasta.mkdir(exist_ok=True)
    (pasta / "horario.conf").write_text(f"# Escolhido na tela do secops.\n[Timer]\nOnCalendar=\nOnCalendar={DIAS[dia]}*-*-* {hora}:00\n",
                                        encoding="utf-8")
    _comando("systemctl", "daemon-reload")
    _comando("systemctl", "restart", unidade)
    print("Horário salvo.")


def vpn_importar(nome):
    vpn.importar(nome, sys.stdin.read(200_001))
    print(f"Perfil {nome} importado.")


def vpn_importar_antigos():
    print(f"{vpn.importar_antigos()} perfil(is) importado(s) de /etc/openvpn. Os originais continuam lá.")


def vpn_conectar(nome):
    print("Conectando…", flush=True)
    if nome == "--ultima":
        vpn.conectar_ultima()
    else:
        vpn.conectar(nome)
    print("VPN ligada.")


def vpn_desligar():
    vpn.desligar()
    print("VPN desligada. Os sites voltam a ver seu endereço real.")


def vpn_remover(nome):
    vpn.remover(nome)
    print("Perfil apagado.")


def vpn_credencial():
    linhas = sys.stdin.read(4096).split("\n")
    vpn.guardar_credencial(*(linhas + ["", ""])[:2])
    print("Usuário e senha guardados, legíveis só pelo administrador.")


def vpn_ao_ligar(resposta):
    if resposta not in ("sim", "nao"):
        sair("Responda sim ou nao.", 2)
    _comando("systemctl", "enable" if resposta == "sim" else "disable", "secops-vpn.service")
    print("A VPN vai ligar junto com o computador." if resposta == "sim" else "A VPN só liga quando você pedir.")


# ação: (função, mínimo e máximo de valores)
ACOES = {
    "porta-abrir": (porta_abrir, 1, 1), "porta-bloquear": (porta_bloquear, 1, 2), "porta-padrao": (porta_padrao, 1, 2),
    "porta-conhecer": (porta_conhecer, 1, 1), "porta-esquecer": (porta_esquecer, 1, 1),
    "scan-rodar": (scan_rodar, 1, 1), "scan-agendar": (scan_agendar, 3, 3),
    "vpn-importar": (vpn_importar, 1, 1), "vpn-importar-antigos": (vpn_importar_antigos, 0, 0),
    "vpn-conectar": (vpn_conectar, 1, 1), "vpn-desligar": (vpn_desligar, 0, 0), "vpn-remover": (vpn_remover, 1, 1),
    "vpn-credencial": (vpn_credencial, 0, 0), "vpn-ao-ligar": (vpn_ao_ligar, 1, 1),
}


def principal(argumentos):
    acao, valores = (argumentos or [""])[0], argumentos[1:]
    if acao not in ACOES or not ACOES[acao][1] <= len(valores) <= ACOES[acao][2]:
        sair("Ações: " + ", ".join(ACOES), 2)
    if os.geteuid() != 0:
        sair("Rode com sudo.", 2)
    os.umask(0o022)
    try:
        ACOES[acao][0](*valores)
    except vpn.ErroVPN as erro:
        sair(str(erro))
    # A tela lê o firewall do coletor; pede uma leitura nova em vez de esperar.
    if acao in ("porta-abrir", "porta-bloquear", "porta-padrao"):
        rodar(["systemctl", "restart", "--no-block", "secops-coletor.service"])
        time.sleep(1)
