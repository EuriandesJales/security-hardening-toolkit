"""Serviço do sistema (root): lê portas e estado a cada 30 segundos e publica em /run/secops."""
import json
import re
import time
from pathlib import Path

from . import portas, vpn
from .comum import RUN, agora, gravar_para_usuario, rodar

INTERVALO = 30


def _ativo(*unidades):
    return any(rodar(["systemctl", "is-active", "--quiet", u]).returncode == 0 for u in unidades)


def _idade_da_base():
    """Dias desde a última lista de vírus; None se não há nenhuma."""
    bases = [a.stat().st_mtime for a in Path("/var/lib/clamav").glob("daily.c[lv]d")]
    return int((time.time() - max(bases)) // 86400) if bases else None


def _regras_ufw():
    """Regras de porta do firewall, para a tela mostrar o que está aberto ou bloqueado."""
    regras = {}
    for linha in rodar(["ufw", "show", "added"]).stdout.splitlines():
        achado = re.match(r"^ufw (allow|limit|deny|reject) (\d+)/(tcp|udp)\b", linha)
        if achado:
            regras.setdefault(f"{achado[2]}/{achado[3]}", achado[1])
    return regras


def estado_geral():
    lsm = ""
    try:
        lsm = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8")
    except OSError:
        pass
    dns = rodar(["resolvectl", "dns"]).stdout      # o "status" mostraria também os de reserva, que não estão em uso
    return {
        "quando": agora(),
        "firewall": "Status: active" in rodar(["ufw", "status"]).stdout,
        "regras": _regras_ufw(),
        "fail2ban": _ativo("fail2ban.service"),
        "ssh": _ativo("ssh.service", "sshd.service", "ssh.socket", "sshd.socket"),
        "dns": "9.9.9.9" in dns,
        "protecao": next((n for n, t in (("SELinux", "selinux"), ("AppArmor", "apparmor")) if t in lsm.split(",")), ""),
        "base_dias": _idade_da_base(),
        "avisos": _ativo("secops-avisos.service"),
    }


def principal():
    ciclo = 0
    while True:
        inicio = time.monotonic()
        try:
            portas.coletar()
            vpn.vigiar()
            if ciclo % 4 == 0:
                gravar_para_usuario(RUN / "estado.json", estado_geral())
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as erro:
            print(f"ciclo falhou: {type(erro).__name__}: {erro}", flush=True)
        ciclo += 1
        time.sleep(max(1, INTERVALO - (time.monotonic() - inicio)))
