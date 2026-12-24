"""VPN a partir de arquivos do provedor (Proton e outros), em WireGuard ou OpenVPN.

Os arquivos importados não são confiáveis: só o que está nas listas abaixo é aproveitado,
então nada neles consegue executar comandos.
"""
import base64
import binascii
import ipaddress
import os
import re
import time
from pathlib import Path

from .comum import ETC, RUN, VAR, agora, emitir, gravar_json, gravar_para_usuario, ler_json, rodar

INTERFACE = "secops0"
INTERFACE_OPENVPN = "secops1"
PERFIS = ETC / "vpn"                      # só root: contém chaves
INDICE = VAR / "vpn.json"                 # para a tela, sem segredos
ESTADO = RUN / "vpn.json"
ULTIMA = VAR / "vpn-ultima"
CREDENCIAL = PERFIS / "openvpn.credencial"
TEMPORARIA = Path("/run/secops-vpn")      # só root
DNS_VPN = Path("/run/systemd/resolved.conf.d/90-secops-vpn.conf")
SERVICO_OPENVPN = "secops-openvpn.service"
SEM_RESPOSTA = 210                        # segundos sem sinal do servidor (o normal é até 120)

_NOME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._#-]{0,63}")
_SERVIDOR = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})")

_OVPN_SIMPLES = {
    "client", "tls-client", "pull", "nobind", "persist-key", "remote-random", "resolv-retry",
    "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "auth", "tun-mtu", "mssfix", "reneg-sec",
    "remote-cert-tls", "key-direction", "tls-cipher", "tls-ciphersuites", "tls-version-min",
    "server-poll-timeout", "verify-x509-name", "explicit-exit-notify", "fast-io", "sndbuf", "rcvbuf", "auth-nocache",
}
_OVPN_BLOCOS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
# O OpenVPN lê linhas em pedaços de 255 caracteres. Numa linha maior, o resto viraria outra instrução,
# que este filtro não teria visto.
_OVPN_LINHA_MAX = 200
_PEM_MARCA = re.compile(r"-----(BEGIN|END) [A-Za-z0-9 ]{1,60}-----")
_PEM_LINHA = re.compile(r"[A-Za-z0-9+/=]{1,128}")


class ErroVPN(Exception):
    """Mensagem pronta para mostrar à pessoa."""


# --------------------------------------------------------- leitura segura
def validar_nome(nome):
    if not _NOME.fullmatch(nome or ""):
        raise ErroVPN("Nome inválido: use letras, números, ponto, traço e #.")
    return nome


def _servidor(texto):
    try:
        return str(ipaddress.ip_address(texto.strip("[]")))
    except ValueError:
        if _SERVIDOR.fullmatch(texto):
            return texto
    raise ErroVPN("O arquivo tem um endereço de servidor inválido.")


def _numero_porta(texto):
    if not re.fullmatch(r"\d{1,5}", texto) or not 0 < int(texto) < 65536:
        raise ErroVPN("O arquivo tem uma porta inválida.")
    return int(texto)


def _chave(texto):
    try:
        if len(base64.b64decode(texto, validate=True)) == 32:
            return texto
    except (binascii.Error, ValueError):
        pass
    raise ErroVPN("O arquivo tem uma chave inválida.")


def ler_wireguard(texto):
    """Extrai só os campos conhecidos de um .conf."""
    secoes, atual = {"interface": [], "peer": []}, None
    for linha in texto.splitlines():
        linha = linha.split("#", 1)[0].strip()
        if not linha:
            continue
        if linha.startswith("["):
            nome = linha.strip("[] ").lower()
            if nome not in secoes:
                raise ErroVPN("Este arquivo não parece ser do WireGuard.")
            atual = {}
            secoes[nome].append(atual)
        elif atual is not None and "=" in linha:
            campo, valor = (p.strip() for p in linha.split("=", 1))
            campo = campo.lower()
            atual[campo] = f"{atual[campo]},{valor}" if campo in atual else valor
    if len(secoes["interface"]) != 1 or len(secoes["peer"]) != 1:
        raise ErroVPN("O arquivo precisa ter uma seção [Interface] e uma [Peer].")
    interface, peer = secoes["interface"][0], secoes["peer"][0]
    try:
        host, _, porta = peer["endpoint"].rpartition(":")
        dados = {
            "privada": _chave(interface["privatekey"]),
            "enderecos": [str(ipaddress.ip_interface(e.strip())) for e in interface["address"].split(",") if e.strip()],
            "dns": [],
            "publica": _chave(peer["publickey"]),
            "compartilhada": _chave(peer["presharedkey"]) if "presharedkey" in peer else "",
            "host": _servidor(host), "porta": _numero_porta(porta),
            "mtu": int(interface["mtu"]) if re.fullmatch(r"\d{3,4}", interface.get("mtu", "")) else 0,
        }
    except KeyError as falta:
        raise ErroVPN(f"Falta no arquivo o campo {falta.args[0]}.") from None
    except ValueError:
        raise ErroVPN("O arquivo tem um endereço inválido.") from None
    for item in interface.get("dns", "").split(","):
        try:
            dados["dns"].append(str(ipaddress.ip_address(item.strip())))
        except ValueError:
            continue              # domínios de busca não são usados
    return dados


def montar_wireguard(dados, ipv6=True):
    """Reescreve o arquivo do zero. Todo o tráfego entra no túnel, inclusive IPv6."""
    enderecos = list(dados["enderecos"])
    if ipv6 and not any(":" in e for e in enderecos):
        # Sem IPv6 no plano: ele entra no túnel e morre ali, em vez de sair por fora e revelar o país.
        enderecos.append("fd5e:c095::2/128")
    if not ipv6:
        enderecos = [e for e in enderecos if ":" not in e]
    host = f"[{dados['host']}]" if ":" in dados["host"] else dados["host"]
    linhas = ["[Interface]", f"PrivateKey = {dados['privada']}", f"Address = {', '.join(enderecos)}"]
    if dados["mtu"]:
        linhas.append(f"MTU = {dados['mtu']}")
    linhas += ["", "[Peer]", f"PublicKey = {dados['publica']}"]
    if dados["compartilhada"]:
        linhas.append(f"PresharedKey = {dados['compartilhada']}")
    linhas += [f"AllowedIPs = 0.0.0.0/0{', ::/0' if ipv6 else ''}", f"Endpoint = {host}:{dados['porta']}",
               "PersistentKeepalive = 25", ""]
    return "\n".join(linhas)


def _limpar_bloco(nome, linhas):
    """Só certificados e chaves, em linhas curtas. O texto explicativo em volta é descartado."""
    saida, dentro = [], False
    for linha in linhas:
        marca = _PEM_MARCA.fullmatch(linha)
        if marca:
            dentro = marca[1] == "BEGIN"
        elif not dentro or not linha:
            continue
        elif not _PEM_LINHA.fullmatch(linha):
            raise ErroVPN(f"O arquivo tem um certificado ou chave inválida em <{nome}>.")
        saida.append(linha)
    if dentro or not saida:
        raise ErroVPN(f"O arquivo tem um certificado ou chave incompleta em <{nome}>.")
    return saida


def ler_openvpn(texto):
    """Devolve (texto limpo, servidor, porta, protocolo). O que não está na lista é descartado."""
    saida, remotos, protocolo, bloco, conteudo, pede_senha = [], [], "udp", None, [], False
    for linha in texto.splitlines():
        linha = linha.strip()
        if bloco:
            if linha == f"</{bloco}>":
                saida += [f"<{bloco}>", *_limpar_bloco(bloco, conteudo), linha]
                bloco = None
            else:
                conteudo.append(linha)
            continue
        if not linha or linha[0] in "#;":
            continue
        if len(linha) > _OVPN_LINHA_MAX:
            raise ErroVPN("O arquivo tem uma linha longa demais.")
        if linha.startswith("<"):
            nome = linha.strip("<>")
            if nome not in _OVPN_BLOCOS:
                raise ErroVPN(f"O arquivo tem um bloco que não aceito: {nome[:30]}.")
            bloco, conteudo = nome, []
            continue
        partes = linha.split()
        diretiva = partes[0].lstrip("-")
        if diretiva == "remote" and len(partes) >= 2:
            servidor = _servidor(partes[1])
            porta = _numero_porta(partes[2]) if len(partes) > 2 else 1194
            sufixo = f" {partes[3]}" if len(partes) > 3 and re.fullmatch(r"(udp|tcp)[46]?(-client)?", partes[3]) else ""
            remotos.append((servidor, porta))
            saida.append(f"remote {servidor} {porta}{sufixo}")
        elif diretiva == "proto" and len(partes) == 2 and re.fullmatch(r"(udp|tcp)[46]?(-client)?", partes[1]):
            protocolo = partes[1][:3]
            saida.append(linha)
        elif diretiva == "auth-user-pass":
            pede_senha = True
        elif diretiva in _OVPN_SIMPLES and re.fullmatch(r"[\w .:=+/'\"-]*", " ".join(partes[1:]), re.A):
            saida.append(" ".join([diretiva] + partes[1:]))
    if bloco:
        raise ErroVPN("O arquivo está incompleto.")
    if not remotos:
        raise ErroVPN("Este arquivo não parece ser do OpenVPN: falta o servidor.")
    saida += ["dev secops1", "dev-type tun", "verb 3", "script-security 1", "redirect-gateway def1 ipv6",
              "ifconfig-ipv6 fd5e:c095::2/64 fd5e:c095::1", "block-ipv6",
              # Se o servidor sumir, sai de vez: o túnel se desfaz e a internet volta, em vez de ficar presa nele.
              "ping 15", "ping-exit 120", 'pull-filter ignore "ping-restart"', 'pull-filter ignore "ping-exit"']
    if pede_senha:
        saida.append(f"auth-user-pass {CREDENCIAL}")
    return "\n".join(saida) + "\n", remotos[0][0], remotos[0][1], protocolo


def pais_do_nome(nome):
    """'wg-US-FREE-12' -> 'US'. Vazio se não der para saber."""
    achado = re.search(r"(?:^|[-_.])([A-Za-z]{2})(?=[-_.#]|\d|$)", re.sub(r"^(wg|proton|vpn)[-_.]?", "", nome, flags=re.I))
    return achado[1].upper() if achado else ""


# --------------------------------------------------------------- perfis
def _indexar():
    lista = []
    for arquivo in sorted(PERFIS.glob("*")):
        try:
            if arquivo.suffix == ".conf":
                dados = ler_wireguard(arquivo.read_text(encoding="utf-8"))
                host, porta, tipo = dados["host"], dados["porta"], "WireGuard"
            elif arquivo.suffix == ".ovpn":
                achado = re.search(r"^remote (\S+) (\d+)", arquivo.read_text(encoding="utf-8"), re.M)
                host, porta, tipo = achado[1], int(achado[2]), "OpenVPN"
            else:
                continue
        except (ErroVPN, OSError, TypeError):
            continue
        lista.append({"nome": arquivo.stem, "tipo": tipo, "host": host, "porta": porta, "pais": pais_do_nome(arquivo.stem)})
    gravar_para_usuario(INDICE, lista)
    return lista


def _gravar_segredo(caminho, texto):
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as arquivo:
        os.fchmod(arquivo.fileno(), 0o600)
        arquivo.write(texto)


def importar(nome, texto):
    validar_nome(nome)
    if len(texto) > 200_000:
        raise ErroVPN("Arquivo grande demais para ser de VPN.")
    if re.search(r"^\s*\[Interface\]", texto, re.M | re.I):
        final, extensao = montar_wireguard(ler_wireguard(texto)), ".conf"
        # O DNS do provedor não é uma diretiva executável, mas quem o aplica somos nós.
        dns = ler_wireguard(texto)["dns"]
        if dns:
            final = final.replace("[Interface]\n", f"[Interface]\nDNS = {', '.join(dns)}\n", 1)
    else:
        final, extensao = ler_openvpn(texto)[0], ".ovpn"
    for antiga in (".conf", ".ovpn"):
        (PERFIS / f"{nome}{antiga}").unlink(missing_ok=True)
    _gravar_segredo(PERFIS / f"{nome}{extensao}", final)
    _indexar()


def importar_antigos():
    """Perfis dos scripts antigos, em /etc/openvpn. Os originais ficam onde estão."""
    certos = 0
    for arquivo in sorted(Path("/etc/openvpn").rglob("*")):
        if arquivo.suffix not in (".conf", ".ovpn") or not arquivo.is_file():
            continue
        nome = re.sub(r"[^A-Za-z0-9._#-]", "-", arquivo.stem).lstrip("-._#")[:64]
        try:
            importar(nome, arquivo.read_text(encoding="utf-8", errors="replace"))
            certos += 1
        except (ErroVPN, OSError) as erro:
            print(f"{arquivo.name}: {erro}")
    return certos


def remover(nome):
    validar_nome(nome)
    if ler_json(ESTADO, {}).get("nome") == nome:
        desligar()
    for extensao in (".conf", ".ovpn"):
        (PERFIS / f"{nome}{extensao}").unlink(missing_ok=True)
    _indexar()


def guardar_credencial(usuario, senha):
    if not usuario or not senha or any(c in usuario + senha for c in "\n\r\0"):
        raise ErroVPN("Usuário ou senha inválidos.")
    _gravar_segredo(CREDENCIAL, f"{usuario}\n{senha}\n")


# -------------------------------------------------------------- conexão
def _publicar(situacao, **dados):
    gravar_para_usuario(ESTADO, {"situacao": situacao, "quando": agora(), **dados})


def _usar_dns(servidores):
    """Com a VPN ligada vale só o DNS dela; o arquivo em /run some sozinho se o computador desligar."""
    if rodar(["systemctl", "is-active", "--quiet", "systemd-resolved.service"]).returncode != 0:
        print("Aviso: o DNS continua o mesmo de antes, porque o systemd-resolved não está em uso.")
        return
    if servidores:
        DNS_VPN.parent.mkdir(parents=True, exist_ok=True)
        DNS_VPN.write_text("# Enquanto a VPN do secops estiver ligada.\n[Resolve]\nDNS=\nDomains=\n"
                           f"DNS={' '.join(servidores)}\nDomains=~.\nDNSOverTLS=no\n", encoding="utf-8")
        DNS_VPN.chmod(0o644)
    elif DNS_VPN.exists():
        DNS_VPN.unlink()
    else:
        return
    rodar(["systemctl", "restart", "systemd-resolved.service"])


def _ultimo_sinal():
    """Segundos desde o último sinal do servidor WireGuard; None se nunca houve."""
    resposta = rodar(["wg", "show", INTERFACE, "latest-handshakes"], timeout=10)
    numeros = [int(l.split()[1]) for l in resposta.stdout.splitlines() if len(l.split()) == 2]
    return time.time() - max(numeros) if numeros and max(numeros) else None


def _ligar_wireguard(caminho):
    texto = caminho.read_text(encoding="utf-8")
    dados = ler_wireguard(texto)
    TEMPORARIA.mkdir(mode=0o700, exist_ok=True)
    conf = TEMPORARIA / f"{INTERFACE}.conf"
    _gravar_segredo(conf, montar_wireguard(dados, ipv6=Path("/proc/net/if_inet6").exists()))
    resposta = rodar(["wg-quick", "up", str(conf)], timeout=60)
    if resposta.returncode != 0:
        raise ErroVPN(f"O WireGuard não ligou: {resposta.stderr.strip()[-300:]}")
    for _ in range(20):
        if _ultimo_sinal() is not None:
            return dados["dns"], dados["host"]
        time.sleep(0.5)
    raise ErroVPN("O servidor não respondeu. Tente outro país, ou baixe o arquivo de novo no site do provedor.")


def _ligar_openvpn(caminho):
    texto = caminho.read_text(encoding="utf-8")
    if "auth-user-pass" in texto and not CREDENCIAL.exists():
        raise ErroVPN("Este perfil pede usuário e senha de OpenVPN. Na aba VPN, use a tecla s para guardá-los.")
    inicio = f"@{int(time.time())}"
    resposta = rodar(["systemd-run", f"--unit={SERVICO_OPENVPN}", "--collect", "--quiet", "openvpn",
                      "--config", str(caminho)], timeout=30)
    if resposta.returncode != 0:
        raise ErroVPN(f"O OpenVPN não ligou: {resposta.stderr.strip()[-300:]}")
    for _ in range(40):
        time.sleep(1)
        registro = rodar(["journalctl", "-u", SERVICO_OPENVPN, "--since", inicio, "-o", "cat", "--no-pager"]).stdout
        if "AUTH_FAILED" in registro:
            raise ErroVPN("O provedor recusou o usuário ou a senha de OpenVPN.")
        if "Initialization Sequence Completed" in registro:
            dns = re.findall(r"dhcp-option DNS ([0-9a-fA-F.:]+)", registro)
            return sorted(set(dns)), re.search(r"^remote (\S+)", texto, re.M)[1]
        if rodar(["systemctl", "is-active", "--quiet", SERVICO_OPENVPN]).returncode != 0:
            break
    raise ErroVPN(f"A conexão não completou. Veja: sudo journalctl -u {SERVICO_OPENVPN} -n 30")


def _derrubar():
    conf = TEMPORARIA / f"{INTERFACE}.conf"
    if Path(f"/sys/class/net/{INTERFACE}").exists():
        if rodar(["wg-quick", "down", str(conf)], timeout=60).returncode != 0:
            rodar(["ip", "link", "delete", INTERFACE])
    conf.unlink(missing_ok=True)
    rodar(["systemctl", "stop", SERVICO_OPENVPN], timeout=30)
    _usar_dns([])


def conectar(nome):
    validar_nome(nome)
    caminho = next((c for c in (PERFIS / f"{nome}.conf", PERFIS / f"{nome}.ovpn") if c.exists()), None)
    if caminho is None:
        raise ErroVPN(f"Não tenho um perfil chamado {nome}.")
    _derrubar()
    try:
        ligar = _ligar_wireguard if caminho.suffix == ".conf" else _ligar_openvpn
        dns, host = ligar(caminho)
        _usar_dns(dns)
    except BaseException:
        _derrubar()
        _publicar("desligada")
        raise
    _publicar("ligada", nome=nome, host=host, tipo="WireGuard" if caminho.suffix == ".conf" else "OpenVPN")
    gravar_json(ULTIMA, nome)


def conectar_ultima():
    nome = ler_json(ULTIMA, "")
    if not nome:
        raise ErroVPN("Ainda não houve nenhuma conexão para repetir.")
    conectar(nome)


def desligar():
    _derrubar()
    _publicar("desligada")


_falhas = 0


def vigiar():
    """Chamada pelo coletor. Se a VPN morreu, desmonta o túnel, para a internet voltar, e avisa."""
    global _falhas  # pylint: disable=global-statement
    estado = ler_json(ESTADO, {})
    if estado.get("situacao") != "ligada":
        _falhas = 0
        return
    if estado["tipo"] == "WireGuard":
        existe = Path(f"/sys/class/net/{INTERFACE}").exists()
        sinal = _ultimo_sinal() if existe else None
        viva = sinal is not None and sinal < SEM_RESPOSTA
    else:
        existe = rodar(["systemctl", "is-active", "--quiet", SERVICO_OPENVPN]).returncode == 0
        # Ativo e sem interface: está tentando reconectar.
        viva = existe and Path(f"/sys/class/net/{INTERFACE_OPENVPN}").exists()
    _falhas = 0 if viva else _falhas + 1
    # Três vezes seguidas: dá tempo de voltar depois de suspender o computador.
    if viva or (existe and _falhas < 3):
        return
    _falhas = 0
    # A pessoa pode ter trocado ou desligado a conexão enquanto a verificação rodava.
    if ler_json(ESTADO, {}) != estado:
        return
    _derrubar()
    _publicar("caiu", nome=estado["nome"])
    emitir("A VPN caiu", f"{estado['nome']}: os sites voltaram a ver seu endereço real. Para reconectar: secops, aba VPN.",
           "critical")


# ------------------------------------------------------------- latência
def latencia(host):
    """Milissegundos até o servidor, ou None. Roda como a pessoa, sem root."""
    resposta = rodar(["ping", "-n", "-q", "-c", "3", "-i", "0.3", "-W", "1", host], timeout=8)
    achado = re.search(r"= [\d.]+/([\d.]+)/", resposta.stdout)
    return round(float(achado[1])) if achado else None


def ordenar(perfis):
    """Mais rápido primeiro; os que não respondem no fim; Brasil sempre por último."""
    return sorted(perfis, key=lambda p: (p.get("pais") == "BR", p.get("ms") is None, p.get("ms") or 0, p["nome"]))
