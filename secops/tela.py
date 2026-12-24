"""A tela do secops. Roda como a pessoa; o que exige administrador passa pelo sudo e pelo secops-admin."""
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from rich.markup import escape
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, Input, Static, TabbedContent, TabPane

from . import quarentena, scans, vpn
from .comum import ADMIN, RUN, estado_do_usuario, ler_json, rodar
from .portas import pacote_de

CORES = {"nova": "bold yellow", "NOVA": "bold yellow", "achou": "bold red", "limpo": "green", "incompleto": "yellow",
         "rodando": "cyan", "critical": "red", "caiu": "bold red", "ligada": "green"}


def cor(texto, chave=None):
    return Text(str(texto), style=CORES.get(chave or texto, ""))


def curta(quando):
    """'2026-12-24T12:00:00' -> '24/12 12:00'."""
    try:
        return datetime.fromisoformat(quando).strftime("%d/%m %H:%M")
    except (TypeError, ValueError):
        return "—"


# --------------------------------------------------------------- janelas
class Pergunta(ModalScreen):
    """Sim ou não. O foco começa no 'Não'."""
    BINDINGS = [Binding("escape", "dismiss(False)", "Cancelar")]

    def __init__(self, texto, sim="Sim"):
        super().__init__()
        self.texto, self.sim = texto, sim

    def compose(self) -> ComposeResult:
        with Vertical(classes="janela"):
            yield Static(self.texto, markup=False)
            with Horizontal(classes="botoes"):
                yield Button("Não", id="nao")
                yield Button(self.sim, id="sim", variant="error")

    def on_mount(self):
        self.query_one("#nao").focus()

    def on_button_pressed(self, evento):
        self.dismiss(evento.button.id == "sim")


class Formulario(ModalScreen):
    """Um ou mais campos. Devolve a lista de respostas, ou None se a pessoa desistir."""
    BINDINGS = [Binding("escape", "dismiss(None)", "Cancelar")]

    def __init__(self, texto, campos):
        super().__init__()
        self.texto, self.campos = texto, campos     # (rótulo, valor inicial, é senha)

    def compose(self) -> ComposeResult:
        with Vertical(classes="janela"):
            yield Static(self.texto, markup=False)
            for rotulo, valor, senha in self.campos:
                yield Input(value=valor, placeholder=rotulo, password=senha)
            yield Static("Enter confirma, Esc cancela", classes="dica")

    def on_mount(self):
        self.query(Input).first().focus()

    def on_input_submitted(self, evento):
        campos = list(self.query(Input))
        posicao = campos.index(evento.input)
        if posicao + 1 < len(campos):
            campos[posicao + 1].focus()
        else:
            self.dismiss([c.value.strip() if not c.password else c.value for c in campos])


class Leitura(ModalScreen):
    BINDINGS = [Binding("escape,enter,q", "dismiss(None)", "Fechar")]

    def __init__(self, texto):
        super().__init__()
        self.texto = texto

    def compose(self) -> ComposeResult:
        with Vertical(classes="janela alta"):
            yield Static(self.texto, markup=False)
            yield Static("Esc fecha", classes="dica")


# ------------------------------------------------------------------ abas
class Aba(TabPane):
    """Uma tabela e uma linha de explicação. As teclas de cada aba só valem nela."""
    TITULO, COLUNAS, DICA = "", (), ""

    def __init__(self):
        super().__init__(self.TITULO, id=type(self).__name__.lower())
        self.linhas = {}

    def compose(self) -> ComposeResult:
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(self.DICA, classes="dica", markup=False)

    def on_mount(self):
        self.tabela.add_columns(*self.COLUNAS)
        self.atualizar()

    @property
    def tabela(self):
        return self.query_one(DataTable)

    def dica(self, texto):
        self.query(".dica").last(Static).update(texto)

    def preencher(self, itens):
        """itens: [(chave, dados, colunas)]. Mantém a linha em que a pessoa estava."""
        antes, linha = self.chave, self.tabela.cursor_row
        self.tabela.clear()
        self.linhas = {}
        for chave, dados, colunas in itens:
            if chave in self.linhas:
                continue
            self.linhas[chave] = dados
            # Texto puro: um nome de arquivo como "[/x]" seria lido como formatação e derrubaria a tela.
            self.tabela.add_row(*(c if isinstance(c, Text) else Text(str(c)) for c in colunas), key=chave)
        if self.linhas:
            chaves = list(self.linhas)
            self.tabela.move_cursor(row=chaves.index(antes) if antes in self.linhas else min(linha, len(chaves) - 1))

    @property
    def chave(self):
        if not self.linhas or not self.tabela.is_valid_row_index(self.tabela.cursor_row):
            return None
        return list(self.linhas)[self.tabela.cursor_row]

    @property
    def atual(self):
        return self.linhas.get(self.chave)

    def atualizar(self):
        raise NotImplementedError

    def admin(self, *argumentos, entrada=None):
        certo = self.app.administrar(*argumentos, entrada=entrada)
        self.atualizar()
        return certo


class Portas(Aba):
    TITULO = "Portas"
    COLUNAS = ("Porta", "Tipo", "Programa", "Usuário", "Alcance", "Firewall", "Situação")
    DICA = ("Bloquear impede o acesso de fora, mas não fecha o programa. "
            "Portas 'só local' não são visíveis para outros computadores.")
    BINDINGS = [
        Binding("c", "conhecer", "Conhecida"), Binding("t", "conhecer_todas", "Todas conhecidas"),
        Binding("a", "abrir", "Abrir"), Binding("b", "bloquear", "Bloquear"), Binding("p", "padrao", "Regra padrão"),
        Binding("n", "abrir_outra", "Abrir outra"), Binding("d", "detalhes", "Detalhes"),
    ]

    def atualizar(self):
        dados = ler_json(RUN / "portas.json", None)
        if dados is None:
            self.dica("Ainda sem dados do coletor. Confira: systemctl status secops-coletor")
            return
        regras = (ler_json(RUN / "estado.json", {}) or {}).get("regras", {})
        nomes = {"allow": "aberta", "limit": "aberta, com limite", "deny": "bloqueada", "reject": "bloqueada"}
        itens = []
        for p in dados["portas"]:
            local = p["alcance"] == "local"
            regra = nomes.get(regras.get(f"{p['numero']}/{p['tipo']}"), "padrão")
            situacao = {"nova": "NOVA", "local": "—"}.get(p["situacao"], "—" if local else p["situacao"])
            itens.append((p["id"], p, (
                str(p["numero"]) + ("*" if p["temporaria"] else ""), p["tipo"], p["programa"], p["usuario"],
                "só local" if local else "rede", "—" if local else regra, cor(situacao))))
        self.preencher(itens)

    def _alvo(self):
        return f"{self.atual['numero']}/{self.atual['tipo']}" if self.atual else None

    def action_conhecer(self):
        if self.atual and self.atual["alcance"] == "rede":
            self.admin("porta-esquecer" if self.atual["situacao"] == "conhecida" else "porta-conhecer", self.chave)

    def action_conhecer_todas(self):
        self.app.perguntar("Marcar todas as portas novas como conhecidas?\n\nFaça isso só depois de olhar a lista.",
                           lambda: self.admin("porta-conhecer", "--todas"))

    def action_abrir(self):
        if self._alvo():
            alvo = self._alvo()
            self.app.perguntar(f"Abrir a porta {alvo} para a rede?\n\nOutros computadores poderão falar com "
                               f"{self.atual['programa']}.", lambda: self.admin("porta-abrir", alvo))

    def action_abrir_outra(self):
        def feito(respostas):
            if respostas and respostas[0]:
                self.admin("porta-abrir", respostas[0] if "/" in respostas[0] else f"{respostas[0]}/tcp")
        self.app.push_screen(Formulario("Qual porta abrir para a rede?", [("8080/tcp", "", False)]), feito)

    def _mudar_firewall(self, acao, pergunta):
        """O SSH pede duas confirmações: errar aqui tranca a pessoa para fora."""
        alvo = self._alvo()
        if self.atual["programa"].startswith("sshd") or self.atual["servico"] in ("ssh.service", "sshd.service"):
            texto = f"{alvo} é a porta do SSH.\n\nSe você acessa este computador de longe, vai perder o acesso. Continuar mesmo assim?"
            segunda = "Última confirmação: você está na frente deste computador?"
            self.app.perguntar(texto, lambda: self.app.perguntar(
                segunda, lambda: self.admin(acao, alvo, "--mesmo-sendo-ssh")))
        else:
            self.app.perguntar(pergunta, lambda: self.admin(acao, alvo))

    def action_bloquear(self):
        if self._alvo():
            self._mudar_firewall("porta-bloquear", f"Bloquear a porta {self._alvo()} para quem está fora?\n\nO programa "
                                 "continua aberto e funcionando neste computador.")

    def action_padrao(self):
        if self._alvo():
            self._mudar_firewall("porta-padrao", f"Apagar as regras da porta {self._alvo()}?\n\nVale então o padrão: "
                                 "bloquear o que vem de fora.")

    def action_detalhes(self):
        p = self.atual
        if not p:
            return
        pacote = pacote_de(p["exe"]) if p["exe"] else ""
        origem = pacote or "nenhum pacote do sistema (instalado à parte)" if p["exe"] else "desconhecida"
        self.app.push_screen(Leitura(
            f"Porta {p['numero']}/{p['tipo']}\n\nPrograma   {p['programa']}\nCaminho    {p['exe'] or 'desconhecido'}\n"
            f"Pacote     {origem}\nServiço    {p['servico'] or 'nenhum'}\nUsuário    {p['usuario']}\nProcesso   {p['pid'] or '—'}\n"
            f"Alcance    {'toda a rede' if p['alcance'] == 'rede' else 'só este computador'}"
            + ("\n\n* Porta temporária: o número muda, então ela é lembrada só pelo programa." if p["temporaria"] else "")))


class Scans(Aba):
    TITULO = "Scans"
    COLUNAS = ("Verificação", "Último resultado", "Quando", "Próxima", "Resumo")
    DICA = "Se o computador estiver desligado na hora marcada, a verificação roda depois que ele ligar."
    BINDINGS = [Binding("r", "rodar", "Rodar agora"), Binding("h", "horario", "Mudar horário"),
                Binding("d", "detalhes", "Detalhes")]

    def atualizar(self):
        itens = []
        for nome, (descricao, _) in scans.SCANS.items():
            propriedades = rodar(["systemctl", "show", f"secops-scan-{nome}.timer",
                                  "--property=NextElapseUSecRealtime,LoadState", "--timestamp=unix"]).stdout
            if "LoadState=loaded" not in propriedades:
                continue
            achado = re.search(r"NextElapseUSecRealtime=@(\d+)", propriedades)
            proxima = datetime.fromtimestamp(int(achado[1])).strftime("%d/%m %H:%M") if achado else "—"
            r = scans.resultado(nome) or {"situacao": "nunca rodou", "resumo": "", "itens": []}
            itens.append((nome, r, (descricao, cor(r["situacao"]), curta(r.get("fim") or r.get("inicio")), proxima, r["resumo"])))
        self.preencher(itens)
        if not itens:
            self.dica("Nenhuma verificação instalada. Rode: ./install.sh --so antivirus,scans,rootkit")

    def action_rodar(self):
        if self.chave:
            self.admin("scan-rodar", self.chave)

    def action_horario(self):
        nome = self.chave
        if not nome:
            return

        def feito(respostas):
            if respostas:
                partes = respostas[0].lower().replace("á", "a").split()
                if len(partes) == 2:
                    self.admin("scan-agendar", nome, *partes)
                else:
                    self.app.notify("Escreva o dia e a hora. Exemplo: seg 12:00", severity="warning")
        self.app.push_screen(Formulario("Quando rodar?\n\nDia (diario, seg, ter, qua, qui, sex, sab, dom) e hora.",
                                        [("diario 12:00", "", False)]), feito)

    def action_detalhes(self):
        if self.atual:
            itens = self.atual["itens"]
            texto = "\n".join(itens[:40]) or "Nada a mostrar."
            self.app.push_screen(Leitura(f"{scans.SCANS[self.chave][0]}\n{self.atual['resumo']}\n\n{texto}"
                                         + (f"\n… e mais {len(itens) - 40}" if len(itens) > 40 else "")))


class Quarentena(Aba):
    TITULO = "Quarentena"
    COLUNAS = ("Situação", "Arquivo", "Vírus", "De onde veio", "Quando")
    DICA = "Isolado: guardado sem poder abrir. Esperando você: suspeito que ainda está no lugar. O ClamTk mostra os mesmos isolados."
    BINDINGS = [Binding("i", "isolar", "Isolar"), Binding("v", "restaurar", "Restaurar"),
                Binding("x", "apagar", "Apagar"), Binding("g", "ignorar", "Ignorar"),
                Binding("o", "antiga", "Quarentena antiga")]

    def atualizar(self):
        itens = [(f"achado|{a['caminho']}", a, (cor("esperando você", "critical"), Path(a["caminho"]).name, a["virus"],
                                               str(Path(a["caminho"]).parent), curta(a["quando"])))
                 for a in quarentena.achados()]
        itens += [(f"isolado|{q['nome']}", q, ("isolado", q["nome"], q["virus"] or "—", q["origem"] or "desconhecida",
                                               curta(q["quando"]))) for q in quarentena.listar()]
        self.preencher(itens)
        antigos = quarentena.quantos_antigos()
        self.dica(f"Há {antigos} arquivo(s) na quarentena dos scripts antigos. Aperte o para trazê-los." if antigos else self.DICA)

    def action_antiga(self):
        antigos = quarentena.quantos_antigos()
        if not antigos:
            self.app.notify("Não há nada em ~/.quarantine.")
            return

        def importar():
            certos, falhas = quarentena.importar_antiga()
            self.app.notify(f"{certos} arquivo(s) trazido(s)." + (f" Não consegui trazer: {', '.join(falhas[:5])}" if falhas else ""),
                            severity="warning" if falhas else "information", timeout=10)
            self.atualizar()
        self.app.perguntar(f"Trazer {antigos} arquivo(s) de ~/.quarantine para esta quarentena?\n\nOs scripts antigos não "
                           "anotavam a origem: ao restaurar, eles vão para a sua pasta pessoal.", importar, "Trazer")

    def _tentar(self, acao, mensagem):
        try:
            acao()
            self.app.notify(mensagem)
        except (OSError, ValueError) as erro:
            self.app.notify(str(erro), severity="error", timeout=10)
        self.atualizar()

    def _e(self, tipo):
        return bool(self.chave) and self.chave.startswith(tipo + "|")

    def action_isolar(self):
        if self._e("achado"):
            a = self.atual
            self.app.perguntar(f"Isolar este arquivo?\n\n{a['caminho']}", lambda: self._tentar(
                lambda: quarentena.isolar(a["caminho"], a["virus"]), "Isolado."))

    def action_ignorar(self):
        if self._e("achado"):
            caminho = self.atual["caminho"]
            self.app.perguntar(f"Tirar da lista e deixar o arquivo onde está?\n\n{caminho}", lambda: self._tentar(
                lambda: quarentena.ignorar(caminho), "Retirado da lista. O arquivo continua lá."))

    def action_restaurar(self):
        if self._e("isolado"):
            nome = self.atual["nome"]
            self.app.perguntar(f"Devolver {nome} ao lugar de origem?\n\nSó faça isso se tiver certeza de que foi engano "
                               "do antivírus. Ele não será mais acusado enquanto não mudar.", lambda: self._tentar(lambda: quarentena.restaurar(nome), "Restaurado."))

    def action_apagar(self):
        if self._e("isolado"):
            nome = self.atual["nome"]
            self.app.perguntar(f"Apagar {nome} para sempre?\n\nNão dá para desfazer.", lambda: self._tentar(
                lambda: quarentena.apagar(nome), "Apagado."))


class Vpn(Aba):
    TITULO = "VPN"
    COLUNAS = ("", "Perfil", "País", "Tipo", "Latência")
    PASSOS = ("Como começar, de graça, com o Proton VPN\n\n"
              "1. Crie uma conta grátis em account.protonvpn.com\n"
              "2. No menu, abra Downloads e vá até 'Configuração do WireGuard'\n"
              "3. Escolha Linux, um país do plano grátis, e baixe o arquivo\n"
              "4. Repita para os países que quiser\n"
              "5. Volte aqui e aperte i para importar\n\n"
              "Depois, f conecta ao mais rápido. Do Brasil, Estados Unidos e Canadá\n"
              "costumam responder melhor. Arquivos .ovpn também servem.\n\n"
              "O arquivo baixado contém uma chave só sua: não mande para ninguém.")
    BINDINGS = [
        Binding("enter", "conectar", "Conectar", priority=True), Binding("f", "mais_rapido", "Mais rápido"),
        Binding("z", "desligar", "Desligar"), Binding("i", "importar", "Importar"), Binding("m", "medir", "Medir"),
        Binding("x", "remover", "Apagar perfil"), Binding("s", "senha", "Senha OpenVPN"),
        Binding("o", "antigos", "Perfis antigos"), Binding("l", "ao_ligar", "Ligar no boot"), Binding("d", "passos", "Passo a passo"),
    ]

    def __init__(self):
        super().__init__()
        self.medidas = {}

    def on_mount(self):
        super().on_mount()
        if self.linhas and self._estado().get("situacao") != "ligada":
            self.medir()

    @staticmethod
    def _estado():
        return ler_json(vpn.ESTADO, {}) or {}

    def perfis(self):
        return vpn.ordenar([{**p, "ms": self.medidas.get(p["nome"])} for p in ler_json(vpn.INDICE, []) or []])

    def atualizar(self):
        estado, itens = self._estado(), []
        for p in self.perfis():
            ligada = estado.get("situacao") == "ligada" and estado.get("nome") == p["nome"]
            ms = f"{p['ms']} ms" if p["ms"] is not None else ("sem resposta" if p["nome"] in self.medidas else "—")
            itens.append((p["nome"], p, (cor("● ligada", "ligada") if ligada else "", p["nome"], p["pais"] or "?", p["tipo"], ms)))
        self.preencher(itens)
        if not itens:
            self.dica("Nenhum perfil ainda. Aperte d para ver o passo a passo, e i para importar.")
        elif estado.get("situacao") == "ligada":
            self.dica(f"Ligada em {estado['nome']} desde {curta(estado['quando'])}. Se ela cair, você recebe um aviso, "
                      "e a internet continua sem VPN.")
        elif estado.get("situacao") == "caiu":
            self.dica(f"A VPN caiu ({estado['nome']}, {curta(estado['quando'])}). Os sites veem seu endereço real. f reconecta.")
        else:
            self.dica("Desligada: os sites veem seu endereço real.")

    @work(thread=True, exclusive=True)
    def medir(self):
        perfis = ler_json(vpn.INDICE, []) or []
        with ThreadPoolExecutor(8) as grupo:
            medidas = dict(zip([p["nome"] for p in perfis], grupo.map(lambda p: vpn.latencia(p["host"]), perfis)))

        def mostrar():
            self.medidas = medidas
            self.atualizar()
        self.app.call_from_thread(mostrar)

    def action_medir(self):
        if self._estado().get("situacao") == "ligada":
            self.app.notify("Desligue a VPN antes: com ela ligada, a medida sai errada.", severity="warning")
        else:
            self.app.notify("Medindo…")
            self.medir()

    def action_conectar(self):
        if self.chave:
            self.admin("vpn-conectar", self.chave)

    def action_mais_rapido(self):
        perfis = self.perfis()
        if not perfis:
            self.action_passos()
        elif not self.medidas and self._estado().get("situacao") != "ligada":
            self.app.notify("Ainda medindo. Tente de novo em alguns segundos.")
            self.medir()
        else:
            self.admin("vpn-conectar", perfis[0]["nome"])

    def action_desligar(self):
        self.admin("vpn-desligar")

    def action_passos(self):
        self.app.push_screen(Leitura(self.PASSOS))

    def action_importar(self):
        pasta = scans.pasta_downloads()
        achados = sorted([*pasta.glob("*.conf"), *pasta.glob("*.ovpn")], key=lambda a: -a.stat().st_mtime) if pasta.is_dir() else []

        def feito(respostas):
            if not respostas or not respostas[0]:
                return
            arquivo = Path(os.path.expanduser(respostas[0]))
            nome = respostas[1] or re.sub(r"[^A-Za-z0-9._#-]", "-", arquivo.stem).lstrip("-._#")[:64]
            try:
                texto = arquivo.read_text(encoding="utf-8", errors="replace")
            except OSError as erro:
                self.app.notify(f"Não consegui ler o arquivo: {erro.strerror}", severity="error")
                return
            if self.admin("vpn-importar", nome, entrada=texto):
                self.app.notify(f"Importado. Agora apague {arquivo.name}: ele contém sua chave.", timeout=12)
                self.medir()
        self.app.push_screen(Formulario(
            "Importar arquivo de VPN (.conf ou .ovpn)\n\nO mais recente da pasta Downloads já vem preenchido. "
            "No nome, comece pela sigla do país, como US-1.",
            [("Caminho do arquivo", str(achados[0]) if achados else "", False), ("Nome (opcional)", "", False)]), feito)

    def action_antigos(self):
        self.app.perguntar("Importar os perfis que já existem em /etc/openvpn?\n\nOs originais ficam onde estão.",
                           lambda: self.admin("vpn-importar-antigos"), "Importar")

    def action_remover(self):
        if self.chave:
            nome = self.chave
            self.app.perguntar(f"Apagar o perfil {nome}?", lambda: self.admin("vpn-remover", nome))

    def action_senha(self):
        def feito(respostas):
            if respostas and all(respostas):
                self.admin("vpn-credencial", entrada="\n".join(respostas))
        self.app.push_screen(Formulario(
            "Usuário e senha de OpenVPN\n\nSó para perfis .ovpn. No Proton, eles são diferentes dos da sua conta: "
            "ficam em Conta, 'Usuário OpenVPN / IKEv2'.", [("Usuário", "", False), ("Senha", "", True)]), feito)

    def action_ao_ligar(self):
        ligado = rodar(["systemctl", "is-enabled", "--quiet", "secops-vpn.service"]).returncode == 0
        texto = "Parar de ligar a VPN junto com o computador?" if ligado else "Ligar a última VPN usada junto com o computador?"
        self.app.perguntar(texto, lambda: self.admin("vpn-ao-ligar", "nao" if ligado else "sim"))


class Avisos(Aba):
    TITULO = "Avisos"
    COLUNAS = ("Quando", "Aviso", "Detalhe")
    DICA = "Os mais recentes primeiro."
    BINDINGS = [Binding("d", "detalhes", "Detalhes")]

    def atualizar(self):
        pasta, itens = estado_do_usuario(), []
        try:
            linhas = (pasta / "avisos.jsonl").read_text(encoding="utf-8").splitlines()
        except OSError:
            linhas = []
        for n, linha in reversed(list(enumerate(linhas))):
            try:
                a = json.loads(linha)
            except ValueError:
                continue
            itens.append((f"{n}|{a['quando']}", a, (curta(a["quando"]), cor(a["titulo"], a["urgencia"]), a["texto"])))
        self.preencher(itens)
        if ler_json(pasta / "notificacao.json", {"funciona": True})["funciona"] is False:
            self.dica("As notificações não estão aparecendo: sua sessão não tem um programa para isso. "
                      "Em ambientes como Hyprland e Sway, instale o mako, o dunst ou o swaync.")

    def action_detalhes(self):
        if self.atual:
            self.app.push_screen(Leitura(f"{self.atual['titulo']}\n{curta(self.atual['quando'])}\n\n{self.atual['texto']}"))


class Estado(Aba):
    TITULO = "Estado"
    COLUNAS = ("Proteção", "Situação", "O que fazer")
    DICA = "Um resumo das proteções deste computador."

    def atualizar(self):
        e = ler_json(RUN / "estado.json", None)
        if e is None:
            self.dica("Ainda sem dados do coletor. Confira: systemctl status secops-coletor")
            return
        dias = e["base_dias"]
        certo, errado = lambda t: cor(t, "limpo"), lambda t: cor(t, "achou")
        linhas = [
            ("Firewall", certo("ligado") if e["firewall"] else errado("desligado"), "" if e["firewall"] else "sudo ufw enable"),
            ("DNS criptografado", certo("Quad9") if e["dns"] else cor("outro DNS", "incompleto"),
             "" if e["dns"] else "Normal com a VPN ligada ou se você escolheu outro"),
            ("Proteção do sistema", certo(e["protecao"]) if e["protecao"] else errado("desligada"),
             "" if e["protecao"] else "Reinicie; se continuar, veja a documentação da sua distro"),
            ("Lista de vírus", errado("ausente") if dias is None else certo(f"{dias} dia(s)") if dias <= 7 else errado(f"{dias} dias"),
             "" if dias is not None and dias <= 7 else "Confira: systemctl status '*freshclam*'"),
            ("Vigia do SSH", certo("ligado") if e["fail2ban"] else (errado("desligado") if e["ssh"] else "sem SSH, não precisa"),
             "sudo systemctl enable --now fail2ban" if e["ssh"] and not e["fail2ban"] else ""),
            ("Avisos", certo("ligados") if e["avisos"] else errado("parados"),
             "" if e["avisos"] else "sudo systemctl restart secops-avisos"),
        ]
        self.preencher([(l[0], l, l) for l in linhas])


# ------------------------------------------------------------- aplicativo
class Secops(App):
    TITLE = "secops"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    DataTable { height: 1fr; }
    .dica { height: auto; padding: 0 1; color: $text-muted; }
    Pergunta, Formulario, Leitura { align: center middle; }
    .janela { width: 80; max-width: 95%; height: auto; max-height: 90%; padding: 1 2; border: round $primary;
              background: $surface; overflow-y: auto; }
    .janela Static { height: auto; }
    .janela Input { margin-top: 1; }
    .botoes { height: auto; margin-top: 1; align-horizontal: right; }
    .botoes Button { margin-left: 2; }
    """
    BINDINGS = [Binding("q", "quit", "Sair"),
                Binding("right_square_bracket", "aba(1)", "Próxima aba", key_display="]"),
                Binding("left_square_bracket", "aba(-1)", "Aba anterior", show=False)]

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent():
            for aba in (Portas, Scans, Quarentena, Vpn, Avisos, Estado):
                yield aba()
        yield Footer()

    def on_mount(self):
        self.set_interval(15, self._renovar)

    @property
    def aba(self):
        return self.query_one(TabbedContent).active_pane

    def _renovar(self):
        # Não mexe na tabela por baixo de uma janela aberta.
        if len(self.screen_stack) == 1 and self.aba is not None:
            self.aba.atualizar()

    def on_tabbed_content_tab_activated(self, evento):
        evento.pane.atualizar()
        evento.pane.tabela.focus()

    def action_aba(self, passo):
        abas = [a.id for a in self.query(Aba)]
        conteudo = self.query_one(TabbedContent)
        conteudo.active = abas[(abas.index(conteudo.active) + passo) % len(abas)]

    def notify(self, message, **opcoes):
        """As mensagens citam nomes de arquivos, que não podem ser lidos como formatação."""
        super().notify(escape(message), **opcoes)

    def perguntar(self, texto, acao, sim="Sim"):
        self.push_screen(Pergunta(texto, sim), lambda resposta: acao() if resposta else None)

    def administrar(self, *argumentos, entrada=None):
        """Sai da tela, pede a senha pelo sudo, mostra o resultado e volta."""
        with self.suspend():
            print(f"\nsecops: {argumentos[0].replace('-', ' ')} precisa da senha de administrador.\n", flush=True)
            respostas = []
            try:
                # A senha é pedida no terminal, à parte. A resposta aparece aqui e depois na tela.
                with subprocess.Popen(["sudo", ADMIN, *argumentos], text=True, stdout=subprocess.PIPE,
                                      stdin=None if entrada is None else subprocess.PIPE) as processo:
                    if entrada is not None:
                        processo.stdin.write(entrada)
                        processo.stdin.close()
                    for linha in processo.stdout:
                        print(linha, end="", flush=True)
                        respostas.append(linha.strip())
                codigo = processo.returncode
                if codigo:
                    input("\nNão deu certo. Enter volta para a tela. ")
            except (KeyboardInterrupt, EOFError, OSError):
                codigo = 1
        if not codigo:
            self.notify("\n".join(respostas) or "Feito.", timeout=12 if len(respostas) > 1 else 5)
        return codigo == 0


def principal():
    Secops().run()
