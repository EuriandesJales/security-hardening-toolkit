# Security Hardening Toolkit: design da unificação

Data: 24/12/2026 · Situação: aprovado em 24/12/2026

Marcação usada: **[pedido]** foi decidido pelo dono do projeto; **[minha escolha]** é proposta de quem escreveu e pode ser trocada; **[pendente]** ainda falta confirmar.

## 1. Intuito

Dar segurança mínima, de fácil acesso, a quem usa Linux: um comando instala e configura as ferramentas, outro abre uma tela para acompanhar e ajustar. **[pedido]**

**Para quem:** usuário mediano, disposto a pesquisar e aprender. O terminal não é problema, desde que seja amigável. **[pedido]**

**Também serve como** peça de portfólio: código legível, testado e bem documentado. [leitura minha, a partir do checklist do GitHub]

**Pronto quando:** scripts unificados, aprovados no ShellCheck, e README completo com evidência de uso. **[pedido]**

## 2. Objetivos e limites

**Objetivos**
- Um instalador para as famílias Debian, Fedora, Arch e openSUSE.
- SecOps que diz qual programa abriu cada porta e não repete aviso do que já é conhecido.
- Scans agendados e verificação de pendrive ao montar.
- VPN gratuita com troca de país e escolha do mais rápido.
- DNS criptografado, navegador protegido, README completo.

**Fora do escopo**
- Servidores, sistemas imutáveis (Silverblue, MicroOS, SteamOS) e sistemas sem systemd: o instalador explica e sai sem alterar nada.
- Proxy gratuito, limpeza automática de cookies, bloqueio de tráfego quando a VPN cai. **[pedido]**
- Wazuh e Docker: continuam só como ideias futuras no README.

**Seria um fracasso se**
- deixasse o PC sem iniciar, sem internet ou sem acesso remoto;
- enchesse a pessoa de avisos repetidos (hoje foram 67 em um dia);
- prometesse proteção que não entrega.

## 3. O que existe hoje

| Arquivo | Destino |
|---|---|
| `src/arch.sh`, `src/debian.sh`, `src/security-suite.sh` | absorvidos; ficam em `legado/` até a etapa 6 |
| `security-suite-opensuse.sh` | idem |
| `03-host-hardening-secops.sh` | idem; ver seção 9 |
| `src/*.log` | removidos; `.gitignore` impede novos. Continuam no histórico do Git, que não será reescrito |

**Defeitos conhecidos que a unificação corrige**
1. O script aborta no Arch porque `openvpn.service` não existe.
2. Os agendamentos do ClamAV em cron usam quebra de linha com `\`, que o cron não aceita.
3. `ufw allow ssh` libera só a porta 22. Quem usa outra porta perde o acesso remoto.
4. O alerta de portas compara com uma lista que nunca é atualizada, não mostra o programa e trata portas temporárias como novidade.
5. `/usr/local/bin/egrep` substitui um comando do sistema e esconde erros.
6. `clam-deep` isola arquivos numa pasta que o ClamTk não mostra.
7. No openSUSE, só o grupo `firejail` pode usar o Firejail. Como o script não inclui o usuário, `sandbox-run` falha e o Firefox abre sem proteção, sem avisar.

## 4. Formas consideradas

| Forma | A favor | Contra |
|---|---|---|
| **1. Um comando, código em módulos (escolhida) [pedido]** | partes testáveis e independentes; reaproveita o Bash atual | exige baixar o repositório |
| 2. Tudo em um `.sh` | um arquivo só | milhares de linhas, Python embutido, difícil de testar |
| 3. Tudo em Python | uma linguagem só | reescreve o que já funciona; ShellCheck perde sentido |

```
security-hardening-toolkit/
├─ install.sh       único arquivo que a pessoa roda
├─ lib/             detecção da família, log, simulação, backup, gravação de arquivos
├─ familias/        apt.sh  dnf.sh  pacman.sh  zypper.sh
├─ modulos/         um arquivo por assunto
├─ arquivos/        configurações prontas, copiadas para o sistema
├─ secops/          TUI, coletor e avisos (Python)
├─ legado/          scripts antigos, até a etapa 6
├─ testes/
├─ docs/
└─ README.md  LICENSE (MIT)  .gitignore
```

## 5. Instalador

**Uso** (como usuário comum; o script pede `sudo` quando precisa e configura a conta de quem o rodou)
- `./install.sh` mostra a lista de módulos, com os padrões já marcados, e pede confirmação.
- `./install.sh --dry-run` mostra pacotes, arquivos e comandos sem alterar nada. Funciona sem root.
- `./install.sh --yes` aceita os padrões sem perguntar.
- `./install.sh --so firewall,vpn` roda só os módulos citados.

**Ordem**
1. Identificar a família por `ID` e `ID_LIKE` e confirmar que o gerenciador de pacotes existe.
2. Instalar `git` e `etckeeper` e fazer um commit do estado inicial de `/etc`. **[pedido]** Se `/etc` já for versionado, faz commit só do que estiver pendente. Se este passo falhar, o instalador para.
3. Listar o que existe de instalações antigas e pedir confirmação para substituir (seção 9).
4. Rodar os módulos. Cada um só remove o item antigo depois que seu substituto estiver funcionando.
5. Fazer um commit final e mostrar o resumo: feito, pulado (com motivo) ou falhou (com o que fazer).

**Regras**
- `/etc/.git` só é acessível ao root e nunca recebe endereço remoto: contém senhas e chaves.
- Se um módulo falhar, os outros continuam.
- Rodar de novo não duplica nada e não apaga escolhas da pessoa.
- Pacote ausente na família gera aviso, não erro.
- Log em `/var/log/secops/`, legível só pelo root.

**Pacotes por família** (conferido em 24/12/2026)

| Pacote | Debian | Fedora | Arch | openSUSE |
|---|---|---|---|---|
| ufw, clamav, firejail, etckeeper, fail2ban, wireguard-tools, openvpn, flatpak | sim | sim | sim | sim |
| rkhunter | sim | sim | sim | **não** |
| chkrootkit | sim | sim | AUR | **não** |
| gufw (extra) | sim | **não** | sim | **não** |
| clamtk | sim | sim | sim | sim |
| Brave | repositório oficial | repositório oficial | AUR | repositório oficial |

No AUR, usa `yay` ou `paru` como o usuário comum, se um deles existir. Se não, avisa e segue.

## 6. Módulos

| Módulo | Padrão | O que faz |
|---|---|---|
| firewall | ligado | UFW: bloqueia entrada, libera saída |
| antivirus | ligado | ClamAV, atualização da base, ClamTk |
| scans | ligado | agendamentos com systemd timer |
| usb | ligado | verifica o pendrive ao montar |
| rootkit | ligado | rkhunter e chkrootkit, onde existirem |
| portas e avisos | ligado | SecOps e TUI |
| dns | ligado | DNS criptografado com bloqueio de sites maliciosos |
| kernel | ligado | ajustes sysctl; no Arch, também AppArmor no boot |
| vpn | ligado | prepara o WireGuard e o OpenVPN; só conecta quando a pessoa pedir |
| navegador | ligado | Brave e Bitwarden |
| sandbox | ligado | Firejail, `sandbox-run` e Flatseal |
| gpg | ligado | instala o GnuPG; não cria chaves |
| ssh | automático | fail2ban, só se o servidor SSH estiver ativo |
| wayland | **desligado** | preferências do `03` para evitar X11; podem quebrar aplicativos |

### Firewall
- Desativa e mascara o `firewalld` (padrão no Fedora e openSUSE), avisando antes.
- Se o SSH estiver ativo, descobre a **porta real** e a libera com limite de tentativas **antes** de ligar o UFW.
- Mantém as regras de máquinas virtuais (libvirt) do `03`.
- Avisa que portas publicadas pelo Docker passam por fora do UFW.

### Kernel **[pedido: manter as duas partes]**
- **Parte 1, todas as famílias:** os ajustes sysctl do `03`, em um único arquivo em `/etc/sysctl.d/`.
- **Parte 2, só na família Arch:** liga o AppArmor com `lsm=landlock,lockdown,yama,integrity,apparmor,bpf`.
  - Instala o AppArmor e liga o serviço dele.
  - Só altera o **GRUB**, tratado como padrão **[pedido]**. Com outro carregador, mostra como fazer à mão. Não troca o carregador da pessoa.
  - Pula se já houver `lsm=`, AppArmor ou SELinux ativo.
  - Faz cópia da configuração, gera o novo arquivo do GRUB em local temporário, valida e só então substitui. Qualquer erro restaura a cópia.
- Nas outras famílias, só confere se SELinux ou AppArmor está ativo e avisa se não estiver.

### DNS **[pedido]**
- `systemd-resolved` com DNS sobre TLS. Provedor: Quad9, que bloqueia domínios maliciosos. **[minha escolha]**
- Modo oportunista: se a rede não aceitar criptografia, a internet continua funcionando sem ela. O README explica essa limitação. **[minha escolha]**
- Se a resolução de nomes falhar no teste final, volta à configuração anterior.
- Com a VPN ligada, vale somente o DNS da VPN.

### Navegador **[pedido: Brave]**
- Instala o Brave e o Bitwarden por política em `/etc/brave/policies/managed/`, no modo que permite à pessoa desativar a extensão. O Brave já bloqueia anúncios, rastreadores e avisos de cookies.
- Se houver Chrome ou Firefox, oferece uBlock Origin (Lite no Chrome), Privacy Badger, Bitwarden e Consent-O-Matic.
- Bitdefender TrafficLight / Web Sage: opcional, desmarcado, pois pede conta.
- Nunca sobrescreve uma política que já exista. Avisa que o navegador pode aparecer como "gerenciado".

### Sandbox
- Mantém `sandbox-run` do `03`. Os atalhos que abrem navegadores e outros programas sempre no Firejail ficam desligados por padrão, pois podem quebrar programas. **[minha escolha]**
- Flatseal instalado pelo Flathub.

## 7. SecOps

Quatro peças, com o mínimo de privilégio:

| Peça | Roda como | Função |
|---|---|---|
| coletor | root, serviço | a cada 30 s, lista portas, programa e usuário e grava em `/run/secops/` |
| avisos | usuário, serviço da sessão | lê o coletor e o journal, observa pendrives e mostra notificações |
| `secops` | usuário | a TUI |
| `secops-admin` | root, via `sudo` | executa ações de uma lista fechada, validando cada valor recebido |

Os dados do coletor só podem ser lidos pelo root e pelo usuário que instalou. A TUI nunca roda como root. Ao alterar algo, pede a senha pelo `sudo`.

```
┌ secops ──────────────────────────────────────────────────────────┐
│ [Portas]  Scans  Quarentena  VPN  Avisos  Estado                 │
├───────┬──────┬────────────┬──────────┬───────────┬───────────────┤
│ Porta │ Tipo │ Programa   │ Usuário  │ Alcance   │ Situação      │
│ 2222  │ tcp  │ sshd       │ root     │ rede      │ conhecida     │
│ 25    │ tcp  │ master     │ root     │ rede      │ NOVA          │
│ 6768  │ tcp  │ orca-ide   │ voce     │ só local  │ —             │
├───────┴──────┴────────────┴──────────┴───────────┴───────────────┤
│ c conhecida  a abrir  b bloquear  d detalhes  t todas conhecidas │
└──────────────────────────────────────────────────────────────────┘
```

**Regras das portas** (corrigem a lógica atual)
- Uma porta é identificada por **programa + tipo + número + alcance**. Portas temporárias, na faixa que o kernel reserva, são identificadas só pelo programa.
- Portas acessíveis **só da própria máquina** aparecem na lista, mas não geram aviso.
- Cada porta nova avisa **uma vez**. Volta a avisar apenas se outro programa assumir a porta.
- "Conhecida" fica salvo em `/var/lib/secops/` e pode ser desfeito.
- Na primeira execução, há um só aviso: "N portas para revisar".
- "Detalhes" mostra o caminho do programa, o pacote de origem e o serviço.
- "Abrir" e "Bloquear" criam regras no UFW. A tela explica que bloquear impede o acesso de fora, mas não fecha o programa.
- Bloquear a porta do SSH pede uma segunda confirmação.

**Outros avisos:** mantém as regras do journal que já existem (falha de sudo e su, login SSH, AppArmor, SELinux, fail2ban), agrupando repetições. A verificação diária de programas SUID passa a seguir a mesma ideia de "conhecido".

Se não houver programa de notificações na sessão, a TUI mostra os avisos e explica o que instalar.

**Tecnologia:** Python e Textual 2.1 ou mais novo. Usa o pacote da distro; se for antigo (caso do Ubuntu 24.04), instala uma versão fixa em pasta isolada, em `/opt/secops`. **[minha escolha]**

## 8. Scans, USB, quarentena e VPN

### Scans agendados
Systemd timer com `Persistent=true`: se o PC estava desligado na hora, roda depois que ligar. Prioridade baixa de CPU e disco.

| Scan | Quando [minha escolha] |
|---|---|
| Downloads | todo dia, 12:00 |
| Pasta pessoal completa | semanal |
| rkhunter e chkrootkit | semanal, um independente do outro |
| Integridade dos arquivos de pacotes | semanal |
| Programas com permissão especial (SUID) | todo dia |

A TUI mostra o último resultado e o próximo horário, permite rodar agora e mudar dia e hora.

O rkhunter confere arquivos pelo gerenciador de pacotes no Debian, Fedora e openSUSE. No Arch, atualiza a referência depois de cada transação do pacman, para não avisar a cada atualização.

### USB **[pedido]**
- Ao **montar** um dispositivo removível, avisa "Verificando…" e depois o resultado.
- Só avisa; não impede o uso durante a verificação. O README diz isso e que o ClamAV detecta menos que antivírus comerciais.
- Remover o pendrive no meio gera "verificação incompleta", nunca "limpo".

### Quarentena **[pedido: visível no ClamTk]**
- Usa `~/.clamtk/viruses` e registra a origem no formato do ClamTk, para "Restaurar" funcionar.
- Na pasta pessoal, isola automaticamente. Em pendrive, pergunta antes. Em arquivo do sistema, só avisa. **[minha escolha]**
- O ClamTk não é mais mantido: scans e avisos não dependem dele. A TUI também lista, restaura e apaga, com confirmação.

### VPN **[pedido: Proton grátis, troca de país, menor latência]**
1. A pessoa cria a conta grátis e baixa os arquivos dos países desejados. A TUI mostra o passo a passo.
2. A TUI importa `.conf` (WireGuard, recomendado) ou `.ovpn` (OpenVPN, alternativa).
3. Mede a latência, ordena a lista e conecta ao mais rápido. A pessoa pode escolher outro país.
4. Se a conexão cair sem ela pedir, notifica que os sites voltaram a ver o IP real e oferece reconectar. **Não bloqueia o tráfego.** **[pedido]**

Regras:
- Arquivos importados são tratados como não confiáveis: remove tudo que execute comandos (`PostUp`, `up`, `plugin` e similares). Ficam legíveis só pelo root.
- Com o túnel ativo, IPv6 passa por ele ou é bloqueado, para não revelar o país.
- Não conecta no boot, a menos que a pessoa ligue essa opção.

**[pendente]** Confirmar numa conta grátis se dá para baixar o arquivo de um país específico. Se não der, a TUI passa a usar o app oficial do Proton, com país sorteado. Só este módulo muda.

## 9. Migração de quem já usa os scripts antigos

O instalador lista o que encontrou e pede confirmação antes de remover:
- `/etc/cron.d/clamav-scan-diario`, `rootkit-scan-diario`, `secops-audit`
- `secops-monitor.service` e `/usr/local/lib/secops/`
- `/usr/local/bin/egrep`, somente se o conteúdo for o criado pelos scripts
- `secops-audit`, `vpn-br-select`, timers `secops-*` e o plugin do zypper
- o bloco de atalhos em `.bashrc` e `.zshrc`: ficam só `jail`, `jail-net` e `jail-shell`; o resto passa para a TUI

Perfis em `/etc/openvpn` e arquivos em `~/.quarantine` **não são apagados**. A TUI oferece importá-los.

Do `03`, o plugin próprio do zypper sai, porque o etckeeper já tem integração com os gerenciadores. O journal persistente continua, no módulo de avisos.

## 10. README

Intuito · instalação em 3 passos · o que cada módulo instala · distros testadas, com data · `--dry-run` · riscos · como desfazer cada módulo · uso da TUI · limites conhecidos · captura do terminal · ideias futuras.

A linguagem é a do usuário mediano. Só entram como "testadas" as distros com teste registrado. Não cita sites específicos como motivo para usar a VPN. O README deve orientar a ler o script antes de rodar.

## 11. Testes

| O quê | Como |
|---|---|
| Bash | ShellCheck sem avisos; testes com `bats` |
| Python | `pytest`: regras das portas, quarentena, limpeza de arquivos de VPN |
| Instalação nas famílias | contêineres: Debian, Ubuntu LTS, Fedora, Arch, openSUSE Tumbleweed |
| Firewall, kernel, GRUB, USB | máquinas virtuais, pois contêiner não reproduz |
| `--dry-run` | comparar o sistema antes e depois: nada pode mudar |
| Rodar duas vezes | a segunda não altera nada |
| Detecção de vírus | arquivo de teste EICAR |

ShellCheck e testes rápidos rodam no GitHub Actions. **[minha escolha]**

## 12. Etapas

Cada etapa termina funcionando e com sua parte do README.

1. **Base:** instalador, famílias, etckeeper, migração, firewall, kernel, DNS, sandbox, GPG e SSH.
2. **SecOps:** coletor, avisos e TUI de portas.
3. **Proteção de arquivos:** antivírus, scans, rootkit, USB e quarentena.
4. **VPN.**
5. **Navegador.**
6. **Acabamento:** Wayland, README final, captura do terminal e evidência de uso.

A migração de cada item antigo acontece na etapa que entrega seu substituto, para ninguém ficar sem proteção no intervalo.

## 13. Fica a critério de quem constrói

Nomes internos, formato dos arquivos em `/var/lib/secops`, forma de detectar a montagem do pendrive, uso ou não do serviço `clamd` para acelerar scans, textos das mensagens e atalhos da TUI.
