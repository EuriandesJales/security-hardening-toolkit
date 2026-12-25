# Security Hardening Toolkit

Segurança mínima, de fácil acesso, para quem usa Linux no dia a dia.

Um comando instala e configura o básico que quase todo computador deveria ter: firewall, DNS
criptografado, antivírus com verificações agendadas, VPN e um navegador mais seguro. Outro
comando abre um painel no terminal para acompanhar tudo. Foi feito para as famílias Debian,
Fedora, Arch e openSUSE.

> [!WARNING]
> **Projeto em fase de testes.** Só o Debian 13 passou em todos os testes em máquina virtual; no
> openSUSE há falhas em aberto. Veja [onde foi testado](#onde-foi-testado). Por enquanto, prefira
> uma máquina virtual ou um computador que não faça falta, e comece sempre por `./install.sh --dry-run`.

[Instalação](#instalação) · [Módulos](#o-que-cada-módulo-faz) · [Painel](#o-painel) ·
[Como desfazer](#como-desfazer) · [Riscos](#riscos-que-você-deve-conhecer) ·
[Testes](#onde-foi-testado) · [Ideias futuras](#ideias-futuras) · [Licença](#licença)

**O que esta ferramenta não faz:** não torna o computador invulnerável, não substitui as
atualizações do sistema, não esconde quem você é na internet e não protege quem digita a
senha num site falso. Ela diminui os riscos mais comuns; o resto ainda depende de você.

## Instalação

Leia antes de rodar: um script que pede a senha de administrador pode fazer qualquer coisa.

```bash
git clone https://github.com/EuriandesJales/security-hardening-toolkit.git
cd security-hardening-toolkit
./install.sh --dry-run   # mostra o que seria feito, sem alterar nada
./install.sh             # abre o menu e instala
```

Rode com a sua conta comum. O script pede `sudo` quando precisa.

| Opção | Para que serve |
|---|---|
| `--dry-run` | Mostra o que seria feito, sem alterar nada |
| `--yes` | Aceita os módulos padrão sem perguntar |
| `--so firewall,dns` | Roda só os módulos citados |
| `--listar` | Mostra os módulos |

Pode rodar de novo quando quiser: o que já está pronto não é refeito.

## O que cada módulo faz

Antes de qualquer mudança, a ferramenta instala o `etckeeper` e guarda o estado atual de
`/etc`, a pasta de configurações do sistema. Se isso falhar, ela para sem alterar nada.

| Módulo | O que faz |
|---|---|
| `firewall` | Instala o UFW, bloqueia o que vem de fora e libera o que sai. Se você usa SSH, libera a porta certa, com limite de tentativas |
| `ssh` | Instala o fail2ban, que bloqueia por 1 hora quem erra a senha do SSH 5 vezes. Só entra se o computador aceita SSH |
| `kernel` | Esconde informações internas do kernel e dificulta alguns ataques. Na família Arch com GRUB, também liga o AppArmor no boot |
| `dns` | Usa o Quad9, que criptografa as consultas e bloqueia sites maliciosos conhecidos. Se você já escolheu um DNS, inclusive nas configurações de rede, ele é mantido |
| `antivirus` | Instala o ClamAV e mantém a lista de vírus atualizada. Com interface gráfica, instala também o ClamTk |
| `secops` | Instala o painel `secops` e as notificações |
| `scans` | Agenda verificações da pasta Downloads, da pasta pessoal e dos programas do sistema |
| `rootkit` | Procura rootkits toda semana com rkhunter e chkrootkit, nas distros que os oferecem |
| `usb` | Procura vírus no pendrive ao conectar e avisa o resultado |
| `vpn` | Prepara o WireGuard e o OpenVPN. Só conecta quando você pedir |
| `navegador` | Instala o Brave, que já bloqueia anúncios e rastreadores, e o Bitwarden, para guardar senhas |
| `extensoes` | Se você tem Firefox, Chrome ou Chromium, acrescenta uBlock Origin, Privacy Badger, Bitwarden e Consent-O-Matic |
| `sandbox` | Instala o Firejail e, onde há interface gráfica, o Flatseal, para controlar as permissões dos programas Flatpak |
| `gpg` | Instala o GnuPG. Não cria chaves |
| `wayland` | Desligado por padrão. Faz os programas preferirem o Wayland ao X11; pode atrapalhar programas antigos |
| `trafficlight` | Desligado por padrão. Acrescenta a extensão da Bitdefender, que pede uma conta |

## O painel

```bash
secops
```

![Aba Portas do painel secops](docs/imagens/portas.svg)

*Imagem de exemplo, com dados fictícios.*

Mude de aba com `]` ou com o mouse. As teclas de cada aba aparecem no rodapé. O painel roda
com a sua conta e só pede a senha de administrador quando você manda alterar algo.

- **Portas:** qual programa abriu cada porta e quem pode acessá-la. Você é avisado uma vez de cada
  porta nova. Marque como conhecidas as que reconhece, e abra ou bloqueie as outras. Bloquear
  impede o acesso de fora, mas não fecha o programa.
- **Scans:** o resultado e o próximo horário de cada verificação. Dá para rodar na hora e mudar o horário.
- **Quarentena:** os arquivos suspeitos. Dá para isolar, restaurar ou apagar. O ClamTk mostra os mesmos isolados.
- **VPN:** importa os países, mede a velocidade e conecta.
- **Avisos:** o histórico das notificações.
- **Estado:** um resumo do que está protegido e do que precisa de atenção.

Para verificar uma pasta na hora: `secops verificar PASTA`

### VPN gratuita

A VPN troca o endereço que os sites veem e o país de onde você parece acessar. Crie uma conta
grátis no [Proton VPN](https://protonvpn.com), baixe o arquivo WireGuard de um ou mais países e
importe na aba VPN; a tecla `d` mostra o passo a passo. Depois, `f` conecta ao mais rápido.

Se a conexão cair, a internet para por até uns 5 minutos; depois você recebe um aviso e ela volta **sem** a VPN. O provedor da VPN
passa a ver os sites que você acessa, no lugar da sua operadora, então escolha um em que confie.

### Abrir um programa suspeito

Abra um terminal novo depois da instalação:

```bash
jail ./programa       # sem internet e sem ver seus arquivos
jail-net ./programa   # igual, mas com internet
jail-shell            # um terminal descartável
```

Programas com janela precisam de uma sessão Wayland, o padrão no GNOME e no KDE atuais.
Isolar diminui o risco, mas não o elimina: se der para não abrir, não abra.

## Como desfazer

Para ver tudo o que mudou em `/etc` desde antes da instalação:

```bash
sudo git -C /etc diff sht-estado-inicial
```

**Firewall**

```bash
sudo ufw disable
sudo systemctl disable --now ufw
sudo systemctl disable secops-firewall
sudo rm -f /etc/systemd/system/secops-firewall.service /usr/local/sbin/secops-firewall /etc/modules-load.d/secops-ufw.conf
```

**Fedora e openSUSE:** para trazer o firewalld de volta. Se o seu SSH usa outra porta que não
a 22, libere-a antes: `sudo firewall-offline-cmd --add-port=PORTA/tcp`.

```bash
sudo systemctl unmask firewalld
sudo systemctl enable --now firewalld
```

**fail2ban**

```bash
sudo systemctl disable --now fail2ban
sudo rm /etc/fail2ban/jail.d/10-secops.local /etc/fail2ban/action.d/secops-ufw.conf
```

**Kernel** (vale depois de reiniciar)

```bash
sudo rm /etc/sysctl.d/99-secops-hardening.conf
```

**AppArmor no boot, só na família Arch.** Abra `/etc/default/grub`, apague
`lsm=landlock,lockdown,yama,integrity,apparmor,bpf` e rode:

```bash
sudo grub-mkconfig -o /boot/grub/grub.cfg
sudo systemctl disable apparmor
```

**DNS**

```bash
sudo rm /etc/systemd/resolved.conf.d/10-secops-dns.conf /etc/NetworkManager/conf.d/20-secops-dns.conf
sudo systemctl restart systemd-resolved
```

Se antes o seu computador não usava o systemd-resolved, o `/etc/resolv.conf` original, e no openSUSE também
o `/etc/sysconfig/network/config`, estão guardados em `/var/lib/secops/copias`.

**Painel, verificações, pendrives e VPN**

```bash
sudo /usr/local/sbin/secops-admin vpn-desligar
sudo systemctl disable --now secops-coletor secops-avisos secops-vpn
for t in /etc/systemd/system/secops-scan-*.timer; do sudo systemctl disable --now "$(basename "$t")"; done
sudo rm -r /etc/systemd/system/secops-{coletor,avisos,vpn,scan}* /etc/tmpfiles.d/secops.conf /etc/systemd/journald.conf.d/10-secops.conf
sudo rm -r /opt/secops /usr/local/bin/secops /usr/local/sbin/secops-admin
sudo systemctl daemon-reload
```

Os perfis de VPN ficam em `/etc/secops`, o histórico em `/var/lib/secops` e em
`~/.local/state/secops`, e a quarentena em `~/.clamtk/viruses`. Apague-os só se não precisar mais.

**rkhunter:** apague `/etc/rkhunter.conf.local` e, no Arch, `/etc/pacman.d/hooks/secops-rkhunter.hook`.

**Navegadores.** As extensões saem quando o navegador abrir de novo.

```bash
sudo rm -f /etc/brave/policies/managed/10-secops.json /etc/opt/chrome/policies/managed/10-secops.json
sudo rm -f /etc/chromium/policies/managed/10-secops.json /etc/firefox/policies/policies.json
```

Se o Firefox já tinha uma política sua, ela não foi alterada: não apague o último arquivo.

**Wayland:** apague `~/.config/environment.d/50-secops-wayland.conf`.

**Atalhos do sandbox.** Apague também, no `~/.bashrc` e no `~/.zshrc`, o trecho entre
`>>> secops-sandbox >>>` e `<<< secops-sandbox <<<`.

```bash
sudo rm /usr/local/bin/sandbox-run /etc/firejail/secops-untrusted.profile
rm ~/.config/secops/sandbox.sh
```

Os programas instalados saem pelo gerenciador de pacotes da sua distro.

## Riscos que você deve conhecer

- **Fedora e openSUSE:** o firewall original, o firewalld, é desligado e dá lugar ao UFW.
  Regras que você criou no firewalld não são copiadas.
- **Família Arch:** o módulo `kernel` altera a configuração de boot. A nova só entra no lugar
  da antiga depois de conferida, mas tenha um pendrive de instalação por perto.
- **O histórico de `/etc` guarda segredos**, como senhas de Wi-Fi e chaves. Ele fica em
  `/etc/.git`, onde só o administrador lê. Nunca o envie para o GitHub.
- **DNS:** se a rede bloquear a criptografia, as consultas seguem sem ela, para você não
  ficar sem internet.
- **Docker:** as portas que ele publica passam por fora do UFW. Prefira publicar em `127.0.0.1`.
- **Antivírus:** o ClamAV detecta menos que antivírus comerciais. "Nada encontrado" não é garantia.
  Arquivos suspeitos da pasta pessoal são isolados sozinhos, menos os de e-mail; em pendrives, você decide.
  O que você restaurar não é acusado de novo, a não ser que o arquivo mude. Arquivos acima de 200 MB não são verificados.
- **Pendrives:** a verificação avisa, mas não impede o uso. Espere o resultado antes de abrir os arquivos.
- **Navegadores:** podem mostrar "gerenciado pela sua organização". É a política que instala as extensões.
- **Arch:** o Brave e o chkrootkit vêm do AUR, mantido pela comunidade, e só se você já usa `yay` ou `paru`.
- **SSH:** mais de 6 conexões em 30 segundos do mesmo endereço são bloqueadas por um tempo.

Algo deu errado? O registro completo fica em `/var/log/secops/`, e só o administrador o lê.

## Onde foi testado

Situação em 24/12/2026, com a instalação completa em máquina virtual:

| Distro | Resultado |
|---|---|
| Debian 13 | passou em tudo |
| openSUSE Tumbleweed | instala e volta bem depois de reiniciar, mas com duas falhas em aberto: o bloqueio de teste do fail2ban não apareceu no firewall e a conexão OpenVPN não completou. O teste parou ao desfazer, que falta conferir |
| Fedora 45 | a última rodada completa teve 2 falhas; as correções ainda não foram confirmadas |
| Arch | a última rodada completa teve 2 falhas; as correções ainda não foram confirmadas |
| Ubuntu 24.04 | só em contêiner, com os módulos `sandbox` e `gpg` |

Em cada máquina virtual, o teste:

- instala todos os módulos padrão e confere que instalar de novo não muda nada
- confere firewall, SSH, kernel e DNS, antes e depois de reiniciar
- faz o fail2ban bloquear um endereço, e a tela abrir e bloquear portas
- isola um arquivo de teste de vírus em Downloads e acha outro num pendrive, sem movê-lo
- liga uma VPN WireGuard e uma OpenVPN, derruba o servidor e espera o aviso
- desfaz tudo com os comandos deste README e confere que o sistema voltou ao que era

**Ainda não foi testado:** a VPN com uma conta real do Proton, as extensões dentro dos navegadores,
as notificações em cada ambiente gráfico, o Brave no Arch, e os módulos `wayland` e `trafficlight`.
O que falta está em [`docs/TESTES.md`](docs/TESTES.md).

Distros da mesma família, como Mint, Pop!_OS, Manjaro e CachyOS, devem funcionar, mas ainda
não foram testadas. Sistemas imutáveis (Silverblue, SteamOS) e sem systemd não são aceitos:
a ferramenta avisa e sai sem alterar nada.

Os scripts antigos estão em [`legado/`](legado/LEIA-ME.md), só para consulta. Não os rode.

## Ideias futuras

Sem data e sem promessa:

- integração com o Wazuh, para quem cuida de vários computadores
- cuidados com contêineres Docker, como as portas que eles publicam

## Para quem quer contribuir

```bash
testes/rodar.sh          # ShellCheck e testes de unidade, em segundos
testes/familias.sh       # instala de verdade em contêineres (podman ou docker)
testes/vm.sh debian      # instala, confere, reinicia e desfaz numa máquina virtual (KVM), em uns 15 minutos
```

Nenhum deles altera o seu computador. As decisões do projeto estão em
[`docs/`](docs/superpowers/specs/2026-12-24-unificacao-toolkit-design.md).

## Licença

[MIT](LICENSE), de EuriandesJales. Você pode usar, copiar, modificar e distribuir, desde que
mantenha o aviso de autoria. O programa é oferecido sem nenhuma garantia.
