# Security Hardening Toolkit

Segurança mínima, de fácil acesso, para quem usa Linux no dia a dia.

Um comando instala e configura o básico que quase todo computador deveria ter: firewall,
DNS criptografado, proteções do kernel e um jeito simples de abrir programas suspeitos
isolados. Funciona nas famílias Debian, Fedora, Arch e openSUSE, e tudo pode ser desfeito.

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
| `dns` | Usa o Quad9, que criptografa as consultas e bloqueia sites maliciosos conhecidos. Se você já escolheu um DNS, ele é mantido |
| `sandbox` | Instala o Firejail e, onde há interface gráfica, o Flatseal, para controlar as permissões dos programas Flatpak |
| `gpg` | Instala o GnuPG. Não cria chaves |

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
- **SSH:** mais de 6 conexões em 30 segundos do mesmo endereço são bloqueadas por um tempo.

Algo deu errado? O registro completo fica em `/var/log/secops/`, e só o administrador o lê.

## Onde foi testado

@@TESTADO@@

Distros da mesma família, como Mint, Pop!_OS, Manjaro e CachyOS, devem funcionar, mas ainda
não foram testadas. Sistemas imutáveis (Silverblue, SteamOS) e sem systemd não são aceitos:
a ferramenta avisa e sai sem alterar nada.

## Situação do projeto

Pronta a etapa 1, a base descrita acima. Planejadas, sem data:

2. Painel no terminal para ver portas abertas, qual programa usa cada uma, e liberar ou bloquear
3. Antivírus e verificações agendadas
4. Verificação de pendrives ao conectar
5. VPN
6. Navegador com extensões de segurança

Os scripts antigos estão em [`legado/`](legado/LEIA-ME.md), só para consulta. Não os rode.

## Para quem quer contribuir

```bash
testes/rodar.sh          # ShellCheck e testes de unidade, em segundos
testes/familias.sh       # instala de verdade em contêineres (podman ou docker)
testes/vm.sh debian      # firewall, DNS e boot numa máquina virtual (KVM)
```

Nenhum deles altera o seu computador. As decisões do projeto estão em
[`docs/`](docs/superpowers/specs/2026-12-24-unificacao-toolkit-design.md).

Licença [MIT](LICENSE).
