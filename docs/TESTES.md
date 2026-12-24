# Roteiro de testes

O que falta conferir antes de recomendar a ferramenta a outras pessoas. Marque com `x` e anote a
distro e a data. Se algo falhar, guarde o log de `/var/log/secops/`.

## Automáticos

- [ ] `testes/rodar.sh`: alguns segundos
- [ ] `testes/familias.sh`: cerca de 3 minutos, em contêineres
- [ ] `testes/vm.sh debian` · `fedora` · `arch` · `opensuse`: de 4 a 10 minutos cada, no máximo duas ao mesmo tempo

O `testes/vm.sh` instala todos os módulos, mas só confere os da base (firewall, SSH, kernel, DNS) e
os comandos de desfazer deles. Com `SHT_MANTER=1`, a máquina virtual fica ligada para você entrar.

## Na máquina virtual ou no seu computador

Comece por `./install.sh --dry-run` e leia a saída. No seu computador, só siga em frente se ela fizer sentido.

**Instalação**
- [ ] O resumo final não tem nenhum "falhou"
- [ ] Rodar de novo não altera nada: `sudo git -C /etc log --oneline` não ganha commit
- [ ] Depois de reiniciar, a internet e o SSH continuam funcionando

**Portas**
- [ ] `secops` abre e a aba Portas mostra os programas certos
- [ ] `python3 -m http.server 8080` gera **um** aviso em até 30 segundos; fechar e abrir de novo não repete
- [ ] `python3 -m http.server 8081 --bind 127.0.0.1` aparece como "só local", sem aviso
- [ ] Abrir, bloquear e "regra padrão" mudam o `sudo ufw status`
- [ ] Bloquear a porta do SSH pede duas confirmações

**Antivírus.** Use o arquivo de teste EICAR, que é inofensivo: <https://www.eicar.org/download-anti-malware-testfile/>
- [ ] Com ele em Downloads, "Rodar agora" isola o arquivo e avisa
- [ ] Ele aparece no ClamTk e na aba Quarentena, e "Restaurar" devolve ao lugar
- [ ] Num pendrive, o aviso chega ao conectar e o arquivo **não** é movido
- [ ] Retirar o pendrive no meio avisa "verificação incompleta"

**Verificações agendadas**
- [ ] Mudar o horário na tela muda `systemctl list-timers 'secops-*'`
- [ ] Desligar o computador na hora marcada e ligar depois faz a verificação rodar

**VPN**
- [ ] A conta grátis do Proton deixa baixar o arquivo WireGuard de um país escolhido
- [ ] Importar, medir e conectar funcionam, e um site de "qual é meu IP" mostra o outro país
- [ ] Um teste de vazamento de DNS e de IPv6 não mostra a sua operadora
- [ ] Ao cortar a conexão, chega o aviso e a internet volta sem VPN em cerca de 5 minutos

**Navegadores**
- [ ] O Brave abre com o Bitwarden, e dá para desativá-lo
- [ ] O Firefox recebe as quatro extensões
