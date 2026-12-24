#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/pacotes.sh"
}

@test "apt espera a trava e não pergunta nada" {
    falso apt-get
    carregar_familia debian
    familia_instalar ufw
    grep -qx 'apt-get -o DPkg::Lock::Timeout=120 install -y ufw' "$CHAMADAS"
}

@test "zypper espera a trava" {
    cat >"$FALSOS/zypper" <<'F'
#!/usr/bin/env bash
echo "trava=$ZYPP_LOCK_TIMEOUT $*" >>"$CHAMADAS"
F
    chmod +x "$FALSOS/zypper"
    carregar_familia opensuse
    familia_instalar ufw
    grep -qx 'trava=120 --non-interactive install --auto-agree-with-licenses ufw' "$CHAMADAS"
}

@test "pacman nunca faz atualização parcial" {
    falso pacman
    carregar_familia arch
    familia_atualizar
    familia_instalar ufw
    grep -q 'ufw' "$CHAMADAS"
    run ! grep -qE -- '-Sy' "$CHAMADAS"
}

@test "falha no pacman orienta a atualizar o sistema" {
    falso pacman 1
    carregar_familia arch
    run familia_instalar ufw
    [ "$status" -ne 0 ]
    [[ "$output" == *"sudo pacman -Syu"* ]]
}

@test "o que já está instalado não é reinstalado" {
    falso apt-get
    carregar_familia debian
    familia_instalado() { [ "$1" = ufw ]; }
    familia_disponivel() { return 0; }
    instalar_pacotes ufw openvpn
    [ "$(grep -c install "$CHAMADAS")" -eq 1 ]
    grep -q 'install -y openvpn$' "$CHAMADAS"
}

@test "opcional ausente avisa e segue; obrigatório ausente falha" {
    carregar_familia opensuse
    familia_instalado() { return 1; }; familia_disponivel() { return 1; }
    run instalar_pacotes --opcional gufw
    [ "$status" -eq 0 ]
    [[ "$output" == *gufw* ]]
    run instalar_pacotes ufw
    [ "$status" -eq 1 ]
    [[ "$output" == *ufw* ]]
}

@test "opcional que falha ao instalar não derruba o módulo" {
    falso apt-get 100
    carregar_familia debian
    familia_instalado() { return 1; }; familia_disponivel() { return 0; }
    run instalar_pacotes --opcional gufw
    [ "$status" -eq 0 ]
    run instalar_pacotes ufw
    [ "$status" -eq 1 ]
}

@test "o nome do pacote segue a família" {
    carregar_familia opensuse; [ "$(nome_pacote gnupg)" = gpg2 ]
    carregar_familia fedora;   [ "$(nome_pacote gnupg)" = gnupg2 ]
    carregar_familia arch;     [ "$(nome_pacote python-systemd)" = python-systemd ]
    carregar_familia debian;   [ "$(nome_pacote ufw)" = ufw ]
    run nome_pacote apparmor
    [ "$status" -eq 1 ]
}

@test "pacote que não existe na família é só um aviso quando opcional" {
    carregar_familia arch
    run instalar_pacotes --opcional firejail-perfis
    [ "$status" -eq 0 ]
    [ ! -s "$CHAMADAS" ]
}

@test "simulação sem o índice baixado não acusa pacote ausente" {
    carregar_familia debian
    familia_instalado() { return 1; }; familia_disponivel() { return 1; }
    SHT_SIMULAR=1 run instalar_pacotes ufw
    [ "$status" -eq 0 ]
    [[ "$output" == *"[simulação]"*ufw* ]]
}

@test "pacote com descrição longa não é dado como ausente" {
    printf '#!/usr/bin/env bash\necho "Package: ufw"\nseq 200000\n' >"$FALSOS/apt-cache"; chmod +x "$FALSOS/apt-cache"
    carregar_familia debian
    set -o pipefail
    familia_disponivel ufw
}

@test "debian: o etckeeper vem sem o servidor de e-mail recomendado" {
    carregar_familia debian
    falso apt-get
    familia_instalar etckeeper
    grep -q 'install -y --no-install-recommends etckeeper' "$CHAMADAS"
    familia_instalar flatpak
    grep -q 'install -y flatpak' "$CHAMADAS"
}

@test "no Fedora, o fail2ban vem sem o firewalld junto" {
    carregar_familia fedora; [ "$(nome_pacote fail2ban)" = fail2ban-server ]
    carregar_familia debian; [ "$(nome_pacote fail2ban)" = fail2ban ]
}

@test "openSUSE: gerenciador ocupado não vira 'pacote não existe'" {
    carregar_familia opensuse
    falso rpm 1; falso zypper 7
    run instalar_pacotes ufw
    [ "$status" -ne 0 ]
    [[ "$output" == *"outro programa"* ]]
    [[ "$output" != *"repositórios"* ]]
    falso zypper 104
    run instalar_pacotes ufw
    [[ "$output" == *"repositórios"* ]]
}

@test "Arch: espera outro programa terminar e, se não terminar, explica" {
    carregar_familia arch
    mkdir -p "$SHT_RAIZ/var/lib/pacman"; : >"$SHT_RAIZ/var/lib/pacman/db.lck"
    printf '#!/bin/sh\nrm -f "$SHT_RAIZ/var/lib/pacman/db.lck"\n' >"$FALSOS/sleep"; chmod +x "$FALSOS/sleep"
    falso pacman
    run familia_instalar ufw
    [ "$status" -eq 0 ]
    : >"$SHT_RAIZ/var/lib/pacman/db.lck"; falso sleep; : >"$CHAMADAS"
    run familia_instalar ufw
    [ "$status" -ne 0 ]
    [[ "$output" == *"db.lck"* ]]
    run ! grep -q '^pacman -S' "$CHAMADAS"
}
