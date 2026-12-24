#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/sistema.sh"
}

os_release() { printf 'ID=%s\nID_LIKE="%s"\n' "$1" "$2" >"$BATS_TEST_TMPDIR/os"; }

@test "família de cada distro conhecida" {
    while IFS='|' read -r id like esperado; do
        os_release "$id" "$like"
        run detectar_familia "$BATS_TEST_TMPDIR/os"
        echo "$id ($like): esperado $esperado, veio '$output'"
        [ "$status" -eq 0 ]
        [ "$output" = "$esperado" ]
    done <<'T'
debian||debian
ubuntu|debian|debian
linuxmint|ubuntu debian|debian
kali|debian|debian
fedora||fedora
nobara|rhel centos fedora|fedora
arch||arch
cachyos|arch|arch
manjaro|arch|arch
opensuse-tumbleweed|opensuse suse|opensuse
opensuse-leap|suse opensuse|opensuse
novodistro|arch|arch
T
}

@test "distro de outra família é recusada" {
    for id in alpine void gentoo; do
        os_release "$id" ""
        run detectar_familia "$BATS_TEST_TMPDIR/os"
        [ "$status" -eq 1 ]
        [ -z "$output" ]
    done
}

@test "ID_LIKE é comparado por palavra inteira" {
    os_release x archaic
    run detectar_familia "$BATS_TEST_TMPDIR/os"
    [ "$status" -eq 1 ]
}

@test "variáveis do os-release não vazam para o instalador" {
    printf 'ID=debian\nVERSION=13\nPATH=/nada\n' >"$BATS_TEST_TMPDIR/os"
    VERSION=minha
    detectar_familia "$BATS_TEST_TMPDIR/os" >/dev/null
    [ "$VERSION" = minha ]
}

@test "gerenciador de cada família" {
    [ "$(gerenciador_da_familia debian)" = apt-get ]
    [ "$(gerenciador_da_familia fedora)" = dnf ]
    [ "$(gerenciador_da_familia arch)" = pacman ]
    [ "$(gerenciador_da_familia opensuse)" = zypper ]
}

@test "sem systemd é recusado com explicação" {
    run motivo_nao_suportado
    [ "$status" -eq 0 ]
    [[ "$output" == *systemd* ]]
}

@test "sistema imutável é recusado com explicação" {
    mkdir -p "$SHT_RAIZ/run/systemd/system"; touch "$SHT_RAIZ/run/ostree-booted"
    run motivo_nao_suportado
    [ "$status" -eq 0 ]
    [[ "$output" == *imutável* ]]
}

@test "/usr somente leitura conta como imutável" {
    mkdir -p "$SHT_RAIZ/run/systemd/system"
    falso findmnt 0 'ro,relatime'
    run motivo_nao_suportado
    [ "$status" -eq 0 ]
    [[ "$output" == *imutável* ]]
}

@test "opção de montagem que só contém 'ro' no nome não conta" {
    mkdir -p "$SHT_RAIZ/run/systemd/system"
    falso findmnt 0 'rw,errors=remount-ro'
    run motivo_nao_suportado
    [ "$status" -eq 1 ]
}

@test "root sem usuário definido falha e explica" {
    SHT_USUARIO=root run resolver_usuario
    [ "$status" -eq 1 ]
    [[ "$output" == *SHT_USUARIO* ]]
}

@test "usuário inexistente falha" {
    SHT_USUARIO=ninguem-mesmo run resolver_usuario
    [ "$status" -eq 1 ]
}

@test "quem chamou o sudo é o usuário alvo" {
    SUDO_USER=teste resolver_usuario
    [ "$USUARIO_ALVO" = teste ]
    [ "$USUARIO_HOME" = /home/teste ]
    [ "$USUARIO_UID" = "$(id -u teste)" ]
}

@test "tem_janelas reconhece sessões Wayland e X11" {
    run ! tem_janelas
    mkdir -p "$SHT_RAIZ/usr/share/xsessions"
    run ! tem_janelas
    : >"$SHT_RAIZ/usr/share/xsessions/i3.desktop"
    tem_janelas
}
