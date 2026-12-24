#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/legado.sh"
    bin="$SHT_RAIZ/usr/local/bin"; zypp="$SHT_RAIZ/usr/lib/zypp/plugins/commit"
    mkdir -p "$bin" "$zypp" "$SHT_RAIZ/etc/cron.d"
}

egrep_dos_scripts() { printf '#!/usr/bin/env bash\nexec grep -E "$@" 2>/dev/null\n' >"$bin/egrep"; }

@test "egrep criado pelos scripts sai; o de outra pessoa fica" {
    egrep_dos_scripts
    legado_substituir
    [ ! -e "$bin/egrep" ]
    echo '#!/bin/sh' >"$bin/egrep"
    legado_substituir
    [ -e "$bin/egrep" ]
}

@test "só sai o atalho que aponta para o Firejail" {
    ln -s /usr/bin/firejail "$bin/firefox"
    ln -s /opt/vlc/vlc "$bin/vlc"
    echo x >"$bin/mpv"
    legado_substituir
    [ ! -L "$bin/firefox" ]
    [ -L "$bin/vlc" ]
    [ -e "$bin/mpv" ]
}

@test "plugin antigo do zypper só sai se o etckeeper tiver o dele" {
    echo x >"$zypp/secops-hooks"
    legado_substituir
    [ -e "$zypp/secops-hooks" ]
    echo x >"$zypp/zypper-etckeeper.py"
    legado_substituir
    [ ! -e "$zypp/secops-hooks" ]
    [ -e "$zypp/zypper-etckeeper.py" ]
}

@test "o que tem substituto só nas próximas etapas é listado e fica" {
    echo x >"$SHT_RAIZ/etc/cron.d/secops-audit"
    echo x >"$bin/vpn-br-select"
    run legado_listar
    [[ "$output" == *"secops|/etc/cron.d/secops-audit|"* ]]
    [[ "$output" == *"vpn|/usr/local/bin/vpn-br-select|"* ]]
    legado_substituir
    [ -e "$SHT_RAIZ/etc/cron.d/secops-audit" ]
    [ -e "$bin/vpn-br-select" ]
}

@test "o que sai fica guardado numa cópia" {
    egrep_dos_scripts
    legado_substituir
    [ -n "$(find "$SHT_RAIZ/var/lib/secops/copias" -name egrep)" ]
}

@test "nada antigo: a lista é vazia" {
    run legado_listar
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# ---- dentro do instalador

preparar_instalador() {
    export HOME="$BATS_TEST_TMPDIR" SHT_SEM_SYSTEMD=1 SHT_MODULOS_DIR="$BATS_TEST_TMPDIR/modulos"
    mkdir -p "$SHT_MODULOS_DIR"
    printf 'MODULO_DESCRICAO=a\nMODULO_PADRAO=ligado\ninstalar_modulo() { touch "%s/a"; }\n' "$HOME" >"$SHT_MODULOS_DIR/a.sh"
    falso apt-get; falso dpkg-query 0 "install ok installed"; falso_etckeeper; echo a >"$SHT_RAIZ/etc/a"
    egrep_dos_scripts
}

@test "recusar mantém os itens antigos e a instalação continua" {
    preparar_instalador
    printf '\nn\n' | script -qec "'$REPO/install.sh'" /dev/null
    [ -e "$HOME/a" ]
    [ -e "$bin/egrep" ]
}

@test "aceitar remove os itens antigos" {
    preparar_instalador
    printf '\ns\n' | script -qec "'$REPO/install.sh'" /dev/null
    [ -e "$HOME/a" ]
    [ ! -e "$bin/egrep" ]
}

@test "a resposta dada antes do sudo vale depois dele" {
    preparar_instalador
    SHT_LEGADO=0 "$REPO/install.sh" --yes
    [ -e "$bin/egrep" ]
}

@test "simulação só lista" {
    preparar_instalador
    run "$REPO/install.sh" --dry-run
    [[ "$output" != *"Removido"* ]]
    [[ "$output" == */usr/local/bin/egrep* ]]
    [ -e "$bin/egrep" ]
}

@test "sem itens antigos nada é perguntado" {
    preparar_instalador; rm "$bin/egrep"
    printf '\n' | timeout 10 script -qec "'$REPO/install.sh'" /dev/null
    [ -e "$HOME/a" ]
}

@test "o .bashrc é guardado inteiro antes de perder os atalhos antigos" {
    export USUARIO_HOME="$SHT_RAIZ/home/teste" USUARIO_ALVO; USUARIO_ALVO=$(id -un)
    mkdir -p "$USUARIO_HOME"
    printf 'meu\n# >>> secops-aliases >>>\nalias x=y\n# <<< secops-aliases <<<\n' >"$USUARIO_HOME/.bashrc"
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/sistema.sh"; source "$REPO/lib/legado.sh"
    como_usuario() { "$@"; }
    legado_substituir secops
    [ "$(cat "$USUARIO_HOME/.bashrc")" = meu ]
    grep -rq 'alias x=y' "$SHT_RAIZ/var/lib/secops/copias"
}
