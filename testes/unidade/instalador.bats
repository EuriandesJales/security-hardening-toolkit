#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    export HOME="$BATS_TEST_TMPDIR" SHT_SEM_SYSTEMD=1 T="$BATS_TEST_TMPDIR"
    export SHT_MODULOS_DIR="$T/modulos"
    mkdir -p "$SHT_MODULOS_DIR" "$SHT_RAIZ/etc"; echo a >"$SHT_RAIZ/etc/a"
    falso apt-get
    falso dpkg-query 0 'install ok installed'
    falso_etckeeper
    modulo a ligado 'touch "$T/a"'
    modulo b ligado 'touch "$T/b"'
}

modulo() {   # NOME PADRAO CORPO
    printf 'MODULO_DESCRICAO="módulo %s"\nMODULO_PADRAO=%s\ninstalar_modulo() {\n%s\n}\n' "$1" "$2" "$3" \
        >"$SHT_MODULOS_DIR/$1.sh"
}

instalar() { run "$REPO/install.sh" "$@"; echo "$output"; }

@test "falha no meio para aquele módulo e não os outros" {
    modulo a ligado $'false\ntouch "$T/a_continuou"'
    instalar --yes --so a,b
    [ ! -e "$T/a_continuou" ]
    [ -e "$T/b" ]
    [ "$status" -eq 1 ]
    [[ "$output" == *"a: falhou"* ]]
    [[ "$output" == *"b: feito"* ]]
}

@test "pulado mostra o motivo e não conta como erro" {
    modulo a automatico 'pular "sem SSH"'
    instalar --yes --so a
    [ "$status" -eq 0 ]
    [[ "$output" == *"a: pulado (sem SSH)"* ]]
}

@test "etckeeper falhou: nenhum módulo roda" {
    COMMIT_FALHA=1 instalar --yes
    [ "$status" -eq 1 ]
    [ ! -e "$T/a" ]
    [ ! -e "$T/b" ]
}

@test "o estado inicial é guardado antes do primeiro módulo" {
    modulo a ligado 'git -C "$SHT_RAIZ/etc" rev-parse -q --verify sht-estado-inicial && echo novo >"$SHT_RAIZ/etc/novo"'
    instalar --yes --so a
    [ "$status" -eq 0 ]
    run git -C "$SHT_RAIZ/etc" ls-tree --name-only sht-estado-inicial
    [[ "$output" != *novo* ]]
    run git -C "$SHT_RAIZ/etc" ls-tree --name-only HEAD
    [[ "$output" == *novo* ]]
}

@test "simulação não chama sudo, não altera nada e mostra os comandos" {
    falso sudo
    modulo a ligado 'executar ufw enable'
    env -u SHT_RAIZ "$REPO/install.sh" --dry-run --so a >"$T/saida"
    grep -q '\[simulação\] ufw enable' "$T/saida"
    grep -q 'sudo ./install.sh --dry-run' "$T/saida"
    run ! grep -qE '^(sudo|apt-get)' "$CHAMADAS"
}

@test "sem root, chama o sudo com a seleção e a conexão SSH atual" {
    falso sudo
    SSH_CONNECTION="1.1.1.1 5 2.2.2.2 2200" env -u SHT_RAIZ "$REPO/install.sh" --yes --so b
    grep -q '^sudo -- env .*SHT_SSH_CONNECTION=1.1.1.1 5 2.2.2.2 2200 .*--so b --yes' "$CHAMADAS"
}

@test "sem terminal e sem --yes recusa e explica" {
    run "$REPO/install.sh" </dev/null
    [ "$status" -eq 2 ]
    [[ "$output" == *--yes* ]]
    [ ! -e "$T/a" ]
}

@test "opção ou módulo desconhecido sai com 2" {
    instalar --yes --so nada
    [ "$status" -eq 2 ]
    [[ "$output" == *nada* ]]
    instalar --qualquer
    [ "$status" -eq 2 ]
}

@test "sistema não suportado para antes de tudo" {
    SHT_SEM_SYSTEMD=0 instalar --yes
    [ "$status" -eq 1 ]
    [[ "$output" == *systemd* ]]
    [ ! -s "$CHAMADAS" ]
}

@test "módulo desligado por padrão só roda se for pedido" {
    modulo b desligado 'touch "$T/b"'
    instalar --yes
    [ -e "$T/a" ]
    [ ! -e "$T/b" ]
    instalar --yes --so b
    [ -e "$T/b" ]
}

@test "menu: número desmarca, Enter instala o resto" {
    printf '1\n\n' | script -qec "'$REPO/install.sh'" /dev/null
    [ ! -e "$T/a" ]
    [ -e "$T/b" ]
}

@test "menu: q sai sem alterar nada" {
    printf 'q\n' | script -qec "'$REPO/install.sh'" /dev/null
    [ ! -e "$T/a" ]
    [ ! -e "$SHT_RAIZ/etc/.git" ]
}

@test "Ctrl+C mostra o resumo parcial, e rodar de novo completa" {
    modulo b ligado '[[ -e "$T/segunda" ]] || sleep 20; touch "$T/b"'
    run timeout --preserve-status -s INT 3 "$REPO/install.sh" --yes
    echo "$output"
    [ "$status" -eq 130 ]
    [[ "$output" == *"a: feito"* ]]
    [[ "$output" == *"b: interrompido"* ]]
    [ ! -e "$T/b" ]
    touch "$T/segunda"
    instalar --yes
    [ "$status" -eq 0 ]
    [ -e "$T/b" ]
}

@test "o log fica só para o root e sem códigos de cor" {
    SHT_COR=1 instalar --yes --so a
    log=$(ls "$SHT_RAIZ"/var/log/secops/instalacao-*.log)
    [ "$(stat -c %a "$log")" = 600 ]
    grep -q 'a: feito' "$log"
    run ! grep -q $'\e' "$log"
}

@test "pendências aparecem no resumo" {
    modulo a ligado 'pendencia "Reinicie o computador"'
    instalar --yes --so a
    [[ "$output" == *"Reinicie o computador"* ]]
}
