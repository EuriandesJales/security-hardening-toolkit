#!/usr/bin/env bats
load ../apoio

INICIAL="Estado inicial, antes do security-hardening-toolkit"

setup() {
    preparar
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/etckeeper.sh"
    instalar_pacotes() { echo "instalar $*" >>"$CHAMADAS"; }
    export HOME="$BATS_TEST_TMPDIR"
    etc="$SHT_RAIZ/etc"
    mkdir -p "$etc"; echo a >"$etc/a.conf"
    falso_etckeeper
}

commits() { git -C "$etc" rev-list --count HEAD; }

@test "primeira vez: cria o repositório, protege, faz o commit e marca o ponto de volta" {
    etckeeper_iniciar
    [ "$(git -C "$etc" log -1 --format=%s)" = "$INICIAL" ]
    [ "$(stat -c %a "$etc/.git")" = 700 ]
    git -C "$etc" rev-parse -q --verify sht-estado-inicial
}

@test "repositório que já existe mantém histórico e identidade" {
    git -C "$etc" init -q
    git -C "$etc" config user.name Maria; git -C "$etc" config user.email maria@exemplo
    git -C "$etc" add -A; git -C "$etc" commit -q -m "da Maria"
    echo b >"$etc/b.conf"
    etckeeper_iniciar
    [ "$(commits)" -eq 2 ]
    [ "$(git -C "$etc" config user.name)" = Maria ]
}

@test "a marca do estado inicial não muda em execuções seguintes" {
    etckeeper_iniciar
    antes=$(git -C "$etc" rev-parse sht-estado-inicial)
    echo b >"$etc/b.conf"
    etckeeper_iniciar
    [ "$(git -C "$etc" rev-parse sht-estado-inicial)" = "$antes" ]
}

@test "sem mudança não cria commit vazio" {
    etckeeper_iniciar
    etckeeper_salvar "nada mudou"
    [ "$(commits)" -eq 1 ]
}

@test "endereço remoto configurado gera aviso sobre senhas" {
    git -C "$etc" init -q; git -C "$etc" remote add origin https://exemplo/x.git
    run etckeeper_iniciar
    [ "$status" -eq 0 ]
    [[ "$output" == *senhas* ]]
}

@test "falha no commit devolve erro" {
    COMMIT_FALHA=1 run etckeeper_iniciar
    [ "$status" -eq 1 ]
}

@test "etckeeper configurado para outro sistema passa a usar git" {
    mkdir -p "$etc/etckeeper"
    printf '#VCS="git"\nVCS="hg"\n' >"$etc/etckeeper/etckeeper.conf"
    etckeeper_iniciar
    grep -qx 'VCS="git"' "$etc/etckeeper/etckeeper.conf"
    run ! grep -q '^VCS="hg"' "$etc/etckeeper/etckeeper.conf"
}

@test "simulação não cria repositório" {
    SHT_SIMULAR=1 etckeeper_iniciar
    [ ! -e "$etc/.git" ]
}
