#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    source "$REPO/lib/saida.sh"
    source "$REPO/lib/acoes.sh"
}

@test "executar simulado mostra o comando e não roda" {
    falso apt-get
    SHT_SIMULAR=1 run executar apt-get install ufw
    [ "$output" = "[simulação] apt-get install ufw" ]
    [ ! -s "$CHAMADAS" ]
}

@test "executar devolve o código do comando" {
    falso ufw 3
    run executar ufw enable
    [ "$status" -eq 3 ]
    [ "$(cat "$CHAMADAS")" = "ufw enable" ]
}

@test "gravar_arquivo simulado não cria nada" {
    SHT_SIMULAR=1 gravar_arquivo /etc/x.conf <<<"a"
    [ ! -e "$SHT_RAIZ/etc" ]
}

@test "gravar_arquivo só regrava se mudou e aplica o modo" {
    gravar_arquivo /etc/x.conf 0600 <<<"a"
    [ "$ARQUIVO_MUDOU" = 1 ]
    gravar_arquivo /etc/x.conf 0600 <<<"a"
    [ "$ARQUIVO_MUDOU" = 0 ]
    [ "$(cat "$SHT_RAIZ/etc/x.conf")" = a ]
    [ "$(stat -c %a "$SHT_RAIZ/etc/x.conf")" = 600 ]
}

@test "remover_arquivo simulado mantém o arquivo" {
    mkdir -p "$SHT_RAIZ/etc"; echo a >"$SHT_RAIZ/etc/x"
    SHT_SIMULAR=1 remover_arquivo /etc/x
    [ -e "$SHT_RAIZ/etc/x" ]
    remover_arquivo /etc/x
    [ ! -e "$SHT_RAIZ/etc/x" ]
}

@test "cópia de um link simbólico volta como link" {
    mkdir -p "$SHT_RAIZ/etc"; ln -s /run/alvo "$SHT_RAIZ/etc/resolv.conf"
    copia=$(copia_de_seguranca /etc/resolv.conf)
    rm "$SHT_RAIZ/etc/resolv.conf"; echo x >"$SHT_RAIZ/etc/resolv.conf"
    restaurar_copia "$copia" /etc/resolv.conf
    [ "$(readlink "$SHT_RAIZ/etc/resolv.conf")" = /run/alvo ]
}

@test "cópia de arquivo comum volta com conteúdo e modo" {
    mkdir -p "$SHT_RAIZ/etc"; echo antes >"$SHT_RAIZ/etc/x"; chmod 640 "$SHT_RAIZ/etc/x"
    copia=$(copia_de_seguranca /etc/x)
    gravar_arquivo /etc/x <<<"depois"
    restaurar_copia "$copia" /etc/x
    [ "$(cat "$SHT_RAIZ/etc/x")" = antes ]
    [ "$(stat -c %a "$SHT_RAIZ/etc/x")" = 640 ]
}

@test "arquivo que não existia some na restauração" {
    copia=$(copia_de_seguranca /etc/novo)
    gravar_arquivo /etc/novo <<<"x"
    restaurar_copia "$copia" /etc/novo
    [ ! -e "$SHT_RAIZ/etc/novo" ]
}

@test "pular sai com 10 e guarda o motivo" {
    run pular "sem SSH"
    [ "$status" -eq 10 ]
    [ "$(cat "$SHT_MOTIVO")" = "sem SSH" ]
}

@test "pendência repetida entra uma vez só" {
    pendencia "Reinicie"; pendencia "Reinicie"
    [ "$(cat "$SHT_PENDENCIAS")" = "Reinicie" ]
}

@test "feito só afirma algo quando não é simulação" {
    SHT_SIMULAR=1 run feito "DNS em uso"
    [ -z "$output" ]
    run feito "DNS em uso"
    [[ "$output" == *"DNS em uso"* ]]
}

@test "gravar_arquivo não depende do cmp, que falta no Arch mínimo" {
    falso cmp 127; falso diff 127
    gravar_arquivo /etc/x.conf <<<"a"
    gravar_arquivo /etc/x.conf <<<"a"
    [ "$ARQUIVO_MUDOU" = 0 ]
    gravar_arquivo /etc/x.conf <<<"b"
    [ "$ARQUIVO_MUDOU" = 1 ]
}
