#!/usr/bin/env bats
load ../apoio

# Ao ligar o computador, o UFW pode falhar ou carregar só parte das regras; este programa confere.
setup() {
    preparar
    mkdir -p "$SHT_RAIZ/etc/default" "$SHT_RAIZ/etc/ufw" "$SHT_RAIZ/proc/net"
    echo 'IPV6=yes' >"$SHT_RAIZ/etc/default/ufw"
    echo 'ENABLED=yes' >"$SHT_RAIZ/etc/ufw/ufw.conf"
    : >"$SHT_RAIZ/proc/net/if_inet6"
    # Tudo só fica certo depois de N recargas: FALTA4 e FALTA6 para as regras, FALHOU para o serviço.
    cat >"$FALSOS/iptables" <<'F2'
#!/usr/bin/env bash
[[ $(grep -c 'ufw-init start' "$CHAMADAS") -ge ${FALTA4:-0} ]]
F2
    sed 's/FALTA4/FALTA6/' "$FALSOS/iptables" >"$FALSOS/ip6tables"
    cat >"$FALSOS/systemctl" <<'F2'
#!/usr/bin/env bash
if [[ "$1" == is-failed ]]; then [[ -n "${FALHOU:-}" ]] && ! grep -q 'systemctl start ufw' "$CHAMADAS"; exit; fi
if [[ "$1" == show ]]; then echo "{ path=$FALSOS/ufw-init ; argv[]=$FALSOS/ufw-init start quiet ; ignore_errors=no }"; exit; fi
echo "systemctl $*" >>"$CHAMADAS"
F2
    chmod +x "$FALSOS"/*
    falso ufw; falso ufw-init; falso sleep
}
conferir() { run sh "$REPO/arquivos/bin/secops-firewall"; }
recargas() { grep -c 'ufw-init start' "$CHAMADAS" || true; }

@test "firewall inteiro no lugar: não mexe em nada" {
    conferir
    [ "$status" -eq 0 ]
    [ ! -s "$CHAMADAS" ]
}

@test "faltam as regras de IPv6: recarrega até elas aparecerem" {
    FALTA6=2 conferir
    [ "$status" -eq 0 ]
    [ "$(recargas)" -eq 2 ]
}

@test "faltam as regras de IPv4: recarrega" {
    FALTA4=1 conferir
    [ "$status" -eq 0 ]
    [ "$(recargas)" -eq 1 ]
}

@test "o serviço falhou: recarrega mesmo com as regras listadas, e o serviço volta" {
    FALHOU=1 conferir
    [ "$status" -eq 0 ]
    [ "$(recargas)" -eq 1 ]
    [ "$(linha 'ufw-init start')" -lt "$(linha 'systemctl start ufw')" ]
}

@test "se não resolver, desiste e avisa" {
    FALTA4=99 conferir
    [ "$status" -ne 0 ]
    [[ "$output" == *"sudo ufw enable"* ]]
    [ "$(recargas)" -le 5 ]
}

@test "sem IPv6 no computador ou no UFW, só o IPv4 importa" {
    export FALTA6=99
    rm "$SHT_RAIZ/proc/net/if_inet6"; conferir; [ "$status" -eq 0 ]
    : >"$SHT_RAIZ/proc/net/if_inet6"
    echo 'IPV6=no' >"$SHT_RAIZ/etc/default/ufw"; conferir; [ "$status" -eq 0 ]
    [ "$(recargas)" -eq 0 ]
}

@test "UFW desligado pela pessoa: não liga de volta" {
    echo 'ENABLED=no' >"$SHT_RAIZ/etc/ufw/ufw.conf"
    FALTA4=99 conferir
    [ "$status" -eq 0 ]
    [ ! -s "$CHAMADAS" ]
}

@test "nunca usa 'ufw reload': se ele falhar no meio, o firewall fica desligado de vez" {
    FALTA4=99 conferir
    run ! grep -qE '^ufw ' "$CHAMADAS"
}

@test "tira as sobras do UFW antes de ligar, e só as dele" {
    # Sobras de uma tentativa pela metade: com elas, o UFW falha sempre.
    cat >"$FALSOS/iptables" <<'F2'
#!/usr/bin/env bash
[[ "$1" == -w ]] && shift 2
case "$*" in
    "-S ufw-user-input") grep -q 'ufw-init start' "$CHAMADAS" ;;
    -S) printf '%s\n' '-P INPUT DROP' '-N DOCKER' '-N ufw-before-input' '-A INPUT -j ufw-before-input' '-A FORWARD -j DOCKER' ;;
    *)  echo "iptables $*" >>"$CHAMADAS" ;;
esac
F2
    conferir
    [ "$status" -eq 0 ]
    [ "$(linha 'iptables -D INPUT -j ufw-before-input')" -lt "$(linha 'iptables -X ufw-before-input')" ]
    [ "$(linha 'iptables -X ufw-before-input')" -lt "$(linha 'ufw-init start')" ]
    run ! grep -q DOCKER "$CHAMADAS"
}
