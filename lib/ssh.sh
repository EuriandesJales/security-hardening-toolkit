# shellcheck shell=bash
# O SSH está em uso? Em quais portas? Errar aqui tranca a pessoa para fora.

_unidade_em_uso() { systemctl is-active --quiet "$1" 2>/dev/null || systemctl is-enabled --quiet "$1" 2>/dev/null; }

ssh_ativo() {
    local unidade
    [[ -n "${SHT_SSH_CONNECTION:-}" ]] && return 0
    for unidade in sshd.service ssh.service sshd.socket ssh.socket; do
        _unidade_em_uso "$unidade" && return 0
    done
    return 1
}

# Portas que o servidor diz usar; se ele não responder, aquelas em que está escutando.
_portas_do_servidor() {
    local portas
    portas=$(sshd -T 2>/dev/null | awk 'tolower($1) == "port" { print $2 }') || true
    if [[ -z "$portas" ]]; then
        portas=$(ss -Hltnp 2>/dev/null | grep '"sshd' | awk '{ sub(/.*:/, "", $4); print $4 }') || true
    fi
    printf '%s\n' "$portas"
}

# Com ativação por socket, quem define a porta é o systemd.
_portas_dos_sockets() {
    local unidade
    for unidade in sshd.socket ssh.socket; do
        systemctl is-active --quiet "$unidade" 2>/dev/null || continue
        systemctl show "$unidade" --property=Listen 2>/dev/null \
            | sed -nE 's/^(Listen=)?.*:([0-9]+) \(Stream\).*/\2/p'
    done
}

# Uma porta por linha, sem repetir. Devolve 1 se não achar nenhuma.
portas_ssh() {
    local atual='' portas
    [[ -z "${SHT_SSH_CONNECTION:-}" ]] || atual=$(awk '{ print $4 }' <<<"$SHT_SSH_CONNECTION")
    portas=$({ _portas_do_servidor; _portas_dos_sockets; echo "$atual"; } | grep -E '^[0-9]+$' | sort -nu) || return 1
    printf '%s\n' "$portas"
}
