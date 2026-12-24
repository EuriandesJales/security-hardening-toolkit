#!/usr/bin/env bash
# Instala de verdade, dentro de contêineres descartáveis, em cada família.
# uso: testes/familias.sh [debian] [ubuntu] [fedora] [arch] [opensuse]
# Firewall, DNS e boot não cabem em contêiner: veja testes/vm.sh.
set -euo pipefail

imagem() {
    case "$1" in
        debian)   echo docker.io/library/debian:stable-slim ;;
        ubuntu)   echo docker.io/library/ubuntu:24.04 ;;
        fedora)   echo registry.fedoraproject.org/fedora:latest ;;
        arch)     echo docker.io/library/archlinux:latest ;;
        opensuse) echo registry.opensuse.org/opensuse/tumbleweed:latest ;;
        *)        return 1 ;;
    esac
}

# ------------------------------------------------- dentro do contêiner
passo() { printf '\n== %ss: %s\n' "$SECONDS" "$*"; }
reprovar() { printf 'REPROVADO: %s\n' "$*"; exit 1; }
# /var/lib/lastlog fica fora: quem escreve ali é o runuser, usado para virar 'teste'.
foto() { find /etc /usr /var/lib -path /var/lib/lastlog -prune -o -path /var/lib -o -printf '%p %m %s %T@\n' | sort; }
somas() { find /etc -path /etc/.git -prune -o -type f -exec sha256sum {} + | sort; }
# Sem o diff: o Arch mínimo não o tem, e a instalação também não pode depender dele.
mesma_foto() { [[ -z "$(comm -3 /tmp/antes /tmp/depois | tee /dev/stderr)" ]]; }

testar_aqui() {
    local commits
    export SHT_SEM_SYSTEMD=1
    passo "preparar"
    case "$1" in
        arch)     pacman -Syu --noconfirm >/dev/null ;;
        opensuse) zypper --non-interactive --quiet install shadow util-linux findutils >/dev/null ;;
        fedora)   dnf install -y -q util-linux >/dev/null ;;
    esac
    useradd --create-home teste
    touch /home/teste/.bashrc
    # Faz de conta que há interface gráfica, para o Flatpak também ser instalado.
    mkdir -p /usr/share/wayland-sessions; touch /usr/share/wayland-sessions/teste.desktop

    passo "simulação como usuário comum"
    foto >/tmp/antes
    runuser -u teste -- /repo/install.sh --dry-run --yes || reprovar "a simulação falhou"
    foto >/tmp/depois
    mesma_foto || reprovar "a simulação alterou o sistema"

    passo "instalação"
    export SHT_USUARIO=teste
    /repo/install.sh --yes --so sandbox,gpg || reprovar "a instalação falhou"
    git -C /etc rev-parse -q --verify refs/tags/sht-estado-inicial || reprovar "sem o commit inicial de /etc"
    [[ "$(stat -c %a /etc/.git)" == 700 ]] || reprovar "/etc/.git aberto a outros usuários"
    [[ "$(stat -c %a /var/log/secops)" == 700 ]] || reprovar "log aberto a outros usuários"
    [[ -x /usr/local/bin/sandbox-run ]] || reprovar "sandbox-run ausente"
    command -v firejail gpg || reprovar "programa ausente"
    [[ "$(stat -c %U /home/teste/.config/secops/sandbox.sh)" == teste ]] || reprovar "atalhos com dono errado"
    git -C /etc diff --quiet || reprovar "mudanças em /etc fora do histórico"

    ! command -v sendmail exim4 postfix || reprovar "um servidor de e-mail foi instalado junto"

    passo "segunda vez"
    somas >/tmp/antes; commits=$(git -C /etc rev-list --count HEAD)
    /repo/install.sh --yes --so sandbox,gpg || reprovar "a segunda instalação falhou"
    somas >/tmp/depois
    mesma_foto || reprovar "a segunda vez alterou /etc"
    [[ "$(git -C /etc rev-list --count HEAD)" == "$commits" ]] || reprovar "a segunda vez criou commit"
    [[ "$(grep -c '>>> secops-sandbox' /home/teste/.bashrc)" == 1 ]] || reprovar "atalhos duplicados"
    passo "aprovado"
}

if [[ "${1:-}" == --dentro ]]; then
    [[ -e /run/.containerenv || -e /.dockerenv ]] || { echo "Só dentro de um contêiner." >&2; exit 2; }
    testar_aqui "$2"
    exit 0
fi

# --------------------------------------------------------------- fora
cd "$(dirname "${BASH_SOURCE[0]}")/.."
nomes=("$@")
[[ ${#nomes[@]} -gt 0 ]] || nomes=(debian ubuntu fedora arch opensuse)
for nome in "${nomes[@]}"; do imagem "$nome" >/dev/null || { echo "Nome desconhecido: $nome" >&2; exit 2; }; done
motor=$(command -v podman || command -v docker) || { echo "Instale o podman ou o docker." >&2; exit 2; }

saida=$(mktemp -d "${TMPDIR:-/tmp}/sht-familias.XXXXXX")
declare -A processo
# shellcheck disable=SC2317  # chamada pelo trap
limpar() { for nome in "${nomes[@]}"; do "$motor" rm --force "sht-$nome-$$" >/dev/null 2>&1 || true; done; }
trap 'limpar; exit 130' INT TERM
for nome in "${nomes[@]}"; do
    "$motor" run --rm --name "sht-$nome-$$" --pull=always --security-opt label=disable --volume "$PWD:/repo:ro" \
        "$(imagem "$nome")" bash /repo/testes/familias.sh --dentro "$nome" >"$saida/$nome.log" 2>&1 &
    processo[$nome]=$!
done

rc=0
for nome in "${nomes[@]}"; do
    if wait "${processo[$nome]}"; then
        echo "$nome ok"
    else
        rc=1
        echo "$nome FALHOU (saída completa: $saida/$nome.log)"
        tail -n 25 "$saida/$nome.log" | sed 's/^/    /'
    fi
done
if [[ $rc -eq 0 && -z "${SHT_GUARDAR_LOG:-}" ]]; then rm -rf "$saida"; fi
exit "$rc"
